# WireGuard and mobile importer upstream clarification notes

**Reviewed:** 2026-12-21  
**Purpose:** Record source-backed boundaries before the next importer implementation batches. These notes distinguish official format behavior from third-party reverse-engineering evidence and from this repository's parser coverage.

## sing-box 1.14.10 and 1.15 schema/version boundary

Reviewed: 2026-12-21.

Authoritative references:
- [sing-box releases](https://github.com/SagerNet/sing-box/releases)
- [official sing-box 1.15 changelog](https://sing-box.sagernet.org/en/docs/changelog/)
- [sing-box v1.14.10 TLS source](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/tls.go)

Version evidence:
- v1.14.10 remains the established stable compatibility baseline for this importer audit.
- Upstream currently publishes v1.15.0-beta.4 (2026-12-19) as a prerelease. The checked official release/changelog material does not designate 1.15 as stable or LTS. Treat the expected upcoming LTS as a planning target, not a current upstream fact.
- Maintain two source-schema tracks in the same importer Cargo workspace. Do not add a dependency on the sing-box runtime itself.

Confirmed TLS boundary:
- sing-box v1.14.10 OutboundTLSOptions contains certificate_public_key_sha256.
- certificate_sha256 is documented as a newer 1.15-era field; it must not be described as a legacy alias or accepted by the 1.14.10 validator.
- Keep 1.14.10 and 1.15 fixtures, allowlists and version-gate regressions separate. A 1.15-only field must be rejected or diagnosed under the 1.14.10 schema and accepted only under the 1.15 schema after its exact beta/stable source contract is confirmed.

Planned Cargo/API shape:
- Add version-specific importer features (proposed: sing-box-1-14, sing-box-1-15) and preserve sing-box as a backwards-compatible facade.
- Add an explicit version-aware parse/validation entry point so callers select the schema profile. If both features are compiled, do not infer the version from the feature union; require explicit selection.
- Test each version feature alone, both together, facade/default builds, and no-default-feature builds. Ensure proxy-import facade features forward the selected version features to proxy-import-structured.
- When upstream publishes stable 1.15 and explicitly confirms LTS status, promote the pinned target and update this note; do not remove 1.14 support without a separate compatibility decision.
## 1. WireGuard configuration

Primary reference: [wireguard-tools wg(8)](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8).

- The configuration is an INI-like sequence of one `[Interface]` section and one or more independent `[Peer]` sections. A profile can contain multiple peers; each peer's public key, optional preshared key, endpoint, allowed IPs and persistent keepalive belong to that peer, not to the interface.
- `AllowedIPs` is a comma-separated IPv4/IPv6 CIDR list and may be specified multiple times. It has both cryptokey-routing and peer-selection meaning; it must not be collapsed across peers.
- `Endpoint` is optional in the WireGuard protocol/configuration. It is an IP literal or hostname plus port; an importer that creates an outbound proxy node cannot safely invent an endpoint when absent. Such peer entries must be retained as profile data or rejected from node conversion with an explicit diagnostic.
- `PersistentKeepalive` is optional and disabled by default; zero or `off` disables it, while active intervals are 1..65535 seconds.
- `wg-quick` adds fields such as Address, DNS, MTU, Table, and hook directives around the core `wg` configuration. Hook commands and route/table behavior are not passive metadata: never execute them during import, and do not claim they are applied by the core-neutral importer.
- Preserve repeated address/DNS/allowed-IP entries and source ordering where it matters. Do not silently flatten peer-scoped settings into interface-level values.
- Validate key encodings and lengths only where the source implementation contract is explicit; synthetic tests should use structurally valid dummy keys, not live credentials.

## 2. AmneziaWG generations

Primary references:
- [AmneziaWG official documentation](https://docs.amnezia.org/documentation/amnezia-wg/)
- [AmneziaWG Go implementation and configuration reference](https://github.com/amnezia-vpn/amneziawg-go)
- [AmneziaWG tools releases](https://github.com/amnezia-vpn/amneziawg-tools/releases)

Version distinctions matter; a generic list of AWG keys is not sufficient version validation.

- AWG 1.x baseline: `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`-`H4`.
- AWG 1.5 adds the I-packet/CPS chain (`I1`-`I5`); a missing I field does not imply that the remaining configured I fields must be discarded. Official docs describe each configured packet being sent independently and in order.
- AWG 2.0 adds `S3`/`S4`, range-valued `H1`-`H4`, and CPS tag forms `<rc N>` and `<rd N>`. A single integer and a range are distinct schema forms; preserve the original value and validate the generation-specific grammar.
- AWG 3.1 adds Header Protection and additional parameters including `HeaderProtectionKey`, `ContentPaddingAddition`, timing/rekey controls, `RandomTrailers`, and `DisableCookies`. Do not infer these fields are valid for earlier generations.
- AWG's config implementation documents range-valued fields as `a-b`, `a`, or `(off)`; unspecified values are treated as zero by the protocol implementation. Preserve absent versus explicitly supplied values in source metadata.
- Header Protection requires a 32-byte key and has cross-field requirements documented by the official project. Do not merely preserve an invalid key or claim the setting is usable.
- The official Amnezia docs describe CPS tags `b`, `t`, `r`, `rc`, and `rd`, including bounded random-length tags. Do not accept arbitrary tag syntax or use example signatures as actual traffic fingerprints.
- Keep AWG parameters in namespaced source-specific options/profile data. Their presence does not imply WireGuard compatibility or Proxyctl runtime support.

## 3. NapsternetV NPVS / NPVT

References:
- [NPVT/NPVS reverse-engineered decoder](https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter)
- [NPV Tunnel format overview](https://npvtunnel.net/blog/npv4-file-guide/)

Evidence quality: these are implementation-oriented/third-party references, not a normative public file-format specification from the application vendor.

- Distinguish NPVT, NPVS open (NPVO1), NPVS Gen-1 binary envelopes, and NPVS Gen-2 compact envelopes. Do not treat all `.npvs` files as a single AES container.
- The referenced implementation reports NPVT white-box AES; NPVS Gen-1 layered white-box AES and ChaCha20-Poly1305 with DEK recovery; NPVS Gen-2 compressed tables, HKDF derivation, metadata and NPF record reconstruction; password-protected variants use PBKDF2-HMAC-SHA256.
- The existing project deliberately leaves NPVTSUB1 framing, unsupported key methods, AppKey/recipient-private-key paths, and producer signature/content-digest verification unresolved. Keep those fail-closed until independently verified with authorized fixtures and source evidence.
- Never bypass locked profiles, recipient restrictions, or password checks. Do not place decrypted credentials or key material in diagnostics, fixture files, or logs.
- The newer NPV Tunnel `.npv4`/INPV family is distinct from NPVS/NPVT and remains detection-only absent a verified decoder.

## 4. HTTP Injector EHI

References:
- [HTTP Injector format overview](https://www.file-extension.info/format/ehi)
- [Reverse-engineering discussion of obfuscated EHI files](https://reverseengineering.stackexchange.com/questions/21678/obfuscated-config-files-ehi-files-for-http-injector)
- [Pantegnos third-party parser/decryptor inventory](https://github.com/FrontierTM/Pantegnos)

Evidence quality: no complete official public EHI binary schema was located. Third-party reverse engineering is not an authoritative compatibility guarantee.

- EHI is an application-specific exported configuration, not a generic JSON or proxy URI format. Locked/device-bound exports are separate cases from unlocked exports.
- Preserve custom HTTP payload/injection text, SSH/proxy endpoint and authentication, TLS/SNI, DNS, and routing-related settings only where the decoded schema and current adapter model are known. Any field not represented in ProxyNode/profile data must produce a specific diagnostic.
- Do not silently interpret opaque bytes as JSON, bypass export locks, or guess an encryption key/format version. Keep decoder generation gates explicit.
- The current implementation's embedded JSON/share-link subset must not be advertised as complete EHI support without authorized device-produced fixtures.

## 5. HA Tunnel Plus HAT

Primary application reference: [HA Tunnel Plus Google Play listing](https://play.google.com/store/apps/details?id=com.hatunnel.plus).

The app listing confirms that `.hat` is an encrypted text export containing the configured connection method, supports optional import message/locking, and can configure SSH 2.0, custom injection text and SNI. It does not publish a complete binary schema.

- A user-passphrase decoder is not equivalent to support for every HAT generation or active-lock state.
- Preserve SSH host/port/user/password or key material, injection payload, SNI/TLS settings and supported transport selection only when the decoded fields are typed and validated.
- Do not bypass active lock metadata or infer hidden fields. Unknown or unsupported settings must remain explicit diagnostics; never silently drop injection/SNI or protocol details.
- Require authorized, sanitized, genuine device-produced fixtures before widening generation claims.

## 6. HTTP Custom HC

Primary application reference: [HTTP Custom Google Play listing](https://play.google.com/store/apps/details?id=xyz.easypro.httpcustom).

The app listing confirms current broad capabilities: SSH (direct/TLS/custom payload), multiple V2Ray protocols and transports, OpenVPN profile import, UDP Custom, Psiphon/SlowDNS, DNS/SNI, per-app VPN, routing, MTU/IPv6 and saved whole-setup configuration. This is feature evidence, not an `.hc` serialization schema.

- Keep legacy HCDecryptor and modern HCX1/HCCFG envelopes as separate schema generations; do not assume one layout or slot mapping applies to all versions.
- Password-protected and HWID/device-locked files must remain fail-closed unless the legitimate unlock path is explicitly supplied and supported. No lock bypass.
- Preserve complete decoded source profile data separately from the extracted proxy nodes. The current model cannot activate per-app VPN, routes, DNS, OpenVPN tunnel lifecycle, or other app-level controls merely because they are decoded.
- Validate known nested field types and version-specific required fields; reject unknown critical fields or emit precise conversion warnings rather than coercing arbitrary JSON values.
- The current HC parser's tested schemas and schedule variant are not a blanket claim for every legacy/modern HC export.

## Implementation acceptance for the five upcoming batches

1. **WireGuard:** repeated fields, per-peer isolation, endpoint/allowed-IP semantics, interface-vs-peer options, endpoint parsing (including bracketed IPv6), key/port/MTU/DNS validation, hook rejection, and profile archive boundaries.
2. **AmneziaWG:** explicit generation detection and per-generation allowlists/ranges; CPS grammar and bounds; 3.1-only key/control settings; no silent normalization across versions.
3. **NapsternetV:** version/envelope discrimination, key-method gates, bounded decompression/KDF/AEAD work, record reconstruction, signature/digest limitations, and no lock bypass.
4. **EHI + HAT:** decoded-field allowlists, secret-safe profile archive, payload/SNI/SSH preservation, lock/password semantics, and clear partial-support diagnostics.
5. **HC:** explicit legacy/modern envelope dispatch, version/schedule gates, password/HWID behavior, typed nested settings, and app-level fields preserved without implying runtime application.

No importer change should claim runtime support. Every batch requires positive and negative regression tests, source/version provenance, and explicit unsupported-field diagnostics.


## Commit-level source audit: WireGuard and AmneziaWG (2026-12-20)

### Step 9 — WireGuard core and wg-quick fields

- [wg(8), upstream wireguard-tools](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8): the configuration is INI-like; a peer may have multiple AllowedIPs values; Endpoint is optional at protocol level; PersistentKeepalive is optional/off by default and active values are 1–65535 seconds; keys are base64-encoded 32-byte values.
- [wg-quick(8), upstream wireguard-tools](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg-quick.8): Address and DNS can be repeated; DNS entries may be IPs or search domains; Address values can include CIDR prefixes. wg-quick also applies routes/DNS and executes hooks, so importer parsing must never run those actions.
- The implemented validation is intentionally stricter on endpoint hostname syntax and base64 canonical form than permissive text parsing; confirm with local regression tests and genuine user fixtures before treating as broad compatibility.

### Step 10 — AmneziaWG generation-aware fields

- [Official AmneziaWG docs](https://docs.amnezia.org/documentation/amnezia-wg/): 1.5 introduces I1-I5 CPS packets; 2.0 adds S3/S4 and ranged H1-H4; 3.1 adds Header Protection, content padding, timing ranges, RandomTrailers and DisableCookies.
- [Official amneziawg-go UAPI](https://github.com/amnezia-vpn/amneziawg-go/blob/master/device/uapi.go): confirms the interface parameter names and serializes the 32-byte HeaderProtectionKey as a key field; implementation checks enforce non-overlapping H ranges, S1-S4 minimum 12 with Header Protection, and Jmin not greater than Jmax.
- Official CPS tags are case-sensitive and include `<b hex>`, `<t>`, `<r N>`, `<rc N>`, and `<rd N>`. Random lengths are bounded to 1000; `t` is unique within one packet sequence. I1-I5 are independent optional packets and configured entries retain their order.
- Numeric ranges use inclusive `a-b` or fixed `a` values. H1-H4 use uint32 ranges; Jc/Jmin/Jmax/S1-S4 use uint16; AWG 3.1 padding/timing values use uint16 ranges. The importer infers only the minimum feature generation indicated by present fields; no explicit generation marker is assumed.
- HeaderProtectionKey is secret material and is redacted from profile archive fields. The source-specific node option remains preserved for conversion; no destination runtime support is implied.


### Step 11 — NPVT1 chunk encoding ambiguity

- The maintained MIT converter's `decodeOneNPVTToken` first removes whitespace, then treats a token as hex only when it has an even length of at least 32 characters and contains only hexadecimal characters; otherwise it tries Base64 (including URL-safe and unpadded forms).
- The importer now matches this discriminator and whitespace behavior. This matters because a short Base64 token can consist solely of hexadecimal characters and must not be reinterpreted as half as many bytes of hex.
- Reference: [NPVT Terminal Converter source](https://github.com/TheLouisMahdi/npvt-terminal-converter/blob/main/Index.html), functions `decodeOneNPVTToken`, `stripWs`, and `isHex`. License is MIT; this is behavior alignment, not copying the application/UI.


### Step 12 — HA Tunnel Plus export restrictions

- [Official HA Tunnel Plus Google Play listing](https://play.google.com/store/apps/details?id=com.hatunnel.plus): .hat is an encrypted text export; the creator may lock method settings so recipients cannot inspect or edit them. It does not document the wire format or serialized lock keys.
- The current AES-128-ECB/SHA-1 decoder is an implementation-level reverse-engineered path, not an official cryptographic specification. Do not claim authenticated encryption or complete generation coverage.
- The importer now treats plural device-ID/allowed-device arrays as active restrictions, rejects empty passphrase input, and keeps the existing fail-closed behavior for active lock metadata. Unknown lock schemas remain a compatibility boundary; no lock bypass is attempted.


### Step 13 — HTTP Injector EHI framing and lock semantics

- [Official HTTP Injector listing](https://play.google.com/store/apps/details?id=com.evozi.injector): provider mode can encrypt/lock exported configs, bind them to devices or mobile carriers, and set expiry dates. This confirms why locked exports must not be bypassed.
- [Pinned MIT multi-vpn-decryptor-rs reference](https://github.com/kralonur/multi-vpn-decryptor-rs): documents the analyzed HTTP Injector 6.5.0 container framing and APK-derived lock fields. This is reverse-engineering evidence for that app version, not a normative format spec for future releases.
- Detection now rejects length-framed EHI containers with an empty payload and has explicit truncation/size regressions. All five known lock fields are tested against empty defaults and active values. The locked Argon2id/XChaCha path remains disabled; no device/carrier/expiry lock bypass is added.


### Step 14 — HTTP Custom profile bounds and manual-key handling

- [Official HTTP Custom Google Play listing](https://play.google.com/store/apps/details?id=xyz.easypro.httpcustom): current product features include SSH, V2Ray transports, OpenVPN, UDP Custom, Psiphon/SlowDNS, custom payload, SNI/DNS, per-app VPN, routing, MTU and IPv6. These capabilities are app-level and do not imply importer or Proxyctl runtime support.
- [MIT multi-vpn-decryptor-rs compatibility matrix](https://github.com/kralonur/multi-vpn-decryptor-rs): documents specific HC targets only (legacy build 810; modern builds 899/n11, 934/n15, 942/n19). Later versions require fresh schema evidence and fixtures.
- The importer now enforces the 2,000 modern profile cap before decrypting/decoding each section and refuses an empty user-supplied key for the separate manual legacy generation. It does not infer unknown slot semantics or bypass password/HWID/expiry/provider/device restrictions.


### Step 14 integration follow-up

The modern HC decoder's 2,000-section guard is mapped by the cleartext integration to ResourceLimitExceeded (rather than a generic invalid-input error). The separate manual-key legacy path rejects an empty key before decryption. The versioned compatibility boundary remains the pinned build 810 / 899 / 934 / 942 matrix; newer app builds, including later 8.1.x releases, require new format evidence and fixtures before being added.


### Step 16 — WireGuard interface and wg-quick fields

- [wg(8), upstream wireguard-tools](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8): Interface ListenPort is optional and uses a 16-bit port; FwMark is optional, disabled by `0`/`off`, and otherwise a 32-bit mark that may be hexadecimal.
- [wg-quick(8), upstream wireguard-tools](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg-quick.8): MTU is an optional manual override; Table accepts `auto` or `off` special values and numeric table selection; SaveConfig is a boolean toggle. These values are parsed and preserved only. Import never applies routing, changes MTU/DNS, executes hooks, or writes configuration back.
- Synthetic positive/negative regressions cover numeric boundaries, hexadecimal FwMark, table modes, and boolean spelling. This is importer validation, not native WireGuard runtime validation.


### Step 17 — Mihomo Hysteria port-jump validation

- Official [Mihomo Hysteria](https://wiki.metacubex.one/en/config/proxies/hysteria/) and [Hysteria2](https://wiki.metacubex.one/en/config/proxies/hysteria2/) references document the `ports` field as enabling port hopping.
- The official [Mihomo Port Ranges grammar](https://wiki.metacubex.one/en/handbook/syntax/) defines `-` for ranges and `/` or `,` for separating multiple ports/ranges.
- The importer now validates single ports and inclusive ascending ranges in the 1–65535 range for both protocol variants. The source string remains intact; no remote reachability or core runtime compatibility is inferred.


### Step 18 — Mihomo Hysteria mutual-TLS pairing

- The official [Mihomo TLS configuration reference](https://wiki.metacubex.one/en/config/proxies/tls/) specifies that `certificate` enables mTLS only when used with `private-key`, and `private-key` likewise requires the matching certificate.
- The importer now enforces string types and paired non-empty configuration for Hysteria v1 and Hysteria2. It deliberately does not read path values, parse PEM, or assert that the certificate and key cryptographically match.


### Step 19 — Mihomo Hysteria ECH options

- The official [Mihomo TLS configuration reference](https://wiki.metacubex.one/en/config/proxies/tls/) documents `ech-opts.enable`, `ech-opts.config` (Base64-encoded ECH parameters, or empty for DNS resolution), and optional `ech-opts.query-server-name`.
- Hysteria v1/v2 parsing now enforces the documented object allowlist and scalar types and checks Base64 decoding for a supplied non-empty config. This is structural validation only; the ECHConfigList itself is not decoded or semantically validated, and no runtime ECH behavior is implied.


### Step 20 — Mihomo v1.19.34 Hysteria2 Realm options

- Exact tagged source: [Mihomo v1.19.34 `adapter/outbound/hysteria2.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria2.go). Its `Hysteria2RealmOption` fields are `enable`, `server-url`, `token`, `realm-id`, `stun-servers`, `sni`, `skip-cert-verify`, `name-cert-verify`, `fingerprint`, `certificate`, `private-key`, and `alpn`. The later `proxy` member seen in newer docs is intentionally not accepted for the v1.19.34 baseline.
- The importer now validates exact field membership and scalar/array types, checks the client mTLS certificate/key pair, and retains the complete nested object. It does not activate Realm, resolve the server URL, or connect to STUN services.


### Step 17 regression-test correction — Hysteria v1 port expression preservation

- The Hysteria v1 fixture uses `1000,2000-3000/4000`, which is valid under the official Mihomo port-range grammar (`-` for ranges; `/` and `,` as separators).
- Removed a stale contradictory assertion that expected the same parsed option to be truncated to `1000,2000-3000`. The remaining assertion verifies that validation leaves the complete original expression unchanged.
- No parser behavior changed; this correction aligns the regression test with the documented preservation contract.


### Step 16 regression-test correction — WireGuard SaveConfig

- Upstream `wg-quick(8)` documents `SaveConfig` as a boolean Interface option (`true`/`false`); the upstream Linux implementation consumes it with `read_bool` rather than passing it to `wg`.
- The parser had mistakenly grouped `saveconfig` with executable hook directives and rejected it before interface validation. It is now accepted as inert profile metadata and validated by the existing boolean check. Import does not save, rewrite, or otherwise mutate a WireGuard configuration.
- `PreUp`, `PostUp`, `PreDown`, and `PostDown` remain prohibited; no hook command is executed or imported as an action.
- References: [upstream wg-quick(8)](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg-quick.8) and [upstream Linux parser](https://github.com/WireGuard/wireguard-tools/blob/master/src/wg-quick/linux.bash).


## 7. Mihomo TUIC authentication and option validation

Primary reference: [Mihomo TUIC outbound](https://wiki.metacubex.one/en/config/proxies/tuic/).

- TUIC v4 uses token; TUIC v5 uses both uuid and password. The authentication forms are mutually exclusive. The importer infers the form from the supplied fields and preserves the v4 token as identity metadata.
- Validate positive integer heartbeat/request timeout and packet/stream limits; booleans for disable-sni, reduce-rtt, and fast-open; and documented enums for UDP relay mode, congestion controller, and BBR profile.
- These checks validate source shape only. They do not prove destination-core support or alter QUIC/TLS behavior.

## 8. Mihomo v1.19.34 Snell outbound schema

Pinned references:
- [Mihomo v1.19.34 outbound package and SnellOption](https://pkg.go.dev/github.com/metacubex/mihomo@v1.19.34/adapter/outbound)
- [Mihomo v1.19.34 Snell transport constants](https://pkg.go.dev/github.com/metacubex/mihomo@v1.19.34/transport/snell)
- [Mihomo Snell outbound documentation](https://wiki.metacubex.one/en/config/proxies/snell/)

- The tagged v1.19.34 `SnellOption` contains `psk`, `udp`, `version`, `reuse`, `mode`, `obfs-opts` and `client-fingerprint`; it does **not** contain `userkey`. The latter appears in the v1.19.35 option type and must not be accepted under this v1.19.34 audit.
- The Snell transport's `DefaultSnellVersion` is v1. The importer validates explicit versions 1–6 and applies v1 when the source omits `version`. UDP is active only from v3; reuse is active only from v4. Explicit false values remain valid on earlier versions.
- v6 mode is restricted to `default`, `unshaped` and `unsafe-raw`; v6 PSKs must contain 12–255 bytes. The importer rejects `password` as a substitute for the schema's required `psk`.
- Obfuscation modes are `http`, `tls`, `shadow-tls`, `restls` and `jls`; simple HTTP/TLS obfuscation is rejected for v6. Mode-specific fields are type-checked: ShadowTLS password/version/ALPN, Restls password/version hint/script, and JLS username/password. ALPN accepts only `h2` and `http/1.1`.
- These checks validate and preserve source configuration only. They do not establish server compatibility or instantiate a Snell client.

## 9. Mihomo Mieru port range and option validation

Primary reference: [Mihomo Mieru outbound](https://wiki.metacubex.one/en/config/proxies/mieru/).

- port and port-range are mutually exclusive. A range must contain an ascending inclusive pair of nonzero uint16 ports.
- transport is TCP or UDP; multiplexing and handshake-mode use the documented enum values. traffic-pattern is a bounded Base64 string; the importer does not interpret its internal binary format.
- This is schema validation and preservation, not Mieru traffic-pattern execution or transport support certification.

## 10. Mihomo SSH authentication and host-key metadata

Primary reference: [Mihomo SSH outbound](https://wiki.metacubex.one/en/config/proxies/ssh/).

- Username/password and private-key authentication inputs are retained as source metadata. Private-key passphrases require a non-empty private-key field.
- host-key and host-key-algorithms must be bounded sequences of strings; empty host-key lists remain valid and preserve the documented accept-all behavior.
- Key material and host-key pins are sensitive profile data. The importer does not connect to servers, verify host keys, parse private keys, or claim runtime SSH support.

## 11. Mihomo OpenVPN authentication and TLS material

Primary reference: [Mihomo OpenVPN outbound](https://wiki.metacubex.one/en/config/proxies/openvpn/).

- A non-empty CA certificate is required. Authentication must use exactly one complete mode: username/password or client certificate/private-key.
- proto is limited to UDP/TCP; tls-auth, tls-crypt, and tls-crypt-v2 are mutually exclusive; key-direction accepts only 0/1 and requires tls-auth.
- Timing fields, UDP flags, cipher/auth strings, and data-cipher string/list types are validated. Certificate/key contents remain sensitive source material and are not parsed or activated by the importer.

## Mihomo protocol validator dispatch follow-up

The TUIC, Snell, Mieru, SSH, and OpenVPN validators added in steps 21–25 are now invoked from `parse_proxy` for their matching protocol types. Previously they were defined but not connected to the dispatch path, so malformed fields were not rejected and Rust reported the functions as dead code. The dispatch now runs before node normalization. Clippy's Rust 1.100 `collapsible_if` findings in these validators were also corrected. This is an integration correction, not an expansion of the documented schemas.

## Mihomo regression fixture correction

The Mieru and OpenVPN validator regression tests now build each case without duplicate YAML mapping keys. Mieru cases that supply an invalid transport no longer inherit a second `transport` key; other cases retain a valid baseline transport. OpenVPN cases that explicitly exercise authentication fields no longer inherit duplicate username/password keys; unrelated TLS and option cases retain a valid baseline username/password pair. This ensures each negative case reaches the importer validation logic rather than failing YAML decoding first.


## 12. Mihomo VLESS XHTTP transport fields

Primary references: [Mihomo VLESS outbound](https://wiki.metacubex.one/en/config/proxies/vless/) and [Mihomo transport configuration](https://wiki.metacubex.one/en/config/proxies/transport/).

- XHTTP is documented for VLESS only. The importer rejects XHTTP transport options on VMess rather than interpreting them as a generic transport.
- The importer validates mode against the documented `auto`, `stream-one`, `stream-up`, and `packet-up` values; validates the optional per-stream receive-buffer as a non-negative signed-32-bit value; and validates headers as string-valued mappings.
- Host, path, mode, receive-buffer and headers are preserved as structured options. This is source-schema validation, not a claim that a destination adapter supports each field.

## 13. Mihomo REALITY ML-KEM and ECH fields

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- REALITY `support-x25519mlkem768` is an optional boolean and is retained alongside the public key, short ID and server name.
- ECH `enable` is boolean; `config` and `query-server-name` are strings. A supplied non-empty config must be Base64-decodable; empty config remains valid for DNS resolution.
- ECH validation is applied to VLESS/VMess as well as Hysteria/Hysteria2. Structural Base64 validation does not parse the ECHConfigList or prove handshake compatibility.

## 14. Mihomo Shadowsocks Restls and JLS plugins

Primary references: [Mihomo Shadowsocks plugin configuration](https://wiki.metacubex.one/en/config/proxies/ss/) and [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- The plugin allowlist documents Restls and JLS. Restls accepts host/password plus optional version-hint and restls-script; JLS accepts host/username/password and an optional ALPN string sequence.
- The importer validates the option envelope and required credential/host fields, then retains the plugin settings in the existing plugin option representation. It does not execute or install a plugin.
- Unsupported plugin names or unknown option keys remain fail-closed. Plugin values remain sensitive source metadata.

## 15. Mihomo WireGuard multi-peer schema

Primary reference: [Mihomo WireGuard outbound](https://wiki.metacubex.one/en/config/proxies/wg/).

- Full syntax keeps the interface private key and local addresses at the top level and stores endpoint, port, public key, allowed IPs, optional preshared key and optional reserved bytes per peer.
- When peers are supplied, the importer validates a bounded non-empty peer list, each endpoint/key/allowed-IP list, optional preshared key, and reserved bytes (three byte values or the documented string form). Duplicate allowed-IP sets are rejected.
- The first peer supplies the standalone node's representative server/port/identity; the complete peer array remains preserved as structured source metadata. This is necessarily a lossy convenience projection for consumers that only understand one endpoint. It is not a full WireGuard profile executor and must not be mistaken for per-peer runtime compatibility.

## 16. Mihomo VLESS/VMess protocol-specific fields

Primary references: [Mihomo VLESS outbound](https://wiki.metacubex.one/en/config/proxies/vless/) and [Mihomo VMess outbound](https://wiki.metacubex.one/en/config/proxies/vmess/).

- VLESS flow is limited to the documented `xtls-rprx-vision`; its optional encryption field remains a string.
- VMess cipher is checked against the documented methods, alterId is an unsigned 16-bit value when supplied, and global-padding/authenticated-length are booleans. VLESS-only flow/encryption fields are rejected on VMess and VMess-only fields are rejected on VLESS.
- Both protocols validate packet-encoding as empty/raw, `packetaddr`, or `xudp`. Values remain source options; no downstream protocol implementation is inferred.


## 17. Mihomo common outbound IP version

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- The shared `ip-version` field accepts only `dual`, `ipv4`, `ipv6`, `ipv4-prefer`, or `ipv6-prefer`.
- The importer preserves the original selected value as a common option. It does not resolve DNS or select an address family itself.
- Positive coverage exercises every documented enum; invalid strings and non-string YAML scalars fail closed.


## 18. Mihomo common outbound UDP flag

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- The common `udp` option must be a YAML boolean. Both `true` and `false` are preserved as booleans; quoted strings and other scalar/container types are rejected.
- The importer does not infer a protocol's default UDP capability or change runtime UDP behavior.


## 19. Mihomo common interface, routing-mark, and TCP flags

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- `interface-name` is a non-empty control-free string; `routing-mark` is an unsigned 32-bit integer.
- `tfo` and `mptcp` are booleans. Their transport applicability is determined by Mihomo, not by the importer.
- All values remain source-native options. The importer does not bind interfaces, set socket marks, or enable TCP features.


## 20. Mihomo common dialer-proxy reference

Primary reference: [Mihomo dialer-proxy](https://wiki.metacubex.one/en/config/proxies/dialer-proxy/).

- The optional `dialer-proxy` value must be a non-empty, control-free string naming a proxy or proxy group.
- The importer preserves the reference as source metadata; it does not resolve group membership, validate the referenced profile graph, or construct a relay chain.


## 21. Mihomo remote DNS options for tunnel outbounds

Primary references: [Mihomo WireGuard](https://wiki.metacubex.one/en/config/proxies/wg/), [MASQUE](https://wiki.metacubex.one/en/config/proxies/masque/), and [OpenVPN](https://wiki.metacubex.one/en/config/proxies/openvpn/).

- `remote-dns-resolve` is a boolean and `dns` is a non-empty sequence of non-empty strings when supplied.
- These fields are admitted only for WireGuard, MASQUE and OpenVPN, where the upstream docs define them. DNS URI semantics and remote resolution are not executed or verified.


## 22. Mihomo sing-mux option envelope

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- The optional `smux` mapping accepts only the documented enabled/protocol/limits/statistic/only-tcp/padding/brutal-opts keys.
- `enabled`, `statistic`, `only-tcp`, and `padding` are booleans; protocol is limited to `smux`, `yamux`, or `h2mux`.
- This increment validates the outer envelope and basic types; numeric limits and brutal bandwidth settings are tracked separately.


## 23. Mihomo sing-mux numeric limits

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- `max-connections`, `min-streams`, and `max-streams` are bounded unsigned 32-bit integers.
- `max-connections` and `min-streams` must be positive when supplied; `max-streams` may be zero as shown by upstream's example.
- `max-streams` conflicts with either `max-connections` or `min-streams`, matching the documented schema.


## 24. Mihomo sing-mux TCP Brutal options

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/); the current Go outbound type declares bandwidth values as strings, while the official YAML example also demonstrates integer Mbps values.

- `brutal-opts` accepts only `enabled`, `up`, and `down`; enabled is boolean.
- Upload/download values preserve numeric Mbps or non-empty bounded string forms (including explicit units). This validates shape only; it does not parse every unit grammar or check kernel TCP Brutal availability.


## 25. Mihomo common TLS certificate verification and client identity

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `name-cert-verify` must be a string and remains distinct from SNI.
- Client `certificate` and `private-key` must be supplied together as non-empty strings; PEM contents and filesystem paths are both retained as source values.
- The importer does not read paths, parse PEM, verify certificate/key correspondence, or activate mTLS.


## 26. Mihomo client TLS fingerprint enum

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `client-fingerprint` is restricted to the documented values `chrome`, `firefox`, `safari`, `iOS`, `android`, `edge`, `360`, `qq`, and `random`.
- The normalized `fp` option preserves the selected spelling. This does not generate a browser fingerprint or establish TLS compatibility.


## 27. Mihomo ShadowTLS nested TLS dependency

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `shadow-tls-opts` is accepted only on the documented VLESS/VMess/Trojan paths and requires TLS to be enabled.
- The object accepts only version and password; version is constrained to 1–3 (numeric or documented v1/v2/v3 spelling) and password must be non-empty.
- The complete nested object remains preserved. No ShadowTLS handshake or destination-core support is implied.


## 28. Mihomo Restls TLS options

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `restls-opts` requires enabled TLS and is limited to VLESS/VMess/Trojan in the current importer path.
- Password is required and non-empty; version-hint is limited to `tls12`/`tls13`; optional restls-script is a bounded control-free string.
- This preserves configuration metadata only; the script is not interpreted or executed.


## 29. Mihomo JLS TLS options

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `jls-opts` requires enabled TLS and is limited to the current VLESS/VMess/Trojan importer path.
- Both username and password are required, non-empty strings; unknown nested fields are rejected.
- Credentials remain source metadata and are not used to establish a JLS connection.


## 30. Mihomo VMess TLSMirror primary key

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `tlsmirror-opts` is supported only for VMess and requires `tls: true`.
- The required `primary-key` must be standard Base64 decoding to exactly 32 bytes. The known top-level TLSMirror keys are allowlisted; nested sub-schemas remain a separate audit.
- The importer preserves the complete TLSMirror object but does not execute carrier traffic, watermarking, or connection enrolment.


## 31. Mihomo TLSMirror cipher-suite and watermark fields

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `explicit-nonce-ciphersuites` must be a sequence of unsigned 16-bit cipher-suite identifiers (bounded to 256 entries).
- `sequence-watermarking-enabled` must be a boolean.
- Both values remain preserved as source options; cipher negotiation and watermark behavior are not performed by the importer.


## 32. Mihomo TLSMirror timing, padding and connection enrolment

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `defer-instance-derived-write-time` accepts the two documented nanosecond fields as unsigned integers.
- `transport-layer-padding` accepts its documented boolean `enabled` field.
- `connection-enrolment` accepts the documented ingress/egress outbound tag strings. These are retained only; no graph resolution or connection enrollment occurs.


## 33. Mihomo HTTP transport options

Primary reference: [Mihomo transport configuration](https://wiki.metacubex.one/en/config/proxies/transport/).

- `http-opts` is accepted only with `network: http`; it allows method, path and headers.
- Method is a string; path may be a string or non-empty string list; headers are a mapping whose values are strings or non-empty string lists.
- The full object is retained under `http_opts`; no HTTP transport is instantiated by the importer.


## 34. Mihomo extended gRPC transport options

Primary reference: [Mihomo transport configuration](https://wiki.metacubex.one/en/config/proxies/transport/).

- `grpc-opts` is accepted only with `network: grpc`; it validates service name/mode/user-agent strings and unsigned 32-bit ping/connection/stream counts.
- The documented `max-streams` conflict with `max-connections`/`min-streams` is enforced. Zero is retained where upstream examples use zero defaults.
- The complete nested object is preserved as `grpc_opts`; no gRPC connection or multiplexing is started.


## 35. Mihomo WebSocket headers and HTTP-upgrade flags

Primary reference: [Mihomo transport configuration](https://wiki.metacubex.one/en/config/proxies/transport/).

- `ws-opts` is accepted only with `network: ws`; headers now preserve arbitrary non-empty string header names and control-free string values, with Host additionally normalized to `host`.
- `max-early-data` is a bounded unsigned 32-bit value; early-data header name is a string; both V2Ray HTTP-upgrade switches are booleans.
- The complete header mapping and upgrade flags are retained. The importer does not negotiate WebSocket or HTTP upgrade.


## Maintainer verification checkpoint — 2026-12-20

The maintainer reports that Mihomo increments 26–30 (VLESS XHTTP; REALITY ML-KEM/ECH; Shadowsocks Restls/JLS plugin schemas; multi-peer WireGuard; and VLESS/VMess protocol-specific fields) passed focused regressions, structured importer tests, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy. The XHTTP malformed-YAML fixture correction also passed. Steps 31–50 add common outbound, smux, TLS/TLSMirror, HTTP, gRPC and WebSocket validation; those new commits remain pending local maintainer verification. This checkpoint does not imply full Mihomo schema parity or native-core validation.


## Mihomo WebSocket header mapping integration correction — 2026-12-20

The WebSocket header adapter now wraps the validated YAML mapping as `serde_yaml::Value::Mapping` before passing it to the shared option serializer. This preserves the complete structured header map while matching the serializer's `&Value` contract. The change is an integration/type correction; it does not broaden the accepted WebSocket header schema.


## Mihomo shared-option compatibility corrections — 2026-12-20

The first local verification of Steps 31–50 exposed several cross-protocol interactions. The common TLS client-certificate pairing rule is now scoped away from protocols where `private-key` has a different native meaning (WireGuard, SSH, and MASQUE). Numeric YAML scalar `360` is accepted for the documented `client-fingerprint: 360` enum member. Shadowsocks Restls/JLS/ShadowTLS plugin examples retain their documented client fingerprint. WebSocket options continue to infer the WebSocket transport when `ws-opts` is supplied without an explicit `network`, while an explicitly conflicting network remains rejected.

Common `udp`, `remote-dns-resolve`, and `dns` values are now preserved as typed option entries after validation. The WireGuard-specific conversion no longer emits a duplicate stringified `udp` option. These changes restore preservation/compatibility; they do not activate any networking behavior.


## Field audit evidence for Steps 51–80 — 2026-12-20

The next schema cycle is pinned to the current source references below. The importer will retain source-native values in structured option/profile metadata; none of these changes imply that Proxyctl's runtime adapters execute the options.

### Mihomo

- Common outbound fields: [official common proxy fields](https://wiki.metacubex.one/en/config/proxies/). This documents ip-version, udp, interface-name, routing-mark, tfo, mptcp, dialer-proxy, and smux semantics. The prior 31–50 cycle covers a subset; this cycle audits protocol-specific schemas and aliases.
- TLS: [official Mihomo TLS proxy fields](https://wiki.metacubex.one/en/config/proxies/tls/). The schema distinguishes SNI from name-cert-verify, describes mTLS certificate/private-key pairing, and scopes client-fingerprint to VMess/VLESS/Trojan/AnyTLS. ECH and REALITY fields are separate nested objects.
- Protocol-specific schemas must be checked against the corresponding official Mihomo proxy pages and the tagged v1.19.34 Go structs/builders before accepting additional aliases. Do not copy fields from Clash-family forks without verifying Mihomo's own schema.

### sing-box

- Shared TLS: [official sing-box TLS configuration](https://sing-box.sagernet.org/configuration/shared/tls/). The 1.14.10 stable schema distinguishes outbound and inbound fields; 1.15-only fields such as certificate_sha256 must not be retroactively claimed as stable 1.14.10 support. Outbound uTLS, REALITY, ECH, pins, client certificate/key material and TLS version bounds are independently scoped.
- Tagged source evidence should take precedence over rolling testing branch definitions. Retain the source object only after its shape has passed version-pinned structural validation.

### OpenVPN

- [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) defines directive arity and option semantics.
- [OpenVPN cipher negotiation](https://github.com/OpenVPN/openvpn/blob/master/doc/man-sections/cipher-negotiation.rst) explains the 2.5+ data-ciphers negotiation order, 2.6 defaults, optional ? cipher prefix, and the compatibility role of data-ciphers-fallback/legacy cipher. The importer must not treat a legacy cipher as an unconditional negotiated cipher in TLS mode.

### Verification boundary

These references are source-format evidence, not proof that the importer currently implements every field. Every new accepted setting requires positive and malformed-input regression cases, preservation assertions, and explicit diagnostics for settings that cannot be represented by a standalone node. Native-core validation remains a separate acceptance layer.


## Step 59 implementation — Mihomo WireGuard address validation (2026-12-20)

The Mihomo WireGuard importer now validates top-level `ip` as an IPv4 address/prefix and `ipv6` as an IPv6 address/prefix. Each peer's `allowed-ips` item must parse as an IPv4 or IPv6 CIDR with a prefix length within the address family's bounds. This follows the documented distinction between local interface addresses and peer AllowedIPs. The complete peer array remains preserved; no cryptographic key validation was added because existing accepted fixtures and upstream client representations may use key material that requires separate decoding/compatibility decisions. Regression coverage includes wrong address families, malformed addresses, out-of-range prefixes, and invalid AllowedIPs. Commit sequence: `146b115f`, `74defec9`, `5e6f5a59`. Maintainer verification pending.


## Steps 54, 59, 64 and 79 implementation notes — 2026-12-20

- **Mihomo REALITY (Step 54):** short-id now accepts only even-length hexadecimal text up to 16 characters. The existing public-key and ML-KEM option preservation is unchanged. Regression cases cover non-hex text, odd-length text, and overlong values. This is structural validation, not a check that a key matches a particular server.
- **Mihomo WireGuard (Step 59):** top-level ip/ipv6 fields are parsed as the corresponding address family with optional prefix lengths; peer AllowedIPs entries must be valid IPv4/IPv6 CIDRs with in-range prefixes. Full peer arrays remain preserved. Synthetic test keys are intentionally not cryptographically validated.
- **Mihomo SSH (Step 64):** host-key and host-key-algorithms sequences remain bounded to 64 entries and each populated item must be non-empty, control-free and at most 8192 bytes. Empty list remains possible to represent the documented accept-all behavior; empty elements are rejected.
- **OpenVPN (Step 79):** the 2.6 optional cipher marker is accepted only once at the beginning of a data-ciphers entry; it is retained in the normalized list. The cipher allowlist still validates the underlying cipher name. This does not reinterpret legacy cipher as an unconditional negotiated cipher.

Commits: WireGuard `146b115f`, `74defec9`, `5e6f5a59`; SSH `a2c3c072`, `3cec4bea`; REALITY `54093e9c`, `7226c080`; OpenVPN `071334f1`, `4f5f9cb6`. A recovery commit (`6a5979d5`) restored the Mihomo test file after an erroneous duplicate-prefix edit and re-applied the SSH regression additions. Maintainer verification pending.


## Additional protocol-schema increments — 2026-12-20

The following source-backed schema increments are committed and await maintainer verification:

- **Mihomo TrustTunnel (Step 67):** validates QUIC boolean, congestion-controller and BBR profile enums, bounded multiplex counts, nonzero min-streams/max-connections, and max-streams conflicts. TrustTunnel's documented client-fingerprint example is admitted by the scoped fingerprint allowlist. It does not claim that every optional TrustTunnel field is now covered.
- **Mihomo MASQUE (Step 68):** validates base64-encoded key strings, local IPv4/IPv6 CIDR family, MTU, network modes, the documented h3-l4proxy/UDP incompatibility, congestion/BBR settings, handshake timeout and nested IP-stack mode/controller. The implementation uses bounded structural checks; it does not cryptographically parse the ECDSA key material.
- **Mihomo ShadowQUIC (Step 69):** validates QUIC version lists, boolean switches, congestion/BBR enums, non-empty bounded bandwidth strings, and bounded keepalive/window/concurrency values.
- **Mihomo Sudoku (Step 70):** validates the AEAD enum, padding 0–100 bounds/order, 8-symbol custom-table composition (2 x, 2 p, 4 v), bounded custom-table lists, multiplex enum, and typed HTTPMask nested fields.
- **sing-box uTLS (Step 71):** validates the documented fingerprint enum (including `randomized`) while preserving the enabled fingerprint under the normalized `fp` option. Empty fingerprint remains accepted because upstream defaults to Chrome.
- **sing-box REALITY (Step 72):** enabled REALITY requires a non-empty public key; short IDs are empty or even-length hexadecimal strings up to 16 characters. The importer does not prove that the public key belongs to a server.
- **sing-box ECH (Step 73):** non-empty inline config and config_path cannot both be set. An empty inline config remains compatible with DNS-resolved configuration.
- **sing-box WebSocket (Step 76):** arbitrary string-valued header mappings are accepted and preserved as `ws_headers`; Host is additionally normalized to the shared host option. Header names and values reject controls, and values reject CR/LF/NUL.
- **OpenVPN (Step 79):** optional `?` is accepted once at the beginning of each data-ciphers entry and retained in the output list. The underlying cipher remains checked against the supported set.

Implementation/test commits: TrustTunnel `f448f28b`, `fcb95e90`, `6c26f508`; ShadowQUIC `92a7f601`, `3ab4d83f`; Sudoku `bfd6ad21`, `4af8059b`, `7f0473c1`; MASQUE `f1cc1fb3`, `9a1f30b3`, `ba1fbc05`; sing-box uTLS `6f5372f3`, `86006c3e`; REALITY `9a13f20d`, `2cb5e2b3`; ECH `3bbb9ff5`, `9bdf7098`; WebSocket `b246a2bb`, `0db3f57e`; OpenVPN `071334f1`, `4f5f9cb6`. Verification remains pending; no Rust checks have been run in the user's local environment for these commits.


## Steps 51–80 implementation and audit completion — 2026-12-20

The thirty-step schema cycle now has implementation or explicit existing-coverage regression increments across all planned areas. This is a maintainer-verification-pending checkpoint, not a claim that the Rust suite passes.

### Mihomo

- CA fields are type-checked and bounded: ca paths are limited to 4096 bytes and reject controls; ca-str inline material is limited to 256 KiB and permits PEM line breaks/tabs while rejecting other controls. Both fields remain separately preserved.
- SNI/server-name and name-cert-verify values reject whitespace/control injection and names longer than 253 bytes. Root and nested TLS aliases for server name, ALPN and client fingerprint are checked for conflicts.
- Hysteria v1 up/down values must be non-empty bounded strings; hop interval and receive windows are bounded. Hysteria2 bandwidth and handshake-timeout fields are typed/bounded; hopping interval tests cover positive single values/ranges and malformed/comma-separated forms.
- WireGuard local addresses and AllowedIPs are checked as IP/CIDR values with correct family and prefix bounds. Existing MTU and reserved-field validation remains; no cryptographic key validation is claimed.
- SSH requires a password or private key, passphrases require a private key, and host-key lists are bounded and reject empty/control-bearing items.
- TrustTunnel, MASQUE, ShadowQUIC and Sudoku gained protocol-specific typed/bounded validation as described in the coverage plan. TrustTunnel's documented client fingerprint field is included in the fingerprint allowlist.
- Mieru transport/multiplex/handshake enums and traffic-pattern base64 behavior have positive and negative regression coverage.

### sing-box

- TLS uTLS fingerprint values follow the documented list; empty uses the upstream Chrome default.
- Enabled REALITY requires a non-empty public key and validates short-ID hexadecimal shape.
- ECH inline config values are base64-decoded and non-empty; non-empty inline config conflicts with config_path.
- TLS SHA-256 pin fields validate base64 and decoded 32-byte length. This includes certificate_sha256 even though the official docs mark that field as introduced in 1.15.0; consumers targeting 1.14.10 should not infer that this particular field is available there.
- Outbound client certificate/key material must be supplied as a pair.
- WebSocket custom headers, HTTP/HTTPUpgrade headers, HTTP method/timeouts, and gRPC keepalive/permit_without_stream fields are validated and retained in structured options.

### OpenVPN

- OpenVPN 2.6 optional data-cipher marker is validated and preserved.
- The existing connection-block expander was audited and now has a regression test demonstrating per-block remote port/protocol isolation. The attempted change to the flat parser was reverted because the actual connection-aware parser already expands blocks independently.

### Main commits in this cycle

Mihomo: `146b115f`, `54093e9c`, `f448f28b`, `92a7f601`, `bfd6ad21`, `f1cc1fb3`, `2fef2831`, `a7796b15`, `460dc87c`, `6572cd9c`.
Structured sing-box: `dcd62d48`, `82797fd7`, `6f5372f3`, `9a13f20d`, `3bbb9ff5`, `aea3727f`, `7eb80f97`, `b246a2bb`, `cc13c3fb`, `c9ec3583`.
OpenVPN: `4f5f9cb6` (optional cipher support), `79db01a3` (connection-block regression coverage). Additional test, recovery and documentation commits are listed in Git history.

All Steps 51–80 remain pending maintainer local verification. Do not mark the cycle verified until focused package tests, workspace tests, formatting and Clippy all pass.


## Local verification fixes for Steps 51–80 — 2026-12-20

The maintainer's first local verification found source-generation escaping and test-call issues before Rust compilation. Corrected Mihomo PEM control-character matching to use Rust newline/carriage-return/tab character literals, corrected sing-box HTTP header CR/LF/NUL character literals in both validation paths, borrowed the temporary replaced ShadowQUIC fixture strings when calling `parse_profile`, and applied rustfmt's required wrapping to the OpenVPN connection-block regression assertions. These are compile/format corrections only; they do not change accepted input semantics. OpenVPN's focused package tests passed locally (25/25) in the reported run. The Mihomo, sing-box, workspace, formatting and Clippy checks must be rerun before this cycle can be marked verified.


## Mihomo protocol option preservation and fixture corrections — 2026-12-20

The first focused local run showed that several protocol validators accepted fields that were then removed by the generic exclusion list. The Mihomo node conversion now explicitly re-adds validated TrustTunnel QUIC/TLS fields, ShadowQUIC transport/congestion/window fields, Sudoku AEAD/padding/table/HTTPMask fields, and MASQUE address/MTU/network/congestion/timeout fields as typed JSON options. Validation remains structural; these settings are not executed by the importer.

The MASQUE negative fixtures now mutate a single existing YAML field rather than appending duplicate mapping keys (which made the YAML itself invalid before validation). The TLS alias regression exercises the lower-level proxy parser directly because the public profile parser intentionally rejects mapping-valued `tls:` entries: the checked native Mihomo schema requires `tls` to be a boolean. This preserves alias-conflict regression coverage without broadening native profile acceptance. The five focused Mihomo tests and the full package/workspace checks still require maintainer rerun.


## sing-box TLS regression fixture corrections — 2026-12-20

The maintainer's focused tests exposed three fixture expectation errors rather than parser defects. The certificate_sha256 preservation assertion now expects the exact valid Base64 pins supplied by its fixture (the previous expected values were synthetic non-Base64 labels). The WebSocket invalid-header fixture now contains actual CR/LF characters rather than the two-character escaped text sequence, so it genuinely exercises header-injection rejection. The advanced TLS fixture now uses a valid non-empty Base64 ECH config value (`AQ==`) rather than the invalid literal `fixture`. The implementation continues to validate pin digests as 32 decoded bytes, reject control characters in header values, and validate inline ECH config encoding. Official sing-box docs identify `certificate_sha256` as a client TLS field introduced in 1.15.0, while `certificate_public_key_sha256` predates it; version compatibility must remain explicit.

### Sing-box ECH fixture assertion correction

- Updated the advanced TLS preservation test's expected ECH config from the prior invalid placeholder `fixture` to the valid Base64 fixture `AQ==`, matching the input fixture introduced for ECH validation.
- Test-only correction; importer validation and option preservation behavior are unchanged.

## sing-box TLS engine-specific fields and ECH PEM — 2026-12-20

- Official shared TLS documentation distinguishes the Go engine from Apple and Windows engines. Apple/Windows support only the documented common subset; they do not support disable_sni, cipher_suites, curve_preferences, client certificate/key fields, fragment, kernel_tx, kernel_rx, ech, utls, or reality. The importer now rejects those Go-only fields when either non-Go engine is selected rather than retaining unusable settings.
- ECH client config is a PEM line array with block type ECH CONFIGS, not a list of independent Base64 strings. The importer now checks the PEM envelope and Base64 body, allows an empty array/string for DNS discovery, and rejects raw Base64, malformed labels and malformed bodies. It does not decode or semantically validate the ECHConfigList internals.
- Evidence: official sing-box shared TLS docs https://sing-box.sagernet.org/configuration/shared/tls/ and tagged upstream implementation behavior showing pem.Decode with block type ECH CONFIGS.

## sing-box TLS/transport field follow-ups — Steps 81–87 (2026-12-20)

- Step 81: the sing-box v1.14.10 shared TLS schema explicitly limits Apple/Windows engines to common TLS fields; Go-only options are now rejected when a non-Go engine is selected.
- Step 82: outbound ECH config is a PEM line array/string containing one ECH CONFIGS block. The upstream implementation uses PEM decoding and checks the block type. The importer validates the envelope and Base64 payload, not the inner ECHConfigList.
- Step 83: outbound TLS spoof is a whitelisted SNI; the importer rejects empty values, IP literals, whitespace/control characters and overlong names. It does not check privileges or platform availability.
- Steps 84–85: TLS and HTTP/gRPC transport duration fields now use the upstream duration syntax (compound units, fractions, sign, microsecond spellings and the upstream day extension) rather than accepting arbitrary strings.
- Step 86: WebSocket max_early_data is bounded to uint32, matching the v1.14.10 Go option type.
- Evidence: https://sing-box.sagernet.org/configuration/shared/tls/ ; https://sing-box.sagernet.org/configuration/shared/v2ray-transport/ ; tagged v1.14.10 option/tls.go and option/v2ray_transport.go.

## Steps 81–110 — sing-box TLS/transport and Mihomo XHTTP (2026-12-20)

### sing-box 1.14.10

- Outbound TLS engine validation follows the tagged Go option struct and the platform TLS engine's unsupported-field checks. Apple/Windows engine selections reject Go-only fields.
- ECH client config is a PEM block of type ECH CONFIGS, represented as a line array or full string. The importer validates the PEM envelope and Base64 payload; it does not parse the inner ECHConfigList.
- TLS spoof_method is an enum independent of the spoof hostname for the Go engine: an empty spoof disables injection and a method alone remains inert. Apple/Windows reject either non-empty spoof field per tagged ValidateSystemTLSOptions. IP literals are rejected for non-empty spoof SNI.
- TLS handshake/fragment fallback and HTTP/gRPC transport timers use the tagged sing duration syntax, including compound units, fractions, microsecond spellings and the upstream day extension.
- WebSocket max_early_data is uint32. V2Ray HTTPHeader is map[string]Listable[string], so WS/HTTP/HTTPUpgrade header values accept a string or string array while rejecting control characters.
- The QUIC V2Ray transport is a valid empty-options transport in the tagged v1.14.10 option union.
- Source-native TLS flags and nested uTLS/REALITY objects are preserved with their JSON types, including disabled TLS settings. Profile-level log, ntp, certificate, certificate_providers, http_clients, network_namespaces and services sections are archived instead of being mistaken for missing outbounds. Root outbounds accept sing-box type or Xray protocol discriminators.

### Mihomo v1.19.34 XHTTP

- Expanded the VLESS-only xhttp-opts schema to cover the tagged VlessOption/XHTTPOptions and nested reuse/download structures: padding, session/sequence placement, uplink method/data, chunk/range controls, reuse settings, download proxy fields, headers, ALPN and TLS sub-options.
- Numeric range strings are parsed with Mihomo's min-max semantics; positive requirements are applied to POST sizing/intervals, session-length lower bounds and session ID space capacity. The session table alphabet must provide more than 2.1 billion possible IDs; uuid and empty-table modes retain their documented special behavior.
- Reuse max-concurrency and max-connections cannot both be active. Padding placement/key/header/method are gated by x-padding-obfs-mode; x-padding-header is limited to header/queryInHeader placement.
- Download settings validate receive-buffer bounds, port/boolean/list types, ECH Base64 config, certificate/key pairing and REALITY fields. The complete xhttp-opts object is preserved in a namespaced typed option.
- Evidence: https://sing-box.sagernet.org/configuration/shared/tls/ ; https://sing-box.sagernet.org/configuration/shared/v2ray-transport/ ; tagged sing-box v1.14.10 option/tls.go, option/v2ray_transport.go, common/tlsspoof/spoof.go and SagerNet/sing common/json/badoption duration decoder; https://wiki.metacubex.one/en/config/proxies/transport/ ; tagged Mihomo v1.19.34 adapter/outbound/vless.go and transport/xhttp/config.go.

**Implementation status:** Steps 81–110 have source-backed implementation and regression coverage committed. Maintainer formatting, focused package tests, workspace tests and warning-denied Clippy are pending.


### sing-box TLS engine validation precision correction — 2026-12-20

The tagged v1.14.10 common/tls/system_client.go checks effective option values, not mere field presence: empty/false defaults are accepted; enabled ECH/uTLS/REALITY, active fragment/record_fragment, disable_sni, non-empty cipher/curve/client-certificate settings, active kernel TLS and non-empty spoof options are unsupported by Apple/Windows. certificate_public_key_sha256 conflicts with certificate or certificate_path on those engines. The importer now mirrors these conditions. For the Go engine, empty spoof disables injection and spoof_method alone remains inert. Apple/Windows reject either non-empty spoof or spoof_method, matching ValidateSystemTLSOptions. Outbound certificate is Listable[string], so a line array is accepted and preserved. Evidence: tagged https://github.com/SagerNet/sing-box/blob/v1.14.10/common/tls/system_client.go and option/tls.go.

### sing-box TLS default and engine semantics — 2026-12-20

The tagged OutboundTLSOptions.Enabled field is a bool with false as its zero value. A present tls object without enabled:true is therefore inactive; the importer now archives the complete TLS object under tls_config rather than activating TLS implicitly. System TLS engine validation is skipped for disabled TLS. When enabled, Apple/Windows checks are value-based: false/empty unsupported fields are accepted; active unsupported features are rejected. The outbound certificate field is Listable[string], and certificate_public_key_sha256 conflicts with custom certificate material on system engines. Evidence: tagged option/tls.go and common/tls/system_client.go at sing-box v1.14.10.

### Mihomo XHTTP validation correction — 2026-12-20

The public Mihomo transport reference documents only `x-padding-placement` as conditional on `x-padding-obfs-mode`; padding key and method are not gated by that flag, so the importer now accepts them independently while continuing to validate their enum/type and header-placement relationships. `session-length` requires a positive lower bound when `session-table` is non-empty or `uuid`; an empty table leaves the length inactive. UUID mode does not need a generated alphabet-capacity calculation, but still rejects a zero starting length. Reference: https://wiki.metacubex.one/en/config/proxies/transport/ and the MetaCubeX Mihomo XHTTP documentation.


## Local verification follow-up — sing-box profile metadata and ECH fixture

- Root `experimental` is now retained in the sing-box profile archive alongside other profile-level sections. Its settings are preserved as data and are not activated as runtime behavior.
- The advanced outbound TLS fixture now uses the documented PEM `ECH CONFIGS` envelope. A bare Base64 payload is not a valid sing-box ECH `config` line array; this corrects the fixture without relaxing validation.


## Local verification follow-up — sing-box TLS engine and spoof defaults

- The Apple/Windows engine fixture no longer includes `certificate_sha256`, which was added in sing-box 1.15.0 and is outside the importer’s 1.14.10 target. The fixture retains supported common TLS settings; the engine validator continues to reject unsupported active features.
- For the Go engine, an empty `spoof` disables SNI spoofing; `spoof_method` alone does not activate it and remains a valid inert setting. Apple/Windows reject any non-empty `spoof` or `spoof_method`, as required by the tagged system-engine validator.

## XHTTP root-option validation placement correction — 2026-12-20

The Mihomo XHTTP range and session-capacity validators now run against the top-level `xhttp-opts` mapping, where `x-padding-bytes`, `uplink-chunk-size`, POST sizing/intervals, `session-table` and `session-length` are defined. They were previously called from the nested `download-settings` validator, which neither owns those keys nor allows them in its schema; consequently malformed top-level ranges bypassed checks. The validation rules themselves are unchanged: ranges must be ordered/non-negative (and positive where required), session-length must have a positive lower bound, and the selected alphabet's minimum-length space must exceed 2.1 billion. Evidence: https://wiki.metacubex.one/en/config/proxies/transport/.


## Mihomo VMess mKCP and Mekya transport schemas — 2026-12-20

The Mihomo transport reference documents mKCP and Mekya as VMess-only transports. mKCP accepts the typed `uint32` tuning fields (`mtu`, `tti`, uplink/downlink capacity, write/read buffers), a boolean congestion flag, string seed, and the documented packet-header enum (`none`, `srtp`, `utp`, `wechat-video`, `dtls`, `wireguard`; empty header remains accepted as the default). Mekya requires its matching `mekya-opts` object with a URL and supports integer aggregation/request/polling/pool controls plus a nested KCP object using the same mKCP schema. Both complete option objects are retained as typed source options. The importer does not claim that Proxyctl's current adapter can activate these transports.

Evidence: https://wiki.metacubex.one/en/config/proxies/transport/ and Mihomo v1.19.34 API types for `mkcp.Config` and `mekya.Config`.


## Mihomo XHTTP receive-buffer integer boundary — 2026-12-20

The `max-receive-buffer-per-stream` field in both root `xhttp-opts` and nested `download-settings` is bounded to the signed 32-bit range `0..=2147483647`, not the platform-sized Go `int` range. The validator now enforces the documented upper bound at both locations. Evidence: https://wiki.metacubex.one/en/config/proxies/transport/.

## sing-box v1.14.10 outbound DialerOptions and Xray v26.11.9 SocketConfig — 2026-12-20

### sing-box

The source audit is pinned to `SagerNet/sing-box` tag `v1.14.10`, especially `option/outbound.go`, `option/types.go`, and `constant/network.go`.

- `DialerOptions` embeds `AbstractDialerOptions`. The tagged struct defines `detour`, `bind_interface`, `inet4_bind_address`, `inet6_bind_address`, `bind_address_no_port`, `protect_path`, `routing_mark` (`FwMark`, uint32 or base-0 string (decimal, hexadecimal, binary, or octal)), `reuse_addr`, `netns`, `connect_timeout`, `tcp_fast_open`, `tcp_multi_path`, `disable_tcp_keep_alive`, `tcp_keep_alive`, `tcp_keep_alive_interval`, `udp_fragment`, `domain_resolver`, `network_strategy`, `network_type`, `fallback_network_type`, `fallback_delay`, and deprecated `domain_strategy`.
- `DomainResolveOptions` accepts either a server string or an object. The object requires `server` and supports `timeout`, `strategy`, `disable_cache`, `disable_optimistic_cache`, `rewrite_ttl` (uint32), and `client_subnet`.
- v1.14.10 `DomainStrategy` values are empty/`as_is`, `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, and `ipv6_only`. `NetworkStrategy` values are `default`, `fallback`, and `hybrid`. `InterfaceType` values are `wifi`, `cellular`, `ethernet`, and `other`.
- The importer validates these typed fields and retains their source values. `inet4_bind_address` and `inet6_bind_address` are not included in the validation claim because the complete `badoption.Addr` wrapper semantics were not audited here. OS-specific support, referenced tag existence, namespace availability and runtime network behavior are not tested.

Evidence:
- https://github.com/SagerNet/sing-box/blob/v1.14.10/option/outbound.go
- https://github.com/SagerNet/sing-box/blob/v1.14.10/option/types.go
- https://github.com/SagerNet/sing-box/blob/v1.14.10/constant/network.go
- https://sing-box.sagernet.org/configuration/shared/dial/

### Xray

The source audit is pinned to `XTLS/Xray-core` tag `v26.11.9`, `infra/conf/transport_sockopt.go`.

- `SocketConfig` defines signed int32 fields `mark`, `tcpKeepAliveInterval`, `tcpKeepAliveIdle`, `tcpWindowClamp`, `tcpMaxSeg`, and `tcpUserTimeout`; `tcpFastOpen` accepts bool or numeric JSON values.
- String/boolean fields include `tproxy`, `domainStrategy`, `dialerProxy`, `tcpCongestion`, `interface`, `addressPortStrategy`, `acceptProxyProtocol`, `penetrate`, `v6only`, and `tcpMptcp`.
- `domainStrategy` and `addressPortStrategy` are checked against the tagged builder's accepted values. Happy Eyeballs uses bool/uint64/uint32 fields with source defaults. `customSockopt` is an array of string-valued records; `trustedXForwardedFor` is a string array.
- The importer preserves the complete source object. It does not activate privileged socket behavior, verify kernel congestion-control availability, or prove that a particular operating system supports an option.

Evidence:
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_sockopt.go
- https://xtls.github.io/config/transports/sockopt.html



### Structured dial/socket validation follow-ups

- sing-box routing marks now follow Go base-0 integer string prefixes (decimal, `0x`, `0b`, `0o`, and leading-zero octal) and remain bounded to uint32.
- Xray enum fields now reject non-string JSON values rather than accidentally treating failed string extraction as an absent/default value.
- Xray `tcpFastOpen` numeric behavior follows the tagged builder's positive-value clamp to `math.MaxInt32`; values below the int32 minimum are rejected. A regression covers the clamp boundary.
- Additional follow-up commits: sing-box `2a77ff29`, `b3ba0ad0`, `2552a949`; Xray `e86a78c3`, `b9d2e1c0`.

## Xray v26.11.9 TLS and REALITY client security schema — 2026-12-20

Primary source: XTLS/Xray-core tag v26.11.9.

- infra/conf/transport_security.go defines TLSConfig, TLSCertConfig, and outbound REALITY client/server fields. TLS allowInsecure=true now triggers a removed-feature error. Certificate inline data and keys are []string; file paths and usage are strings; OCSP stapling is uint64; one-time loading and chain building are booleans. Unknown certificate usage strings fall back to encipherment, so the importer validates the type but does not reject unknown usage labels.
- TLS fingerprint names are resolved through transport/internet/tls.GetFingerprint. TLS permits the special unsafe value, while nil-returning random presets are not accepted by the TLS builder. REALITY requires a non-nil fingerprint lookup, so unsafe and nil-returning random presets are invalid there. The importer pins the reviewed registry names and preserves the exact source spelling while applying case-insensitive validation.
- pinnedPeerCertSha256 is a comma-separated list of hexadecimal SHA-256 digests; colons are removed before decoding and each decoded digest must be 32 bytes. verifyPeerCertByName is a comma-separated string list.
- echServerKeys uses standard Base64 and is decoded into a sequence of uint16-length-prefixed private-key and ECHConfig records by ConvertToGoECHKeys. The importer checks Base64 and record framing, not the cryptographic key material. echConfigList accepts standard Base64 directly or a DNS resolver URL form handled by ApplyECH (https://, h2c://, or udp://, optionally prefixed by name+).
- ALPN is a StringList; the builder rejects multiple entries when one is fromMitm. Curve preferences are also a StringList. TLS version strings are switched only for 1.0, 1.1, 1.2, and 1.3; unknown strings are ignored by the builder, so the importer preserves unknown string values rather than asserting they are valid negotiated versions.
- REALITY client password is the current alias for legacy publicKey; a non-empty password overwrites publicKey in the upstream builder, while an empty password is treated as absent. The importer accepts the empty-password fallback to publicKey; if both aliases are non-empty but differ, it rejects the ambiguity rather than silently selecting one. Its public key is raw URL-safe Base64 decoding to 32 bytes. shortId is hex decoded into an eight-byte destination and must be at most 16 hex characters. mldsa65Verify uses raw URL-safe Base64 and must decode to 1952 bytes. Empty SpiderX defaults to /; non-empty SpiderX must begin with /.

Evidence:
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_security.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/tls.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/config.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/ech.go


Implementation follow-ups: Xray TLS/REALITY validation `0aac05d1`; empty password alias fallback `73a9cdfe` and `e2aefc72`.


### Xray TLS/REALITY regression fixture correction — 2026-12-20

Updated legacy structured-importer fixtures to use source-valid encodings now required by the Xray v26.11.9 audit: 32-byte raw URL-safe Base64 REALITY public keys, 1952-byte ML-DSA-65 verification material, correctly framed Base64 ECH server-key records, and Base64 ECHConfigList data. Multiple SHA-256 pins are comma-separated; colon separators belong within an individual digest, not between separate digests. These are fixture corrections, not validation relaxations. The SHA-256 pair loop now uses fixed-size slice chunks to satisfy the Rust 1.100 Clippy lint.


Xray fixture follow-up: the advanced TLS fixture's ECH server-key payload now contains a complete uint16-length-prefixed key/config pair (not a truncated record). The REALITY/TLS test checks `pinnedPeerCertSha256` through the established `pcs` mapped option; it is intentionally not duplicated in the namespaced advanced-TLS object. This preserves existing adapter-facing option mapping.

Xray ECH fixture byte-level correction: the minimal framed record `[0,1,1,0,1,2]` is Base64 `AAEBAAEC` (one-byte private key followed by a one-byte ECH config). The previous fixture literal did not encode the complete framing accepted by `valid_xray_ech_server_keys`; both the input and preservation expectation now use `AAEBAAEC`.


## Xray v26.11.9 outbound transport settings audit — Steps 181–210

The audit is pinned to `XTLS/Xray-core` tag `v26.11.9`, primarily `infra/conf/transport_method.go` and `transport/internet/kcp/config.go`.

- WebSocket settings include host, path, string-valued header map, acceptProxyProtocol and uint32 heartbeatPeriod. The builder extracts a Host header case-insensitively only when the independent host is empty; an explicit host wins. The importer retains the original object and emits the effective host/path.
- HTTPUpgrade settings include host, path, string-valued headers and acceptProxyProtocol. The tagged builder rejects Host in the custom headers map, case-insensitively.
- gRPC settings include authority, serviceName, multiMode, signed int32 idle_timeout/health_check_timeout/initial_windows_size, permit_without_stream and user_agent. The builder normalizes non-positive timeouts and negative initial windows to defaults; the importer preserves the source values.
- KCP settings use uint32 numeric fields, a string seed and a raw JSON header field. The tagged builder defaults MTU=1350, TTI=50, cwndMultiplier=1 and maxSendingWindow=2 MiB. It rejects MTU below 21, TTI outside 10..1000, cwndMultiplier below 1, or a zero sending-buffer size (integer maxSendingWindow / MTU). There is no upper MTU bound in this builder.
- KCP header is represented as json.RawMessage in the tagged config; this importer preserves it without claiming to interpret or activate it.

Evidence:
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/kcp/config.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/websocket/config.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/httpupgrade/config.go



## Xray v26.11.9 RAW/TCP header authenticator and removed HTTP transport — 2026-12-20

Primary sources are pinned to XTLS/Xray-core tag `v26.11.9`:

- `infra/conf/transport_internet.go` defines `StreamConfig` with `rawSettings` and `tcpSettings` as aliases for the same `TCPConfig`. If both are supplied, the upstream builder assigns `RAWSettings` over `TCPSettings`; the importer rejects simultaneous aliases to avoid ambiguous source intent.
- `infra/conf/transport_method.go` defines `TCPConfig.header` as raw JSON, loaded by a discriminator with `none` and `http` variants. `acceptProxyProtocol` is boolean. The importer retains false/default values but rejects true for outbound imports because it is listener-side proxy-protocol acceptance rather than an outbound node setting.
- The HTTP authenticator has optional `request` and `response` objects. Request fields are `version`, `method`, `path`, and `headers`; response fields are `version`, `status`, `reason`, and `headers`. Header values and request paths use Xray's custom `StringList`.
- `infra/conf/common.go` implements `StringList.UnmarshalJSON`: a JSON string is split on commas, or a JSON array of strings is accepted. Header maps are `map[string]*StringList`; null/non-string list values fail when the HTTP config is built. The importer validates these forms and archives the complete source TCP settings object. It does not execute header camouflage.
- The same `TransportProtocol.Build()` in `transport_internet.go` returns a removed-feature error for `h2`, `h3`, and `http` (legacy HTTP transport). The importer therefore rejects `h2` and `http` rather than claiming that the old HTTP/2 transport is active. Xray's current StreamConfig no longer has an `httpSettings` field.

Evidence:
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/common.go

## Mihomo v1.19.34 Hysteria2 outbound QUIC options

The tagged adapter/outbound/hysteria2.go defines cwnd, udp-mtu, and handshake-timeout as Go int fields, and the four stream/connection receive-window fields as uint64. The importer validates these source types and preserves their numeric values. It does not impose a uint32 ceiling on the signed integer fields or reject negative values solely on the basis of sign; the source adapter itself passes these values into congestion, MTU, and timeout setup.

The exact quic-go dependency used by Mihomo v1.19.34 is github.com/metacubex/quic-go at 2548683b76f4. Its populateConfig replaces each zero receive-window value independently with the corresponding protocol default. Its validateConfig clamps only MaxStreamReceiveWindow and MaxConnectionReceiveWindow to the QUIC-varint maximum; it does not compare initial and maximum windows. The importer therefore accepts zero values and does not invent initial/max ordering checks. Values remain preserved as source options; no QUIC connection is constructed by the importer.

Evidence:
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria2.go
- https://github.com/MetaCubeX/quic-go/blob/2548683b76f4/config.go
- https://wiki.metacubex.one/en/config/proxies/hysteria2/

## Mihomo v1.19.34 TUIC outbound options

The tagged adapter/outbound/tuic.go defines TuicOption fields including token/uuid/password, ip, heartbeat-interval, ALPN, reduce-rtt, request-timeout, udp-relay-mode, congestion-controller, disable-sni, max-udp-relay-packet-size, fast-open, max-open-streams, cwnd, bbr-profile, certificate/private-key, receive windows, disable-mtu-discovery, max-datagram-frame-size, SNI, ECH options, and the UDP-over-stream extension.

The constructor chooses TUIC v4 when token is non-empty; otherwise it creates v5 from UUID/password. It defaults request-timeout when zero, heartbeat when <= 0, max UDP relay packet size when zero, max-open-streams when zero, cwnd when zero, and max-datagram-frame-size when zero. Receive windows are assigned to quic-go and replaced with TUIC-specific defaults when zero. UDP-over-stream version zero is normalized to the legacy version; only the current and legacy versions are accepted.

The importer validates credential ownership, scalar source types, ALPN string arrays, TLS certificate pairing and ECH structure. Numeric options are checked against the Go int representation rather than imposing positivity constraints that conflict with source defaults. This does not certify runtime usefulness of unusual negative values and does not instantiate a TUIC/QUIC client.

Evidence:
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/tuic.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/docs/config.yaml


TUIC integer decoding regression: YAML positive integers can be represented by serde_yaml as unsigned values even when they fit the tagged Go `int` fields. The importer accepts either signed or unsigned YAML integer representation up to `i64::MAX`, while rejecting floats, strings, and out-of-range values. The UDP-over-stream version enum is normalized through the same safe integer conversion before checking its accepted values. This is a YAML representation detail, not a change to Mihomo's source schema.


## sing-box v1.14.10 OpenVPN client endpoint schema — Steps 331–360

Pinned upstream sources:
- [option/openvpn.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/openvpn.go)
- [protocol/openvpn/client.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/openvpn/client.go)
- [OpenVPN client endpoint documentation](https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/)

- OpenVPNClientEndpointOptions embeds DialerOptions, ServerOptions and common OpenVPN endpoint settings. Its v1.14.10 field inventory includes TLS and static-key modes, one server or an ordered servers list, network selection, tunnel addresses/routes, authentication, TLS material/control-wrap, data-channel and timing options, interface settings, UDP NAT behavior and UDP timeout. The importer validates the nested client schema before archiving the original endpoint object.
- mode defaults to tls; only tls and static_key are accepted. server and servers are mutually exclusive and one must be supplied. A top-level server requires a nonzero uint16 server_port; each servers record requires its own server and port, with an optional per-remote network override.
- Network values follow the tagged enum udp, udp4, udp6, tcp, tcp4, tcp6; each remote can override the top-level network. Address and route fields use listable IP prefixes. Peer-address fields are IP literals and are family-specific.
- TLS mode requires a tls object and rejects active static-key, key-direction and legacy cipher fields. Static-key mode rejects TLS, username/password authentication, pull behavior, TLS renegotiation/handshake settings and TLS data-cipher fields; it requires static key material plus tunnel addresses and matching peer addresses for each configured IP family.
- Outbound TLS fields are typed against OpenVPNOutboundTLSOptions, including listable inline material/fingerprints, path strings, certificate enums/version bounds and nested control-wrap. A control-wrap key is required when a wrap type is selected; direction is meaningful only for tls_auth. remote_certificate_eku and remote_certificate_tls conflict in the tagged client builder.
- udp_mapping and udp_filtering are the three tagged NAT behavior enums. udp_timeout accepts an unsigned 32-bit seconds value or a duration string. The endpoint's on_demand field was added in sing-box 1.15.0 and is deliberately rejected by the v1.14.10 strict allowlist.
- The importer archives the complete endpoint in sing-box.endpoints; it does not flatten it into a ProxyNode, load certificate/key files, execute OpenVPN, create interfaces/routes, or activate system-level behavior. The existing generic dialer validator does not fully interpret the custom inet4_bind_address/inet6_bind_address wrappers; those remain retained source values rather than a complete semantic validation claim.


## sing-box v1.14.10 WireGuard endpoint schema — Steps 361–390

Pinned upstream sources:
- [option/wireguard.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/wireguard.go)
- [protocol/wireguard/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/wireguard/endpoint.go)
- [transport/wireguard/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/transport/wireguard/endpoint.go)
- [WireGuard endpoint documentation](https://sing-box.sagernet.org/configuration/endpoint/wireguard/)

- The tagged WireGuardEndpointOptions fields are system, name, uint32 MTU, listable local address prefixes, private key, uint16 listen port, peer list, duration-valued UDP timeout, UDP mapping/filtering enums, uint32 UDP NAT maximum, Go-int worker count, and embedded DialerOptions. The importer validates these source field types and preserves the complete endpoint object.
- Each peer contains optional endpoint address/port, public key, optional pre-shared key, listable allowed-IP prefixes, uint16 persistent keepalive, and a byte-array reserved field. The tagged endpoint constructor requires non-empty allowed IPs for every configured peer and accepts reserved bytes only when the supplied length is exactly three. WireGuard keys are standard Base64 and decode to 32-byte key material before being passed to wireguard-go.
- The endpoint constructor rejects a non-empty detour together with a nonzero listen port. MTU zero is a source default (1408); worker count remains a source Go int, and zero is preserved for the runtime's default behavior.
- UDP NAT mapping/filtering use the endpoint-independent, address-dependent, and address-and-port-dependent enum values. The v1.14.10 schema does not contain later gso or on_demand fields; the strict allowlist rejects them.
- This is source-schema validation and archival only. The importer does not read or activate a system interface, create a WireGuard device, install routes, resolve peer domains, or establish a tunnel. Common custom dialer address wrappers remain preservation-only, as in the earlier endpoint audit.


## sing-box v1.14.10 Tailscale endpoint schema — Steps 391–420

Pinned upstream sources:
- [option/tailscale.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/tailscale.go)
- [protocol/tailscale/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/tailscale/endpoint.go)
- [option/inbound.go at v1.14.10 — UDPTimeoutCompat](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/inbound.go)

- Tailscale endpoint options embed DialerOptions and include state directory, auth key, control URL, ephemeral mode, hostname, route acceptance, exit-node settings, advertised routes/tags, listener and DERP relay ports/endpoints, system-interface settings, UDP timeout, SSH server settings, and Taildrop directory.
- Advertised routes are arrays of netip.Prefix values. The endpoint constructor rejects default routes (0.0.0.0/0 and ::/0); advertise_exit_node cannot be combined with a non-empty exit_node.
- Advertise tags are listable strings. Relay static endpoints are arrays of netip.AddrPort values. SSH server accepts either a boolean or a strict object containing enabled, disable_pty, disable_sftp, and disable_forwarding.
- UDPTimeoutCompat accepts an unsigned 32-bit integer interpreted as seconds or the common duration string representation. Ports are uint16 and system_interface_mtu is uint32.
- This is strict source-schema validation and archival only. The importer does not authenticate to a tailnet, start a Tailscale daemon, create interfaces, advertise routes, accept routes, enable SSH, or create Taildrop state. Runtime platform/security-feature availability is not certified.


## sing-box v1.14.10 OpenConnect client endpoint schema — Steps 421–450

Pinned upstream evidence:
- [OpenConnect option types, sing-box v1.14.10](https://pkg.go.dev/github.com/sagernet/sing-box/option@v1.14.10)
- [option/openconnect.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/openconnect.go)
- [protocol/openconnect/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/openconnect/endpoint.go)
- [OpenConnect endpoint documentation](https://sing-box.sagernet.org/configuration/endpoint/openconnect/)

The v1.14.10 option model embeds DialerOptions and defines a required server URL; flavor enum; username/password/auth-group/cookie; token, mobile, CSD, HIP, TNCC and Fortinet host-check nested objects; DTLS, compression, IPv6, keepalive, PFS, MTU, DPD/reconnect/TNCC timing, queue and insecure-crypto settings; TLS trust/client/MCA material; and authentication form-entry overrides. The tagged type uses uint16 for dtls_local_port, uint32 for MTU/base MTU/queue length/UDP NAT maximum, uint64 for token counter, and duration wrappers for UDP timeout and timing fields.

- The server URL defaults to https when no scheme is supplied; user information, query and fragment are unsupported. The documented flavor values are anyconnect, gp, fortinet, f5, pulse and nc.
- A configured token requires a recognized mode and exactly one of secret or secret_path. The token counter is an unsigned 64-bit value. Mobile identity requires platform_version, device_type and device_unique_id together.
- CSD/HIP expose wrapper paths. TNCC has typed wrapper/device/user-agent/machine-identification fields and certificate records. Fortinet host-check contains two strings.
- TLS supports listable peer fingerprints and CA material plus path alternatives; client certificate/key and MCA certificate/key must each be configured as pairs. Inline material conflicts with its corresponding path.
- Form entries match by submission_key or by form_id plus name; promote conflicts with value. OpenConnect docs also specify compression_disabled conflicts with compression_mode=all, tcp_keep_alive_enabled conflicts with disable_tcp_keep_alive, and non-negative DPD/reconnect/TNCC durations. MTU and base_mtu are bounded at 65535.
- on_demand is documented as added in sing-box 1.15.0 and is not part of the v1.14.10 option struct; the strict allowlist rejects it.
- This importer validates the source structure and selected documented cross-field constraints, then archives the complete endpoint. It does not authenticate, launch OpenConnect, invoke CSD/HIP/TNCC wrappers, create a tunnel interface, or change host routes/DNS. It does not verify PEM material, certificate fingerprints, token secrets, or server reachability.


## sing-box v1.14.10 OpenVPN server endpoint schema — Steps 451–480

Pinned upstream sources:
- [option/openvpn.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/openvpn.go)
- [protocol/openvpn/server.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/openvpn/server.go)
- [protocol/openvpn/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/openvpn/endpoint.go)
- [OpenVPN Server endpoint documentation](https://sing-box.sagernet.org/configuration/endpoint/openvpn-server/)

- The server option model embeds ListenOptions and common OpenVPN endpoint settings. It includes mode/network, remote peer settings for UDP static-key mode, max_clients, address pools, peer addresses, topology, duplicate-CN policy, username/password users, static key material, inbound TLS, data-channel cipher settings, MSS/replay controls, pushed routes/DNS/search domains/DHCP options, keepalive and renegotiation timing.
- The tagged constructor defaults mode to TLS, network to UDP, MTU to the OpenVPN transport default, and topology to subnet in TLS mode or p2p in static-key mode. Address pools are required, valid, and limited to one IPv4 and one IPv6 prefix. TLS mode requires TLS options and rejects static-key-only fields; static-key mode rejects TLS, users, duplicate-CN, push, TLS timing/renegotiation and TLS data-cipher fields.
- Static-key mode requires exactly one inline/path static key source, validates key direction, requires a peer address for each configured IP family and rejects a peer address without its matching local address. UDP static-key mode requires remote plus nonzero remote_port; TCP static-key mode rejects those fields. max_clients is 0 or 1 in static-key mode and has a documented maximum of 16,777,215.
- TLS mode requires server certificate and private key material, with inline/path exclusivity. Client certificate verification policy is require/optional/none; require/optional need client CA material or peer fingerprints. TLS control-wrap supports tls_auth/tls_crypt/tls_crypt_v2, requires a key when configured, restricts direction to tls_auth and force_cookie to tls_crypt_v2. remote_certificate_eku conflicts with explicit remote_certificate_tls.
- Push options include listable routes, DNS addresses, search domains, DHCP strings, redirect-gateway flags, DNS server records and ping durations. Each modern DNS server requires an addresses list; addresses may be IP literals or IP:port (IPv6 with brackets), with DNSSEC and transport enums. The importer validates shape and type but does not resolve or contact DNS servers.
- The endpoint constructor creates a listener and OpenVPN server, and its Start path starts the tunnel device. Import-time validation must never invoke these paths. The importer archives the complete endpoint and must not bind sockets, authenticate clients, create interfaces/routes, push settings, or activate system networking.


Implementation checkpoint: `valid_singbox_openvpn_server_endpoint` now applies the nested validator during endpoint archival. The validator covers the tagged listener fields, OpenVPN shared endpoint settings, TLS/static-key ownership, address-family cardinality, user record types, server TLS material and verification policy, control-wrap constraints, pushed routes/DNS and DNS server records, cipher/replay/MSS/timing fields, and source integer bounds. `UDPTimeoutCompat` accepts uint32 seconds or a duration string. Pushed DNS address targets accept IP literals or socket addresses with nonzero ports. A focused regression archives TLS and static-key fixtures and rejects malformed/conflicting variants. This does not start the endpoint or perform any listener, tunnel, route, or authentication action.


## sing-box v1.14.10 Cloudflare Origin CA certificate provider

Official upstream sources:
- `option/origin_ca.go` defines `CloudflareOriginCACertificateProviderOptions`: listable `domain`, `data_directory`, `api_token`, `origin_ca_key`, `request_type`, `requested_validity`, and `http_client`.
- `service/origin_ca/service.go` normalizes hostnames by trimming whitespace/trailing dots, lowercasing, rejecting empty/IP hostnames, allowing only a single leading `*.` wildcard with a multi-label suffix, de-duplicating and sorting. It requires at least one domain and exactly one non-empty credential source: API token or Origin CA key.
- Request type is case-insensitive on decode and limited to `origin-rsa` / `origin-ecc`, defaulting to RSA. Requested validity is a uint16 enum: 0, 7, 30, 90, 365, 730, 1095, or 5475 days; zero selects the 5475-day default.
- `http_client` accepts a shared-client tag string or an inline HTTP client object. The v1.14.10 object supports engines `go` / `apple`, versions 0–3 (zero defaults to HTTP/2), headers with listable string values, HTTP/2 or QUIC-specific fields by version, outbound TLS, and common DialerOptions. The upstream Apple engine excludes HTTP version selection/fallback and HTTP2/QUIC-specific fields.
- The provider constructor resolves an HTTP transport, and the Start path can load/store private keys and certificates, call Cloudflare's API, and renew certificates. Importer validation only archives configuration; it must not resolve credentials, issue network requests, generate keys, write certificate data, or run renewal.

Implementation checkpoint: a strict validator is now applied to `cloudflare-origin-ca` entries in top-level `certificate_providers`. It validates hostname/domain list shape and wildcard/IP restrictions, exactly-one credential source, request type and validity enums, and the inline/shared HTTP-client envelope including version-specific fields and typed nested TLS options. ACME and Tailscale provider entries retain their existing archival behavior with basic discriminator/tag validation. Runtime provider behavior remains outside the importer.


## sing-box v1.14.10 ACME and Tailscale certificate providers — Steps 511–540

Pinned sources:
- `option/acme.go`, `option/certificate_provider.go`, `option/tls_acme.go`
- `protocol/tailscale/certificate_provider.go`
- [ACME provider documentation](https://sing-box.sagernet.org/configuration/shared/certificate-provider/acme/)
- [Tailscale provider documentation](https://sing-box.sagernet.org/configuration/shared/certificate-provider/tailscale/)
- [DNS-01 challenge documentation](https://sing-box.sagernet.org/configuration/shared/dns01_challenge/)
- [HTTP client documentation](https://sing-box.sagernet.org/configuration/shared/http-client/)

ACME provider fields include listable required domains, storage/default-server/email/provider/account-key strings, HTTP/TLS-ALPN challenge toggles, uint16 alternate ports, external-account key ID/MAC key, DNS-01 challenge, key type enum (ed25519/p256/p384/rsa2048/rsa4096), profile, and shared/inline HTTP client. DNS-01 has common duration/resolver/override-domain fields and provider-discriminated AliDNS, Cloudflare and ACME-DNS credentials. The ACME docs identify ZeroSSL's EAB/email/account-key requirements and the HTTP/DNS challenge behaviors; importer validation checks structural types and enums without attempting provider authentication or issuance.

Tailscale certificate provider requires a non-empty endpoint tag referring to a Tailscale endpoint. Its constructor resolves that endpoint and its Start path obtains a local Tailscale client; importer only checks the strict provider envelope and archives it. It does not resolve endpoint dependencies or initialize Tailscale.

Implementation checkpoint: ACME and Tailscale provider types now have dedicated strict validation in top-level `certificate_providers`, complementing Cloudflare Origin CA validation. ACME validates domain list shape, challenge and provider-specific option schemas, key type, external-account object, alternate ports, and HTTP-client compatibility. Tailscale requires a non-empty endpoint reference. All provider records remain profile-only.


## sing-box v1.14.10 shared HTTP-client registry and versioned schema — Steps 541–570

Pinned upstream sources:
- `option/http.go` defines `HTTPClient` and `HTTPClientOptions`, including string references and inline objects.
- `option/outbound.go` defines the embedded DialerOptions and domain-resolver representation.
- `option/tls.go` defines outbound TLS options.
- `option/options.go` enforces required and unique tags for top-level HTTP clients.
- [HTTP Client documentation](https://sing-box.sagernet.org/configuration/shared/http-client/), [HTTP2 fields](https://sing-box.sagernet.org/configuration/shared/http2/), [QUIC fields](https://sing-box.sagernet.org/configuration/shared/quic/), and [Dial fields](https://sing-box.sagernet.org/configuration/shared/dial/).

HTTP client version 0/2 uses HTTP/2 fields; version 1 accepts neither HTTP/2 nor QUIC fields; version 3 replaces HTTP/2 fields with QUIC initial-packet-size and path-MTU-discovery settings. The shared validator enforces these mutually exclusive field groups. Apple engine does not support an explicit version, disable_version_fallback, HTTP2/QUIC fields, or TLS options outside the documented subset. Headers use listable string values. TLS now reuses the structured sing-box outbound TLS validator; dial fields reuse the common DialerOptions validator. Top-level `http_clients` entries require unique non-empty tags, and certificate-provider tags follow the upstream duplicate-tag/default-index behavior.


## sing-box v1.14.10 root certificate, logging, NTP and network-namespace sections — Steps 571–600

Pinned sources: `option/certificate.go`, `option/options.go`, `option/ntp.go`, `option/netns.go`, and the corresponding certificate, NTP and network-namespace documentation.

- Root `certificate` accepts store values system (default/empty), mozilla, chrome or none; certificate PEM lines, certificate paths and certificate-directory paths are listable strings.
- Root `log` supports disabled, level (trace/debug/info/warn/warning/error/fatal/panic), output and timestamp.
- Root `ntp` requires a server string, supports uint16 server_port, enabled/write_to_system booleans, duration interval and common DialerOptions.
- Root `network_namespaces` is a discriminated array. Default/omitted type requires tag and path; unshare requires tag and optionally pid_file. Tags must be unique. The importer validates and archives these options only; it does not open or create namespaces, write pid files, or change process network context.


## sing-box v1.14.10 service registry envelope — Steps 601–630

Pinned sources: `option/service.go`, `include/registry.go`, `include/tailscale.go`, `include/tailscale_stub.go`, `include/quic.go`, `include/oom_killer.go`, and `include/usbip.go`.

The core service registry includes `api`, `resolved`, and `ssm-api`; build-tag-dependent registrations include `hysteria-realm` (QUIC), `derp` (Tailscale), and `usbip-server`/`usbip-client` (USB/IP); `oom-killer` is registered by the default include path. CCM and OCM are explicitly removed in v1.14.10 and their option decoding returns errors. The importer validates the service array and strict type/tag envelope, recognizes the upstream registered service type set, rejects removed/unknown types, and archives the complete option payload. Service-specific nested option schemas remain envelope-only and are not claimed as validated. Build-tag presence and runtime/platform support are not inferred.


## sing-box v1.14.10 experimental root options — Steps 631–660

Pinned sources: `option/experimental.go`, `option/debug.go`, and the experimental cache-file, Clash API and V2Ray API documentation.

- Experimental root object is strict and contains optional `cache_file`, `clash_api`, `v2ray_api`, and `debug`.
- Cache file validates enabled/store booleans, path/cache ID strings and RDRC timeout duration; deprecated `store_rdrc` remains accepted by the v1.14.10 option struct.
- Clash API validates controller/UI/download/detour/secret/default-mode strings, listable CORS origins, private-network boolean and deprecated cache-related fields with their original scalar types.
- V2Ray API validates listen and nested stats enabled/inbound/outbound/user string arrays.
- Debug validates listen/trace strings, signed integer GC/stack/thread controls, panic/OOM booleans and memory-limit string/unsigned numeric representation.
- These sections are profile configuration only; importer does not start listeners, expose APIs, create cache files, or change process debug/runtime settings.


## sing-box v1.14.10 DNS root and transport registry envelope — Steps 661–690

Pinned sources: `option/dns.go`, `include/registry.go`, `include/quic.go`, and the Tailscale/OpenConnect/OpenVPN include files.

The DNS root schema includes servers, rules, final server, reverse_mapping and DNS client options (strategy, timeout, cache flags/capacity, optimistic mode and client subnet). The importer validates these root scalar/object shapes and the server registry discriminators: tcp, udp, tls, https, hosts, local, mdns, fakeip, resolved, quic, dhcp, tailscale, openconnect and openvpn. The legacy empty/legacy transport and unknown type are rejected. DNS server-specific nested option objects and DNS rule semantics remain archived without claiming full nested schema validation; build-tag availability is not inferred.


## sing-box v1.14.10 route root schema — Steps 691–720

Pinned sources: `option/route.go`, `option/outbound.go`, and the v1.14.10 Route / Route Rule / Rule Action documentation.

The root route schema now validates strict top-level keys, GeoIP/Geosite legacy object shapes, rule and rule-set arrays as object envelopes, final/default interface/default HTTP-client strings, process/neighbor/interface flags, listable DHCP lease paths, firewall mark numeric/base-prefixed forms, default domain resolver, default network strategy/type/fallback type and fallback delay. It rejects default_network_strategy combined with default_interface, matching the documented conflict. Individual route-rule, rule-set, and action semantics remain preserved as nested profile data and are not claimed as fully validated.


## Share-link URI path preservation — Steps 721–750

The generic URI parser previously retained authority, userinfo, query parameters and fragment/name, but silently dropped non-root path segments. It now stores a non-root parsed path in the source-native `uri_path` option entry, preserving percent-encoded path text. Query entries remain ordered and repeated; a same-named query option remains a separate ordered entry. This does not claim that a particular protocol's path is semantically understood or executable.


## Share-link SOCKS URI scheme semantics — Steps 751–780

The generic parser now preserves explicit SOCKS5 identity for `socks5://` and `socks5h://` as `socks_version=5`; `socks5h://` additionally retains `remote_dns=true`. `socks4://` and `socks4a://` remain distinguished by their existing `socks_version` values. Semantics were cross-checked against the official curl `CURLOPT_PROXY` documentation: SOCKS4a and SOCKS5h send hostnames for proxy-side resolution, while SOCKS4 and SOCKS5 resolve locally. The importer records source semantics only; it does not claim that every destination adapter consumes these fields.


## NaiveProxy share-link defaults — Steps 781–810

The NaiveProxy URI specification describes `naive+https` and `naive+quic`, basic-auth userinfo, optional port defaulting to 443, query options such as padding/extra-headers, and a descriptive fragment. The generic URI parser now supplies port 443 for those two schemes when omitted, while preserving explicit ports and retaining query values (including encoded extra-header line breaks) as ordered source-native options. It does not interpret padding/extra-headers into runtime flags or construct NaiveProxy chains.


## Hysteria 2 and Hysteria Realms URI semantics — Steps 811–840

Pinned evidence:
- [Official Hysteria 2 URI Scheme](https://www.hy2.app/docs/developers/URI-Scheme/)
- [v2rayN Hysteria2Fmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/Hysteria2Fmt.cs)
- [v2rayN HyRealm model and tests](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Models/Dto/HyRealm.cs)

The standard `hysteria2://` and `hy2://` schemes default to port 443 when omitted; explicit `:0` remains invalid. Hysteria Realm URIs use `hysteria2+realm` (HTTPS, default 443) or `hysteria2+realm+http` (HTTP, default 80). In Realm mode, userinfo is the rendezvous token, the path is the realm name, and the Hysteria password is supplied separately in the `auth` query parameter. The parser now preserves the token as `realm_token`, maps query auth into the secret field, retains realm path and repeated STUN values, and rejects incomplete Realm links missing token, realm name or auth. This is source-level URI preservation only; no Realm rendezvous or Hysteria connection is attempted.


## Hysteria 2 URI multi-port authority support — Steps 841–870

The official Hysteria 2 URI scheme permits the authority port component to contain comma-separated individual ports and ranges (for example `1234,5000-6000,7044,8000-9000)); Realm mode explicitly does not support this syntax. The parser now parses/validates individual ports and ascending ranges, uses the first range's starting port for the required normalized numeric `ProxyNode.port`, and preserves the complete authority value in `uri_server_ports`. IPv6 authorities are supported. Invalid empty members, zero/out-of-range ports, malformed ranges and Realm multi-port authorities are rejected. The importer emits a compatibility warning because a target adapter must explicitly consume `uri_server_ports` to implement port hopping; otherwise only the first port is usable.


## Base64-encoded share-link subscriptions — Steps 871–900

Evidence: [v2rayN subscription documentation](https://github.com/2dust/v2rayN/wiki/Description-of-subscription) documents protocol-standard share links in subscription content; [v2rayN SubscriptionHandler](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/SubscriptionHandler.cs) explicitly detects and Base64-decodes the downloaded main subscription before combining additional subscription content.

The share-link importer now detects and imports Base64-encoded newline-delimited proxy links, supporting standard and URL-safe Base64 with or without padding and line-wrapped whitespace. Decoding is attempted only when the original text contains no recognized proxy scheme, and decoded text must contain at least one recognized scheme. The resulting document format is recorded as `share-link-base64-subscription`; direct plain-text links remain `share-link-list`. Input limits are checked before decoding and decoding is capped at 32 MiB. This is local-file/text decoding only: no subscription URL is fetched, no gzip decompression is attempted, and no refresh/merge lifecycle is provided.


## v2rayN internal share-link format — Steps 901–930

Pinned evidence:
- [v2rayN subscription/internal-link specification](https://github.com/2dust/v2rayN/wiki/Description-of-subscription)
- [v2rayN InnerFmt parser](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/InnerFmt.cs)
- [ProfileItem](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Models/Entities/ProfileItem.cs), [ProtocolExtraItem](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Models/Entities/ProtocolExtraItem.cs), [TransportExtraItem](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Models/Entities/TransportExtraItem.cs), [EConfigType](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Enums/EConfigType.cs), and [ECoreType](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Enums/ECoreType.cs).

The importer now parses `v2rayn://<config-type>/<URL-safe-base64-json>` with ConfigVersion 4 and checks the path discriminator against numeric ConfigType. It accepts the documented ProfileItem scalar fields, optional Xray/sing-box CoreType, and object or flattened-JSON-string ProtoExtra/TransportExtra forms. It normalizes common identity, TLS, transport and FinalMask fields while preserving full extension objects as `v2rayn_proto_extra` and `v2rayn_transport_extra`. It validates required VMess/VLESS IDs, Shadowsocks password/method, TUIC user/password, and Reality public key. It deliberately does not preserve or trust IndexId for graph links. Custom, outbound file-backed, policy-group and proxy-chain records are rejected because the normalized ProxyNode model cannot safely represent their graph/file semantics; no external file is written. Only Xray and sing-box CoreType values are accepted.


## AnyTLS peer-to-SNI compatibility alias — Steps 931–960

Compatibility evidence: [v2rayN issue #9803](https://github.com/2dust/v2rayN/issues/9803) documents subscription links using `anytls://.../?peer=<server-name>` and the expectation that `peer` is the TLS SNI. The generic AnyTLS URI parser now adds an `sni` option from the last non-empty `peer` value when no non-empty explicit `sni` is supplied. The original `peer` entry remains preserved. An explicit `sni` takes precedence when both are present; neither value is dropped. This is a compatibility alias, not a claim that `peer` is part of an official AnyTLS URI standard.


## WireGuard share-link query aliases — Steps 961–990

Pinned evidence: [v2rayN WireguardFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/WireguardFmt.cs) reads publickey, presharedkey, reserved, address, mtu, dns and fm query fields; it places the private key in URI userinfo. The generic importer now canonicalizes publickey/privatekey, address/localAddress, presharedkey, keepalive/persistentKeepaliveInterval and fm aliases case-insensitively. FinalMask JSON is parsed into structured data. Public/private keys are moved into SecretString-backed identity/secret fields and removed from option entries; preshared key, address, DNS, MTU, reserved bytes and keepalive remain preserved as options. Repeated query entries remain ordered. This does not activate a WireGuard device or validate cryptographic keys.


## ShadowsocksR URI decoding and defaults — Steps 991–1020

Pinned evidence:
- [SSR QR-code scheme](https://github.com/shadowsocksrr/shadowsocks-rss/wiki/SSR-QRcode-scheme)
- [Potatso ShadowsocksR URI documentation](https://potatso.com/docs/protocols/shadowsocksr/)

The SSR payload is URL-safe Base64; its inner structure has six colon-separated fields and optional `/?` query. The protocol defaults to `origin` and obfs defaults to `plain` when their fields are empty. Password is separately Base64-encoded. The parser now strips exactly one trailing slash delimiter so standard-Base64 passwords ending in `/` are not truncated. Query values are form-decoded once, then Base64-decoded for remarks, obfs/protocol parameters, group, and Over-TLS domain/path fields. A second percent-decoding pass was removed to prevent double decoding. Group remains subscription metadata and is not placed on the node. Newer Over-TLS flags/client ID and UDP/UOT options remain preserved as source-native strings.


## Shadowsocks SIP003 plugin options — Steps 1021–1050

Pinned source: [SIP002 URI Scheme](https://github.com/shadowsocks/shadowsocks-org/wiki/SIP002-URI-Scheme). SIP002 specifies the plugin query parameter and uses the TOR_PT_SERVER_TRANSPORT_OPTIONS-style syntax; colons, semicolons, equals signs and backslashes inside plugin values are escaped with backslashes.

The SS parser now percent-decodes URI query components once without converting literal plus to space. It retains the raw `plugin` entry and additionally records `plugin_name` plus ordered structured `plugin_options` entries. Escaped delimiters are unescaped; key/value options are represented as string values and bare flags as boolean true. Repeated plugin parameters remain separate entries. Malformed/dangling escapes and empty option keys are rejected. No plugin executable is loaded or invoked.


## SIP008 custom fields and extension preservation — Steps 1051–1080

Pinned source: [official SIP008 Online Configuration Delivery specification](https://shadowsocks.org/doc/sip008.html) and [SIP008ext proposal](https://github.com/shadowsocks/shadowsocks-org/issues/168).

SIP008 requires version 1 and a servers array, with optional bytes_used/bytes_remaining; bytes_remaining is only valid when bytes_used is present. The specification explicitly permits custom fields at root and server level. The importer continues accepting legacy documents with an omitted version for compatibility, but rejects an explicitly unsupported version, malformed counters and bytes_remaining without bytes_used. Server IDs are valid UUIDs when present; duplicate IDs are rejected case-insensitively. The full SIP008 root object, including unknown root/server custom fields and SIP008ext protocol arrays, is archived as profile data. The importer converts only the standard Shadowsocks `servers` array; non-empty extension `*_servers` arrays are preserved and reported as skipped rather than silently discarded.


## Standard VMess URI links — Steps 1081–1110

Pinned evidence:
- [Xray-core VMess share-link discussion](https://github.com/XTLS/Xray-core/discussions/716)
- [v2rayN VmessFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/VmessFmt.cs)
- [v2rayN VMess URI tests](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib.Tests/Fmt/VmessFmtTests.cs)
- [v2rayN VMess security list](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Global.cs)

The parser now supports both legacy Base64 JSON `vmess://` links and standard `vmess://uuid@host:port?...#name` links. Standard URI query values are percent-decoded once with literal plus preserved. The `encryption` parameter is VMess cipher security, distinct from `security` transport TLS/REALITY; the v2rayN supported values are aes-128-gcm, chacha20-poly1305, auto, none and zero. Missing/unknown encryption follows v2rayN behavior and normalizes to auto, retaining an unknown source value separately. SNI, ALPN, fingerprint, transport host/path and other query values remain source-native options.


## VLESS URI normalization and defaults — Steps 1111–1140

Pinned evidence: [v2rayN BaseFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/BaseFmt.cs), [v2rayN Global transport/security constants](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Global.cs), and the [Xray-core VMess/VLESS URI discussion](https://github.com/XTLS/Xray-core/discussions/716).

The generic VLESS URI parser now defaults missing/empty encryption to `none`, maps `type=tcp` to normalized `network=raw`, recognizes v2rayN's raw/xhttp/kcp/grpc/ws/httpupgrade/xdrive transport names, and falls back unknown types to raw while retaining the original in `source_type`. It applies source-client defaults for raw/KCP header type, WS/HTTPUpgrade/XHTTP path, and gRPC mode. It adds canonical transport aliases for header type, gRPC service/authority, KCP seed/MTU and XHTTP mode/extra, while retaining every original query entry. This does not claim that every target adapter supports each transport.


## Trojan URI TLS and transport options — Steps 1141–1170

Pinned evidence: [v2rayN TrojanFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/TrojanFmt.cs) and shared [BaseFmt URI query handling](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/BaseFmt.cs).

Trojan share links now use the same source-client transport normalization as VLESS: default raw network, TCP-to-raw alias, supported transport allowlist with unknown fallback to raw/source_type, header/path/gRPC defaults, and canonical transport aliases. Trojan's `allowInsecure=1` and `insecure=1` aliases add normalized boolean `insecure=true`; original query values remain preserved. TLS/REALITY, SNI, ALPN, fingerprint, public-key, short-ID, ECH, certificate pin and FinalMask query fields remain retained. No TLS connection is attempted.


## TUIC URI TLS and credential options — Steps 1171–1200

Pinned evidence: [v2rayN TuicFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/TuicFmt.cs) and shared [BaseFmt URI query handling](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/BaseFmt.cs).

TUIC URI userinfo is split once into UUID/username and password, retained in identity/secret fields. The parser applies shared TLS/REALITY, SNI, ALPN, fingerprint, public-key, short-ID, ECH, certificate-pin and FinalMask query normalization, and maps `allow_insecure=1` to boolean `insecure=true`. `congestion_control` remains a source-native option. The original query values remain preserved; no QUIC/TUIC connection is attempted.


## Hysteria 2 URI option aliases — Steps 1201–1230

Pinned evidence: [v2rayN Hysteria2Fmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/Hysteria2Fmt.cs).

The parser now maps `insecure=1` to boolean `insecure=true`; maps `pinSHA256` to `cert_sha256` when `pcs` is absent; and follows v2rayN behavior by enabling insecure when that fallback pin is used. Explicit `pcs` takes precedence over `pinSHA256` and does not itself imply insecure. `obfs-password`, `mport`, and Gecko packet-size options receive canonical aliases; colon separators in mport are normalized to hyphens. When `obfs=gecko`, absent minimum/maximum packet sizes default to 512/1200. Original URI query entries remain preserved. No certificate pin is verified and no Hysteria connection is made.


## Hysteria v1 URI defaults and compatibility — Steps 1231–1260

Pinned source: [official Hysteria v1 URI Scheme](https://v1.hysteria.network/docs/uri-scheme/).

The Hysteria v1 URI scheme uses query `auth`, optional `protocol` defaulting to `udp`, required positive `upmbps`/`downmbps`, optional `peer` (TLS SNI), `insecure=1`, ALPN, and optional `obfs=xplus` with `obfsParam`. The parser now applies the udp default, normalizes `peer` to SNI, bandwidth and obfs aliases, and maps insecure=1 to boolean true. It also accepts common `up`/`down` aliases. The importer warns when required bandwidth is missing/non-positive or protocol/obfs values are outside the documented set; source values remain preserved. Hysteria v1 is distinct from Hysteria2, and no QUIC connection is attempted.


## SOCKS URI aliases and v2rayN legacy Base64 links — Steps 1261–1290

Pinned evidence: [v2rayN SocksFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/SocksFmt.cs) supports both a direct URI userinfo form and a legacy `socks://<Base64(username:password@host:port)>` form. The importer now defaults generic `socks://` to SOCKS5, retains explicit socks4/socks4a/socks5/socks5h distinctions, and imports the legacy Base64 payload with URL-safe or standard Base64. Legacy credentials are stored in identity/secret fields, server/port and fragment are retained, and malformed payloads are rejected. The importer does not infer a SOCKS4 variant from the legacy v2rayN format.


## HTTP and HTTPS proxy URI defaults — Steps 1291–1320

The generic URI parser now distinguishes `http://` and `https://` proxy URLs explicitly: HTTP defaults to port 80 and records `tls=false`; HTTPS defaults to port 443 and records `tls=true`. An explicit `tls` query parameter takes precedence over the scheme-derived default. Credentials remain in identity/secret fields, and query/fragment values are preserved. This follows the registered HTTP/HTTPS URI default-port semantics; no HTTP proxy connection is attempted.


## Shadowsocks URI credential and authority edge cases — Steps 1321–1350

Pinned source: [SIP002 URI Scheme](https://github.com/shadowsocks/shadowsocks-org/wiki/SIP002-URI-Scheme).

The SS parser now accepts case-insensitive scheme spelling, validates non-empty bounded method/password values and rejects control characters in credentials. It continues supporting standard/URL-safe Base64 with or without padding, percent-encoded userinfo, whole-payload Base64, bracketed IPv6, password values containing colons, literal-plus fragment semantics, and SIP003 plugin query parsing. No cipher execution or plugin loading occurs.


## ShadowsocksR URI validation and scheme casing — Steps 1351–1380

The SSR parser now treats scheme spelling case-insensitively and validates method/password bounds and control characters, in addition to the earlier origin/plain defaults, Base64 trailing-delimiter handling, and one-pass query decoding. It continues to require a nonzero uint16 port and preserve protocol/obfs parameters without claiming plugin execution.


## Userinfo credential preservation and AnyTLS defaults — Steps 1381–1410

Pinned evidence:
- [v2rayN TrojanFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/TrojanFmt.cs)
- [v2rayN Hysteria2Fmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/Hysteria2Fmt.cs)
- [v2rayN AnyTLS format](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/AnytlsFmt.cs)
- [Hysteria2 URI scheme](https://v2.hysteria.network/docs/developers/URI-Scheme/)

Trojan, Hysteria2 and AnyTLS use the complete decoded URI userinfo as their authentication string. When a raw colon causes the URL parser to split username/password, the importer now rejoins them with the colon instead of dropping the username component. Percent-encoded colons remain a single component and are preserved. AnyTLS now defaults to port 443, and `insecure=1` maps to boolean `insecure=true`; the existing `peer`-to-SNI alias remains. No authentication is attempted.


## NaiveProxy HTTPS/QUIC URI semantics — Steps 1411–1440

Pinned evidence:
- [v2rayN NaiveFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/NaiveFmt.cs)
- [v2rayN NaiveFmt tests](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib.Tests/Fmt/NaiveFmtTests.cs)
- [v2rayN Naive userinfo tests](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib.Tests/Fmt/NaiveFmtUserInfoTests.cs)

The parser applies port 443 when omitted for both `naive+https` and `naive+quic`, preserves the transport distinction, and marks QUIC with `naive_quic=true`. Userinfo is split before percent decoding: `username:password` populates both fields, while a single userinfo component is the password with no username. Positive `insecure-concurrency` is preserved as a numeric canonical option. Query/fragment values remain retained; no Naive connection is attempted.


## Juicity URI credentials and QUIC/TLS options — Steps 1441–1470

Pinned sources: [official Juicity README/link format](https://github.com/juicity/juicity/blob/main/README.md) and [official client configuration](https://github.com/juicity/juicity/blob/main/cmd/client/README.md).

The parser validates UUID userinfo plus non-empty password, requires an explicit nonzero port, defaults congestion control to `bbr`, and accepts `bbr`, `cubic` or `new_reno`. `allow_insecure` accepts 0/1 and normalizes to boolean `insecure`; `peer` is accepted as an SNI alias when explicit SNI is absent. `pinned_certchain_sha256` accepts a 32-byte Base64/URL-safe Base64 or 64-hex digest. Original query entries remain preserved. The importer does not establish a QUIC connection or verify the remote certificate chain.


## Share-link list BOM/CRLF and Base64 subscription robustness — Steps 1471–1500

The share-link importer now strips UTF-8 BOM markers at the beginning of each candidate line, not only the whole file, and does so during scheme detection, parseability checks, Base64 subscription detection, and import. CRLF handling remains line-oriented; blank/comment lines are ignored without changing subsequent entry numbering. Base64 subscription decoding continues to remove ASCII whitespace, supports standard/URL-safe padded/unpadded Base64, and now recognizes decoded content with a BOM. No remote subscription fetch is performed.


## URI source-entry preservation and normalized options (2026-12-21)

The share-link URI parser retains decoded query parameters as ordered `OptionEntry` records, including repeated keys, empty values, and literal plus signs. Protocol normalization may append derived defaults/aliases after those source entries; tests therefore assert source-key sequences rather than assuming the complete `option_entries` vector contains query data only. The compatibility `options` map remains last-value-wins. Hysteria v1's explicit `insecure=0` remains present as a source string and is not promoted to an enabled boolean. Shadowsocks SIP002 repeated `plugin` parameters remain separate source entries even though the importer also derives plugin convenience metadata. These distinctions preserve source fidelity without asserting that every destination adapter consumes repeated values.


## sing-box v1.14.10 schema corrections — maintainer feedback (2026-12-21)

The Route documentation states that `default_network_strategy` conflicts with `default_interface`; the route regression fixture now exercises the strategy without the conflicting interface. DNS fixtures use the current typed HTTPS server shape. The DNS Server documentation still describes an empty type as legacy, so this fixture update does not imply that legacy server formats are universally unsupported.

ACME DNS-01 `propagation_timeout` is a Go duration except for the documented exact `-1` sentinel, which disables propagation checks. The importer accepts that sentinel only for this field; generic duration parsing remains unchanged.

The service registry root page lists the registered service types, while the API, Resolved and SSM API pages document nested fields. The importer now validates a limited subset: API/Resolved listen address and port; SSM API listen address/port, required non-empty server mapping and optional cache path. It rejects unknown keys in these subsets. Other registered services remain type/tag envelope-only; this is not complete nested-service schema validation. The root schema remains profile archival only and never starts a service.


## HTTP client HTTP/3 field exclusivity — maintainer regression (2026-12-21)

The shared HTTP Client schema says version `3` replaces HTTP/2 fields with QUIC fields. The validator now rejects HTTP/2 fields when version 3 is selected; version 2 continues to reject QUIC-only fields, and version 1 rejects both groups. The Cloudflare Origin CA fixture and shared-registry HTTP/3 fixture had incorrectly combined HTTP/2 tuning fields with HTTP/3 QUIC fields; both now retain only QUIC options. The shared-registry test also asserts the QUIC field and rejects an HTTP/2 field under version 3. Regression commits: `333117b9`, `7a4ddfbe`, `994a2180`, `9bf48d8d`. Reference: https://sing-box.sagernet.org/configuration/shared/http-client/ . The maintainer reports focused structured tests, formatting, full workspace tests and warning-denied Clippy passed.


## NapsternetV NPVS Gen-2 unlock method byte (2026-12-21)

Pinned maintained reference: [NPVS developer guide](https://github.com/TheLouisMahdi/npvt-terminal-converter/blob/7c2c37460eef62aa3ead5c8b5025eb577d816be4/docs/NPVS.md). The Gen-2 v5 compact header defines method byte 0 as recipient-private-key, 1 as creator passphrase, and 2 as AppKey. This importer intentionally supports only method 1. It now emits distinct unsupported-method diagnostics for 0 and 2 and does not request/try a creator password for unsupported key methods. The reference also documents 125-byte recipient records, an 80-byte creator-passphrase wrap block, and a 64-byte outer signature-like field; the latter's signing algorithm/message/trust policy remain unverified. Commit: `4f1669a5`.
## 19. Mihomo v1.19.34 REALITY public-key encoding

Primary reference: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/reality.go (RealityOptions.Parse()).

- A non-empty REALITY public key is decoded with Base64 RawURLEncoding and must decode to exactly 32 bytes before it is passed to X25519 public-key construction. Standard Base64 and padded URL-safe forms are not interchangeable with this tagged contract.
- The short ID is hex-decoded into the fixed REALITY short-ID buffer; the importer already enforces even-length hexadecimal text and the eight-byte maximum.
- The importer now applies the 32-byte Raw URL-safe Base64 check to both top-level reality-opts and nested XHTTP download-settings reality-opts. This is structural validation only; it does not prove that the key corresponds to a server or that a handshake succeeds.
- An empty public key causes Parse() to return no REALITY config; short ID/server name/ML-KEM alone therefore do not activate REALITY. The importer preserves this inert object as structured source metadata and does not emit active REALITY security options. VLESS and VMess require TLS for an active security mode and reject combinations of REALITY with ShadowTLS, Restls, JLS or (VMess) TLSMirror. Trojan has implicit TLS and rejects multiple active security modes. The importer now enforces these source-constructor relationships for the supported protocol set.

## 20. Mihomo v1.19.34 Hysteria v1 and WireGuard source audit targets

Primary references: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/hysteria.go and adapter/outbound/wireguard.go; official [Hysteria](https://wiki.metacubex.one/en/config/proxies/hysteria/) and [WireGuard](https://wiki.metacubex.one/en/config/proxies/wg/) documentation.

- HysteriaOption exposes both auth (standard Base64 decoded by the constructor) and auth-str (raw bytes), plus the Stash compatibility fields obfs-protocol, up-speed and down-speed. The importer validates non-empty auth with standard Base64 semantics, ignoring CR/LF as Go's decoder does, while retaining the encoded source value in the secret field. If both auth fields are present, non-empty auth wins; if auth is empty, auth-str is used as raw bytes. The importer mirrors this fallback and retains auth-str separately. The compatibility obfs-protocol overrides protocol when non-empty, and the importer preserves both the effective protocol and original alias. Numeric up-speed/down-speed values are integer Mbps overrides; the importer rejects negative values and multiplication overflow. The constructor parses both up/down strings before applying those overrides, so both are required and must produce nonzero rates.

The exact v1.19.34 `common/utils/mbps.go` implementation defines `StringToBps` with `^(\\d+)\\s*([KMGT]?)([Bb])ps# WireGuard and mobile importer upstream clarification notes

**Reviewed:** 2026-12-21  
**Purpose:** Record source-backed boundaries before the next importer implementation batches. These notes distinguish official format behavior from third-party reverse-engineering evidence and from this repository's parser coverage.

## sing-box 1.14.10 and 1.15 schema/version boundary

Reviewed: 2026-12-21.

Authoritative references:
- [sing-box releases](https://github.com/SagerNet/sing-box/releases)
- [official sing-box 1.15 changelog](https://sing-box.sagernet.org/en/docs/changelog/)
- [sing-box v1.14.10 TLS source](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/tls.go)

Version evidence:
- v1.14.10 remains the established stable compatibility baseline for this importer audit.
- Upstream currently publishes v1.15.0-beta.4 (2026-12-19) as a prerelease. The checked official release/changelog material does not designate 1.15 as stable or LTS. Treat the expected upcoming LTS as a planning target, not a current upstream fact.
- Maintain two source-schema tracks in the same importer Cargo workspace. Do not add a dependency on the sing-box runtime itself.

Confirmed TLS boundary:
- sing-box v1.14.10 OutboundTLSOptions contains certificate_public_key_sha256.
- certificate_sha256 is documented as a newer 1.15-era field; it must not be described as a legacy alias or accepted by the 1.14.10 validator.
- Keep 1.14.10 and 1.15 fixtures, allowlists and version-gate regressions separate. A 1.15-only field must be rejected or diagnosed under the 1.14.10 schema and accepted only under the 1.15 schema after its exact beta/stable source contract is confirmed.

Planned Cargo/API shape:
- Add version-specific importer features (proposed: sing-box-1-14, sing-box-1-15) and preserve sing-box as a backwards-compatible facade.
- Add an explicit version-aware parse/validation entry point so callers select the schema profile. If both features are compiled, do not infer the version from the feature union; require explicit selection.
- Test each version feature alone, both together, facade/default builds, and no-default-feature builds. Ensure proxy-import facade features forward the selected version features to proxy-import-structured.
- When upstream publishes stable 1.15 and explicitly confirms LTS status, promote the pinned target and update this note; do not remove 1.14 support without a separate compatibility decision.
## 1. WireGuard configuration

Primary reference: [wireguard-tools wg(8)](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8).

- The configuration is an INI-like sequence of one `[Interface]` section and one or more independent `[Peer]` sections. A profile can contain multiple peers; each peer's public key, optional preshared key, endpoint, allowed IPs and persistent keepalive belong to that peer, not to the interface.
- `AllowedIPs` is a comma-separated IPv4/IPv6 CIDR list and may be specified multiple times. It has both cryptokey-routing and peer-selection meaning; it must not be collapsed across peers.
- `Endpoint` is optional in the WireGuard protocol/configuration. It is an IP literal or hostname plus port; an importer that creates an outbound proxy node cannot safely invent an endpoint when absent. Such peer entries must be retained as profile data or rejected from node conversion with an explicit diagnostic.
- `PersistentKeepalive` is optional and disabled by default; zero or `off` disables it, while active intervals are 1..65535 seconds.
- `wg-quick` adds fields such as Address, DNS, MTU, Table, and hook directives around the core `wg` configuration. Hook commands and route/table behavior are not passive metadata: never execute them during import, and do not claim they are applied by the core-neutral importer.
- Preserve repeated address/DNS/allowed-IP entries and source ordering where it matters. Do not silently flatten peer-scoped settings into interface-level values.
- Validate key encodings and lengths only where the source implementation contract is explicit; synthetic tests should use structurally valid dummy keys, not live credentials.

## 2. AmneziaWG generations

Primary references:
- [AmneziaWG official documentation](https://docs.amnezia.org/documentation/amnezia-wg/)
- [AmneziaWG Go implementation and configuration reference](https://github.com/amnezia-vpn/amneziawg-go)
- [AmneziaWG tools releases](https://github.com/amnezia-vpn/amneziawg-tools/releases)

Version distinctions matter; a generic list of AWG keys is not sufficient version validation.

- AWG 1.x baseline: `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`-`H4`.
- AWG 1.5 adds the I-packet/CPS chain (`I1`-`I5`); a missing I field does not imply that the remaining configured I fields must be discarded. Official docs describe each configured packet being sent independently and in order.
- AWG 2.0 adds `S3`/`S4`, range-valued `H1`-`H4`, and CPS tag forms `<rc N>` and `<rd N>`. A single integer and a range are distinct schema forms; preserve the original value and validate the generation-specific grammar.
- AWG 3.1 adds Header Protection and additional parameters including `HeaderProtectionKey`, `ContentPaddingAddition`, timing/rekey controls, `RandomTrailers`, and `DisableCookies`. Do not infer these fields are valid for earlier generations.
- AWG's config implementation documents range-valued fields as `a-b`, `a`, or `(off)`; unspecified values are treated as zero by the protocol implementation. Preserve absent versus explicitly supplied values in source metadata.
- Header Protection requires a 32-byte key and has cross-field requirements documented by the official project. Do not merely preserve an invalid key or claim the setting is usable.
- The official Amnezia docs describe CPS tags `b`, `t`, `r`, `rc`, and `rd`, including bounded random-length tags. Do not accept arbitrary tag syntax or use example signatures as actual traffic fingerprints.
- Keep AWG parameters in namespaced source-specific options/profile data. Their presence does not imply WireGuard compatibility or Proxyctl runtime support.

## 3. NapsternetV NPVS / NPVT

References:
- [NPVT/NPVS reverse-engineered decoder](https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter)
- [NPV Tunnel format overview](https://npvtunnel.net/blog/npv4-file-guide/)

Evidence quality: these are implementation-oriented/third-party references, not a normative public file-format specification from the application vendor.

- Distinguish NPVT, NPVS open (NPVO1), NPVS Gen-1 binary envelopes, and NPVS Gen-2 compact envelopes. Do not treat all `.npvs` files as a single AES container.
- The referenced implementation reports NPVT white-box AES; NPVS Gen-1 layered white-box AES and ChaCha20-Poly1305 with DEK recovery; NPVS Gen-2 compressed tables, HKDF derivation, metadata and NPF record reconstruction; password-protected variants use PBKDF2-HMAC-SHA256.
- The existing project deliberately leaves NPVTSUB1 framing, unsupported key methods, AppKey/recipient-private-key paths, and producer signature/content-digest verification unresolved. Keep those fail-closed until independently verified with authorized fixtures and source evidence.
- Never bypass locked profiles, recipient restrictions, or password checks. Do not place decrypted credentials or key material in diagnostics, fixture files, or logs.
- The newer NPV Tunnel `.npv4`/INPV family is distinct from NPVS/NPVT and remains detection-only absent a verified decoder.

## 4. HTTP Injector EHI

References:
- [HTTP Injector format overview](https://www.file-extension.info/format/ehi)
- [Reverse-engineering discussion of obfuscated EHI files](https://reverseengineering.stackexchange.com/questions/21678/obfuscated-config-files-ehi-files-for-http-injector)
- [Pantegnos third-party parser/decryptor inventory](https://github.com/FrontierTM/Pantegnos)

Evidence quality: no complete official public EHI binary schema was located. Third-party reverse engineering is not an authoritative compatibility guarantee.

- EHI is an application-specific exported configuration, not a generic JSON or proxy URI format. Locked/device-bound exports are separate cases from unlocked exports.
- Preserve custom HTTP payload/injection text, SSH/proxy endpoint and authentication, TLS/SNI, DNS, and routing-related settings only where the decoded schema and current adapter model are known. Any field not represented in ProxyNode/profile data must produce a specific diagnostic.
- Do not silently interpret opaque bytes as JSON, bypass export locks, or guess an encryption key/format version. Keep decoder generation gates explicit.
- The current implementation's embedded JSON/share-link subset must not be advertised as complete EHI support without authorized device-produced fixtures.

## 5. HA Tunnel Plus HAT

Primary application reference: [HA Tunnel Plus Google Play listing](https://play.google.com/store/apps/details?id=com.hatunnel.plus).

The app listing confirms that `.hat` is an encrypted text export containing the configured connection method, supports optional import message/locking, and can configure SSH 2.0, custom injection text and SNI. It does not publish a complete binary schema.

- A user-passphrase decoder is not equivalent to support for every HAT generation or active-lock state.
- Preserve SSH host/port/user/password or key material, injection payload, SNI/TLS settings and supported transport selection only when the decoded fields are typed and validated.
- Do not bypass active lock metadata or infer hidden fields. Unknown or unsupported settings must remain explicit diagnostics; never silently drop injection/SNI or protocol details.
- Require authorized, sanitized, genuine device-produced fixtures before widening generation claims.

## 6. HTTP Custom HC

Primary application reference: [HTTP Custom Google Play listing](https://play.google.com/store/apps/details?id=xyz.easypro.httpcustom).

The app listing confirms current broad capabilities: SSH (direct/TLS/custom payload), multiple V2Ray protocols and transports, OpenVPN profile import, UDP Custom, Psiphon/SlowDNS, DNS/SNI, per-app VPN, routing, MTU/IPv6 and saved whole-setup configuration. This is feature evidence, not an `.hc` serialization schema.

- Keep legacy HCDecryptor and modern HCX1/HCCFG envelopes as separate schema generations; do not assume one layout or slot mapping applies to all versions.
- Password-protected and HWID/device-locked files must remain fail-closed unless the legitimate unlock path is explicitly supplied and supported. No lock bypass.
- Preserve complete decoded source profile data separately from the extracted proxy nodes. The current model cannot activate per-app VPN, routes, DNS, OpenVPN tunnel lifecycle, or other app-level controls merely because they are decoded.
- Validate known nested field types and version-specific required fields; reject unknown critical fields or emit precise conversion warnings rather than coercing arbitrary JSON values.
- The current HC parser's tested schemas and schedule variant are not a blanket claim for every legacy/modern HC export.

## Implementation acceptance for the five upcoming batches

1. **WireGuard:** repeated fields, per-peer isolation, endpoint/allowed-IP semantics, interface-vs-peer options, endpoint parsing (including bracketed IPv6), key/port/MTU/DNS validation, hook rejection, and profile archive boundaries.
2. **AmneziaWG:** explicit generation detection and per-generation allowlists/ranges; CPS grammar and bounds; 3.1-only key/control settings; no silent normalization across versions.
3. **NapsternetV:** version/envelope discrimination, key-method gates, bounded decompression/KDF/AEAD work, record reconstruction, signature/digest limitations, and no lock bypass.
4. **EHI + HAT:** decoded-field allowlists, secret-safe profile archive, payload/SNI/SSH preservation, lock/password semantics, and clear partial-support diagnostics.
5. **HC:** explicit legacy/modern envelope dispatch, version/schedule gates, password/HWID behavior, typed nested settings, and app-level fields preserved without implying runtime application.

No importer change should claim runtime support. Every batch requires positive and negative regression tests, source/version provenance, and explicit unsupported-field diagnostics.


## Commit-level source audit: WireGuard and AmneziaWG (2026-12-20)

### Step 9 — WireGuard core and wg-quick fields

- [wg(8), upstream wireguard-tools](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8): the configuration is INI-like; a peer may have multiple AllowedIPs values; Endpoint is optional at protocol level; PersistentKeepalive is optional/off by default and active values are 1–65535 seconds; keys are base64-encoded 32-byte values.
- [wg-quick(8), upstream wireguard-tools](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg-quick.8): Address and DNS can be repeated; DNS entries may be IPs or search domains; Address values can include CIDR prefixes. wg-quick also applies routes/DNS and executes hooks, so importer parsing must never run those actions.
- The implemented validation is intentionally stricter on endpoint hostname syntax and base64 canonical form than permissive text parsing; confirm with local regression tests and genuine user fixtures before treating as broad compatibility.

### Step 10 — AmneziaWG generation-aware fields

- [Official AmneziaWG docs](https://docs.amnezia.org/documentation/amnezia-wg/): 1.5 introduces I1-I5 CPS packets; 2.0 adds S3/S4 and ranged H1-H4; 3.1 adds Header Protection, content padding, timing ranges, RandomTrailers and DisableCookies.
- [Official amneziawg-go UAPI](https://github.com/amnezia-vpn/amneziawg-go/blob/master/device/uapi.go): confirms the interface parameter names and serializes the 32-byte HeaderProtectionKey as a key field; implementation checks enforce non-overlapping H ranges, S1-S4 minimum 12 with Header Protection, and Jmin not greater than Jmax.
- Official CPS tags are case-sensitive and include `<b hex>`, `<t>`, `<r N>`, `<rc N>`, and `<rd N>`. Random lengths are bounded to 1000; `t` is unique within one packet sequence. I1-I5 are independent optional packets and configured entries retain their order.
- Numeric ranges use inclusive `a-b` or fixed `a` values. H1-H4 use uint32 ranges; Jc/Jmin/Jmax/S1-S4 use uint16; AWG 3.1 padding/timing values use uint16 ranges. The importer infers only the minimum feature generation indicated by present fields; no explicit generation marker is assumed.
- HeaderProtectionKey is secret material and is redacted from profile archive fields. The source-specific node option remains preserved for conversion; no destination runtime support is implied.


### Step 11 — NPVT1 chunk encoding ambiguity

- The maintained MIT converter's `decodeOneNPVTToken` first removes whitespace, then treats a token as hex only when it has an even length of at least 32 characters and contains only hexadecimal characters; otherwise it tries Base64 (including URL-safe and unpadded forms).
- The importer now matches this discriminator and whitespace behavior. This matters because a short Base64 token can consist solely of hexadecimal characters and must not be reinterpreted as half as many bytes of hex.
- Reference: [NPVT Terminal Converter source](https://github.com/TheLouisMahdi/npvt-terminal-converter/blob/main/Index.html), functions `decodeOneNPVTToken`, `stripWs`, and `isHex`. License is MIT; this is behavior alignment, not copying the application/UI.


### Step 12 — HA Tunnel Plus export restrictions

- [Official HA Tunnel Plus Google Play listing](https://play.google.com/store/apps/details?id=com.hatunnel.plus): .hat is an encrypted text export; the creator may lock method settings so recipients cannot inspect or edit them. It does not document the wire format or serialized lock keys.
- The current AES-128-ECB/SHA-1 decoder is an implementation-level reverse-engineered path, not an official cryptographic specification. Do not claim authenticated encryption or complete generation coverage.
- The importer now treats plural device-ID/allowed-device arrays as active restrictions, rejects empty passphrase input, and keeps the existing fail-closed behavior for active lock metadata. Unknown lock schemas remain a compatibility boundary; no lock bypass is attempted.


### Step 13 — HTTP Injector EHI framing and lock semantics

- [Official HTTP Injector listing](https://play.google.com/store/apps/details?id=com.evozi.injector): provider mode can encrypt/lock exported configs, bind them to devices or mobile carriers, and set expiry dates. This confirms why locked exports must not be bypassed.
- [Pinned MIT multi-vpn-decryptor-rs reference](https://github.com/kralonur/multi-vpn-decryptor-rs): documents the analyzed HTTP Injector 6.5.0 container framing and APK-derived lock fields. This is reverse-engineering evidence for that app version, not a normative format spec for future releases.
- Detection now rejects length-framed EHI containers with an empty payload and has explicit truncation/size regressions. All five known lock fields are tested against empty defaults and active values. The locked Argon2id/XChaCha path remains disabled; no device/carrier/expiry lock bypass is added.


### Step 14 — HTTP Custom profile bounds and manual-key handling

- [Official HTTP Custom Google Play listing](https://play.google.com/store/apps/details?id=xyz.easypro.httpcustom): current product features include SSH, V2Ray transports, OpenVPN, UDP Custom, Psiphon/SlowDNS, custom payload, SNI/DNS, per-app VPN, routing, MTU and IPv6. These capabilities are app-level and do not imply importer or Proxyctl runtime support.
- [MIT multi-vpn-decryptor-rs compatibility matrix](https://github.com/kralonur/multi-vpn-decryptor-rs): documents specific HC targets only (legacy build 810; modern builds 899/n11, 934/n15, 942/n19). Later versions require fresh schema evidence and fixtures.
- The importer now enforces the 2,000 modern profile cap before decrypting/decoding each section and refuses an empty user-supplied key for the separate manual legacy generation. It does not infer unknown slot semantics or bypass password/HWID/expiry/provider/device restrictions.


### Step 14 integration follow-up

The modern HC decoder's 2,000-section guard is mapped by the cleartext integration to ResourceLimitExceeded (rather than a generic invalid-input error). The separate manual-key legacy path rejects an empty key before decryption. The versioned compatibility boundary remains the pinned build 810 / 899 / 934 / 942 matrix; newer app builds, including later 8.1.x releases, require new format evidence and fixtures before being added.


### Step 16 — WireGuard interface and wg-quick fields

- [wg(8), upstream wireguard-tools](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8): Interface ListenPort is optional and uses a 16-bit port; FwMark is optional, disabled by `0`/`off`, and otherwise a 32-bit mark that may be hexadecimal.
- [wg-quick(8), upstream wireguard-tools](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg-quick.8): MTU is an optional manual override; Table accepts `auto` or `off` special values and numeric table selection; SaveConfig is a boolean toggle. These values are parsed and preserved only. Import never applies routing, changes MTU/DNS, executes hooks, or writes configuration back.
- Synthetic positive/negative regressions cover numeric boundaries, hexadecimal FwMark, table modes, and boolean spelling. This is importer validation, not native WireGuard runtime validation.


### Step 17 — Mihomo Hysteria port-jump validation

- Official [Mihomo Hysteria](https://wiki.metacubex.one/en/config/proxies/hysteria/) and [Hysteria2](https://wiki.metacubex.one/en/config/proxies/hysteria2/) references document the `ports` field as enabling port hopping.
- The official [Mihomo Port Ranges grammar](https://wiki.metacubex.one/en/handbook/syntax/) defines `-` for ranges and `/` or `,` for separating multiple ports/ranges.
- The importer now validates single ports and inclusive ascending ranges in the 1–65535 range for both protocol variants. The source string remains intact; no remote reachability or core runtime compatibility is inferred.


### Step 18 — Mihomo Hysteria mutual-TLS pairing

- The official [Mihomo TLS configuration reference](https://wiki.metacubex.one/en/config/proxies/tls/) specifies that `certificate` enables mTLS only when used with `private-key`, and `private-key` likewise requires the matching certificate.
- The importer now enforces string types and paired non-empty configuration for Hysteria v1 and Hysteria2. It deliberately does not read path values, parse PEM, or assert that the certificate and key cryptographically match.


### Step 19 — Mihomo Hysteria ECH options

- The official [Mihomo TLS configuration reference](https://wiki.metacubex.one/en/config/proxies/tls/) documents `ech-opts.enable`, `ech-opts.config` (Base64-encoded ECH parameters, or empty for DNS resolution), and optional `ech-opts.query-server-name`.
- Hysteria v1/v2 parsing now enforces the documented object allowlist and scalar types and checks Base64 decoding for a supplied non-empty config. This is structural validation only; the ECHConfigList itself is not decoded or semantically validated, and no runtime ECH behavior is implied.


### Step 20 — Mihomo v1.19.34 Hysteria2 Realm options

- Exact tagged source: [Mihomo v1.19.34 `adapter/outbound/hysteria2.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria2.go). Its `Hysteria2RealmOption` fields are `enable`, `server-url`, `token`, `realm-id`, `stun-servers`, `sni`, `skip-cert-verify`, `name-cert-verify`, `fingerprint`, `certificate`, `private-key`, and `alpn`. The later `proxy` member seen in newer docs is intentionally not accepted for the v1.19.34 baseline.
- The importer now validates exact field membership and scalar/array types, checks the client mTLS certificate/key pair, and retains the complete nested object. It does not activate Realm, resolve the server URL, or connect to STUN services.


### Step 17 regression-test correction — Hysteria v1 port expression preservation

- The Hysteria v1 fixture uses `1000,2000-3000/4000`, which is valid under the official Mihomo port-range grammar (`-` for ranges; `/` and `,` as separators).
- Removed a stale contradictory assertion that expected the same parsed option to be truncated to `1000,2000-3000`. The remaining assertion verifies that validation leaves the complete original expression unchanged.
- No parser behavior changed; this correction aligns the regression test with the documented preservation contract.


### Step 16 regression-test correction — WireGuard SaveConfig

- Upstream `wg-quick(8)` documents `SaveConfig` as a boolean Interface option (`true`/`false`); the upstream Linux implementation consumes it with `read_bool` rather than passing it to `wg`.
- The parser had mistakenly grouped `saveconfig` with executable hook directives and rejected it before interface validation. It is now accepted as inert profile metadata and validated by the existing boolean check. Import does not save, rewrite, or otherwise mutate a WireGuard configuration.
- `PreUp`, `PostUp`, `PreDown`, and `PostDown` remain prohibited; no hook command is executed or imported as an action.
- References: [upstream wg-quick(8)](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg-quick.8) and [upstream Linux parser](https://github.com/WireGuard/wireguard-tools/blob/master/src/wg-quick/linux.bash).


## 7. Mihomo TUIC authentication and option validation

Primary reference: [Mihomo TUIC outbound](https://wiki.metacubex.one/en/config/proxies/tuic/).

- TUIC v4 uses token; TUIC v5 uses both uuid and password. The authentication forms are mutually exclusive. The importer infers the form from the supplied fields and preserves the v4 token as identity metadata.
- Validate positive integer heartbeat/request timeout and packet/stream limits; booleans for disable-sni, reduce-rtt, and fast-open; and documented enums for UDP relay mode, congestion controller, and BBR profile.
- These checks validate source shape only. They do not prove destination-core support or alter QUIC/TLS behavior.

## 8. Mihomo v1.19.34 Snell outbound schema

Pinned references:
- [Mihomo v1.19.34 outbound package and SnellOption](https://pkg.go.dev/github.com/metacubex/mihomo@v1.19.34/adapter/outbound)
- [Mihomo v1.19.34 Snell transport constants](https://pkg.go.dev/github.com/metacubex/mihomo@v1.19.34/transport/snell)
- [Mihomo Snell outbound documentation](https://wiki.metacubex.one/en/config/proxies/snell/)

- The tagged v1.19.34 `SnellOption` contains `psk`, `udp`, `version`, `reuse`, `mode`, `obfs-opts` and `client-fingerprint`; it does **not** contain `userkey`. The latter appears in the v1.19.35 option type and must not be accepted under this v1.19.34 audit.
- The Snell transport's `DefaultSnellVersion` is v1. The importer validates explicit versions 1–6 and applies v1 when the source omits `version`. UDP is active only from v3; reuse is active only from v4. Explicit false values remain valid on earlier versions.
- v6 mode is restricted to `default`, `unshaped` and `unsafe-raw`; v6 PSKs must contain 12–255 bytes. The importer rejects `password` as a substitute for the schema's required `psk`.
- Obfuscation modes are `http`, `tls`, `shadow-tls`, `restls` and `jls`; simple HTTP/TLS obfuscation is rejected for v6. Mode-specific fields are type-checked: ShadowTLS password/version/ALPN, Restls password/version hint/script, and JLS username/password. ALPN accepts only `h2` and `http/1.1`.
- These checks validate and preserve source configuration only. They do not establish server compatibility or instantiate a Snell client.

## 9. Mihomo Mieru port range and option validation

Primary reference: [Mihomo Mieru outbound](https://wiki.metacubex.one/en/config/proxies/mieru/).

- port and port-range are mutually exclusive. A range must contain an ascending inclusive pair of nonzero uint16 ports.
- transport is TCP or UDP; multiplexing and handshake-mode use the documented enum values. traffic-pattern is a bounded Base64 string; the importer does not interpret its internal binary format.
- This is schema validation and preservation, not Mieru traffic-pattern execution or transport support certification.

## 10. Mihomo SSH authentication and host-key metadata

Primary reference: [Mihomo SSH outbound](https://wiki.metacubex.one/en/config/proxies/ssh/).

- Username/password and private-key authentication inputs are retained as source metadata. Private-key passphrases require a non-empty private-key field.
- host-key and host-key-algorithms must be bounded sequences of strings; empty host-key lists remain valid and preserve the documented accept-all behavior.
- Key material and host-key pins are sensitive profile data. The importer does not connect to servers, verify host keys, parse private keys, or claim runtime SSH support.

## 11. Mihomo OpenVPN authentication and TLS material

Primary reference: [Mihomo OpenVPN outbound](https://wiki.metacubex.one/en/config/proxies/openvpn/).

- A non-empty CA certificate is required. Authentication must use exactly one complete mode: username/password or client certificate/private-key.
- proto is limited to UDP/TCP; tls-auth, tls-crypt, and tls-crypt-v2 are mutually exclusive; key-direction accepts only 0/1 and requires tls-auth.
- Timing fields, UDP flags, cipher/auth strings, and data-cipher string/list types are validated. Certificate/key contents remain sensitive source material and are not parsed or activated by the importer.

## Mihomo protocol validator dispatch follow-up

The TUIC, Snell, Mieru, SSH, and OpenVPN validators added in steps 21–25 are now invoked from `parse_proxy` for their matching protocol types. Previously they were defined but not connected to the dispatch path, so malformed fields were not rejected and Rust reported the functions as dead code. The dispatch now runs before node normalization. Clippy's Rust 1.100 `collapsible_if` findings in these validators were also corrected. This is an integration correction, not an expansion of the documented schemas.

## Mihomo regression fixture correction

The Mieru and OpenVPN validator regression tests now build each case without duplicate YAML mapping keys. Mieru cases that supply an invalid transport no longer inherit a second `transport` key; other cases retain a valid baseline transport. OpenVPN cases that explicitly exercise authentication fields no longer inherit duplicate username/password keys; unrelated TLS and option cases retain a valid baseline username/password pair. This ensures each negative case reaches the importer validation logic rather than failing YAML decoding first.


## 12. Mihomo VLESS XHTTP transport fields

Primary references: [Mihomo VLESS outbound](https://wiki.metacubex.one/en/config/proxies/vless/) and [Mihomo transport configuration](https://wiki.metacubex.one/en/config/proxies/transport/).

- XHTTP is documented for VLESS only. The importer rejects XHTTP transport options on VMess rather than interpreting them as a generic transport.
- The importer validates mode against the documented `auto`, `stream-one`, `stream-up`, and `packet-up` values; validates the optional per-stream receive-buffer as a non-negative signed-32-bit value; and validates headers as string-valued mappings.
- Host, path, mode, receive-buffer and headers are preserved as structured options. This is source-schema validation, not a claim that a destination adapter supports each field.

## 13. Mihomo REALITY ML-KEM and ECH fields

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- REALITY `support-x25519mlkem768` is an optional boolean and is retained alongside the public key, short ID and server name.
- ECH `enable` is boolean; `config` and `query-server-name` are strings. A supplied non-empty config must be Base64-decodable; empty config remains valid for DNS resolution.
- ECH validation is applied to VLESS/VMess as well as Hysteria/Hysteria2. Structural Base64 validation does not parse the ECHConfigList or prove handshake compatibility.

## 14. Mihomo Shadowsocks Restls and JLS plugins

Primary references: [Mihomo Shadowsocks plugin configuration](https://wiki.metacubex.one/en/config/proxies/ss/) and [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- The plugin allowlist documents Restls and JLS. Restls accepts host/password plus optional version-hint and restls-script; JLS accepts host/username/password and an optional ALPN string sequence.
- The importer validates the option envelope and required credential/host fields, then retains the plugin settings in the existing plugin option representation. It does not execute or install a plugin.
- Unsupported plugin names or unknown option keys remain fail-closed. Plugin values remain sensitive source metadata.

## 15. Mihomo WireGuard multi-peer schema

Primary reference: [Mihomo WireGuard outbound](https://wiki.metacubex.one/en/config/proxies/wg/).

- Full syntax keeps the interface private key and local addresses at the top level and stores endpoint, port, public key, allowed IPs, optional preshared key and optional reserved bytes per peer.
- When peers are supplied, the importer validates a bounded non-empty peer list, each endpoint/key/allowed-IP list, optional preshared key, and reserved bytes (three byte values or the documented string form). Duplicate allowed-IP sets are rejected.
- The first peer supplies the standalone node's representative server/port/identity; the complete peer array remains preserved as structured source metadata. This is necessarily a lossy convenience projection for consumers that only understand one endpoint. It is not a full WireGuard profile executor and must not be mistaken for per-peer runtime compatibility.

## 16. Mihomo VLESS/VMess protocol-specific fields

Primary references: [Mihomo VLESS outbound](https://wiki.metacubex.one/en/config/proxies/vless/) and [Mihomo VMess outbound](https://wiki.metacubex.one/en/config/proxies/vmess/).

- VLESS flow is limited to the documented `xtls-rprx-vision`; its optional encryption field remains a string.
- VMess cipher is checked against the documented methods, alterId is an unsigned 16-bit value when supplied, and global-padding/authenticated-length are booleans. VLESS-only flow/encryption fields are rejected on VMess and VMess-only fields are rejected on VLESS.
- Both protocols validate packet-encoding as empty/raw, `packetaddr`, or `xudp`. Values remain source options; no downstream protocol implementation is inferred.


## 17. Mihomo common outbound IP version

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- The shared `ip-version` field accepts only `dual`, `ipv4`, `ipv6`, `ipv4-prefer`, or `ipv6-prefer`.
- The importer preserves the original selected value as a common option. It does not resolve DNS or select an address family itself.
- Positive coverage exercises every documented enum; invalid strings and non-string YAML scalars fail closed.


## 18. Mihomo common outbound UDP flag

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- The common `udp` option must be a YAML boolean. Both `true` and `false` are preserved as booleans; quoted strings and other scalar/container types are rejected.
- The importer does not infer a protocol's default UDP capability or change runtime UDP behavior.


## 19. Mihomo common interface, routing-mark, and TCP flags

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- `interface-name` is a non-empty control-free string; `routing-mark` is an unsigned 32-bit integer.
- `tfo` and `mptcp` are booleans. Their transport applicability is determined by Mihomo, not by the importer.
- All values remain source-native options. The importer does not bind interfaces, set socket marks, or enable TCP features.


## 20. Mihomo common dialer-proxy reference

Primary reference: [Mihomo dialer-proxy](https://wiki.metacubex.one/en/config/proxies/dialer-proxy/).

- The optional `dialer-proxy` value must be a non-empty, control-free string naming a proxy or proxy group.
- The importer preserves the reference as source metadata; it does not resolve group membership, validate the referenced profile graph, or construct a relay chain.


## 21. Mihomo remote DNS options for tunnel outbounds

Primary references: [Mihomo WireGuard](https://wiki.metacubex.one/en/config/proxies/wg/), [MASQUE](https://wiki.metacubex.one/en/config/proxies/masque/), and [OpenVPN](https://wiki.metacubex.one/en/config/proxies/openvpn/).

- `remote-dns-resolve` is a boolean and `dns` is a non-empty sequence of non-empty strings when supplied.
- These fields are admitted only for WireGuard, MASQUE and OpenVPN, where the upstream docs define them. DNS URI semantics and remote resolution are not executed or verified.


## 22. Mihomo sing-mux option envelope

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- The optional `smux` mapping accepts only the documented enabled/protocol/limits/statistic/only-tcp/padding/brutal-opts keys.
- `enabled`, `statistic`, `only-tcp`, and `padding` are booleans; protocol is limited to `smux`, `yamux`, or `h2mux`.
- This increment validates the outer envelope and basic types; numeric limits and brutal bandwidth settings are tracked separately.


## 23. Mihomo sing-mux numeric limits

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/).

- `max-connections`, `min-streams`, and `max-streams` are bounded unsigned 32-bit integers.
- `max-connections` and `min-streams` must be positive when supplied; `max-streams` may be zero as shown by upstream's example.
- `max-streams` conflicts with either `max-connections` or `min-streams`, matching the documented schema.


## 24. Mihomo sing-mux TCP Brutal options

Primary reference: [Mihomo common proxy fields](https://wiki.metacubex.one/en/config/proxies/); the current Go outbound type declares bandwidth values as strings, while the official YAML example also demonstrates integer Mbps values.

- `brutal-opts` accepts only `enabled`, `up`, and `down`; enabled is boolean.
- Upload/download values preserve numeric Mbps or non-empty bounded string forms (including explicit units). This validates shape only; it does not parse every unit grammar or check kernel TCP Brutal availability.


## 25. Mihomo common TLS certificate verification and client identity

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `name-cert-verify` must be a string and remains distinct from SNI.
- Client `certificate` and `private-key` must be supplied together as non-empty strings; PEM contents and filesystem paths are both retained as source values.
- The importer does not read paths, parse PEM, verify certificate/key correspondence, or activate mTLS.


## 26. Mihomo client TLS fingerprint enum

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `client-fingerprint` is restricted to the documented values `chrome`, `firefox`, `safari`, `iOS`, `android`, `edge`, `360`, `qq`, and `random`.
- The normalized `fp` option preserves the selected spelling. This does not generate a browser fingerprint or establish TLS compatibility.


## 27. Mihomo ShadowTLS nested TLS dependency

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `shadow-tls-opts` is accepted only on the documented VLESS/VMess/Trojan paths and requires TLS to be enabled.
- The object accepts only version and password; version is constrained to 1–3 (numeric or documented v1/v2/v3 spelling) and password must be non-empty.
- The complete nested object remains preserved. No ShadowTLS handshake or destination-core support is implied.


## 28. Mihomo Restls TLS options

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `restls-opts` requires enabled TLS and is limited to VLESS/VMess/Trojan in the current importer path.
- Password is required and non-empty; version-hint is limited to `tls12`/`tls13`; optional restls-script is a bounded control-free string.
- This preserves configuration metadata only; the script is not interpreted or executed.


## 29. Mihomo JLS TLS options

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `jls-opts` requires enabled TLS and is limited to the current VLESS/VMess/Trojan importer path.
- Both username and password are required, non-empty strings; unknown nested fields are rejected.
- Credentials remain source metadata and are not used to establish a JLS connection.


## 30. Mihomo VMess TLSMirror primary key

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `tlsmirror-opts` is supported only for VMess and requires `tls: true`.
- The required `primary-key` must be standard Base64 decoding to exactly 32 bytes. The known top-level TLSMirror keys are allowlisted; nested sub-schemas remain a separate audit.
- The importer preserves the complete TLSMirror object but does not execute carrier traffic, watermarking, or connection enrolment.


## 31. Mihomo TLSMirror cipher-suite and watermark fields

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `explicit-nonce-ciphersuites` must be a sequence of unsigned 16-bit cipher-suite identifiers (bounded to 256 entries).
- `sequence-watermarking-enabled` must be a boolean.
- Both values remain preserved as source options; cipher negotiation and watermark behavior are not performed by the importer.


## 32. Mihomo TLSMirror timing, padding and connection enrolment

Primary reference: [Mihomo TLS configuration](https://wiki.metacubex.one/en/config/proxies/tls/).

- `defer-instance-derived-write-time` accepts the two documented nanosecond fields as unsigned integers.
- `transport-layer-padding` accepts its documented boolean `enabled` field.
- `connection-enrolment` accepts the documented ingress/egress outbound tag strings. These are retained only; no graph resolution or connection enrollment occurs.


## 33. Mihomo HTTP transport options

Primary reference: [Mihomo transport configuration](https://wiki.metacubex.one/en/config/proxies/transport/).

- `http-opts` is accepted only with `network: http`; it allows method, path and headers.
- Method is a string; path may be a string or non-empty string list; headers are a mapping whose values are strings or non-empty string lists.
- The full object is retained under `http_opts`; no HTTP transport is instantiated by the importer.


## 34. Mihomo extended gRPC transport options

Primary reference: [Mihomo transport configuration](https://wiki.metacubex.one/en/config/proxies/transport/).

- `grpc-opts` is accepted only with `network: grpc`; it validates service name/mode/user-agent strings and unsigned 32-bit ping/connection/stream counts.
- The documented `max-streams` conflict with `max-connections`/`min-streams` is enforced. Zero is retained where upstream examples use zero defaults.
- The complete nested object is preserved as `grpc_opts`; no gRPC connection or multiplexing is started.


## 35. Mihomo WebSocket headers and HTTP-upgrade flags

Primary reference: [Mihomo transport configuration](https://wiki.metacubex.one/en/config/proxies/transport/).

- `ws-opts` is accepted only with `network: ws`; headers now preserve arbitrary non-empty string header names and control-free string values, with Host additionally normalized to `host`.
- `max-early-data` is a bounded unsigned 32-bit value; early-data header name is a string; both V2Ray HTTP-upgrade switches are booleans.
- The complete header mapping and upgrade flags are retained. The importer does not negotiate WebSocket or HTTP upgrade.


## Maintainer verification checkpoint — 2026-12-20

The maintainer reports that Mihomo increments 26–30 (VLESS XHTTP; REALITY ML-KEM/ECH; Shadowsocks Restls/JLS plugin schemas; multi-peer WireGuard; and VLESS/VMess protocol-specific fields) passed focused regressions, structured importer tests, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy. The XHTTP malformed-YAML fixture correction also passed. Steps 31–50 add common outbound, smux, TLS/TLSMirror, HTTP, gRPC and WebSocket validation; those new commits remain pending local maintainer verification. This checkpoint does not imply full Mihomo schema parity or native-core validation.


## Mihomo WebSocket header mapping integration correction — 2026-12-20

The WebSocket header adapter now wraps the validated YAML mapping as `serde_yaml::Value::Mapping` before passing it to the shared option serializer. This preserves the complete structured header map while matching the serializer's `&Value` contract. The change is an integration/type correction; it does not broaden the accepted WebSocket header schema.


## Mihomo shared-option compatibility corrections — 2026-12-20

The first local verification of Steps 31–50 exposed several cross-protocol interactions. The common TLS client-certificate pairing rule is now scoped away from protocols where `private-key` has a different native meaning (WireGuard, SSH, and MASQUE). Numeric YAML scalar `360` is accepted for the documented `client-fingerprint: 360` enum member. Shadowsocks Restls/JLS/ShadowTLS plugin examples retain their documented client fingerprint. WebSocket options continue to infer the WebSocket transport when `ws-opts` is supplied without an explicit `network`, while an explicitly conflicting network remains rejected.

Common `udp`, `remote-dns-resolve`, and `dns` values are now preserved as typed option entries after validation. The WireGuard-specific conversion no longer emits a duplicate stringified `udp` option. These changes restore preservation/compatibility; they do not activate any networking behavior.


## Field audit evidence for Steps 51–80 — 2026-12-20

The next schema cycle is pinned to the current source references below. The importer will retain source-native values in structured option/profile metadata; none of these changes imply that Proxyctl's runtime adapters execute the options.

### Mihomo

- Common outbound fields: [official common proxy fields](https://wiki.metacubex.one/en/config/proxies/). This documents ip-version, udp, interface-name, routing-mark, tfo, mptcp, dialer-proxy, and smux semantics. The prior 31–50 cycle covers a subset; this cycle audits protocol-specific schemas and aliases.
- TLS: [official Mihomo TLS proxy fields](https://wiki.metacubex.one/en/config/proxies/tls/). The schema distinguishes SNI from name-cert-verify, describes mTLS certificate/private-key pairing, and scopes client-fingerprint to VMess/VLESS/Trojan/AnyTLS. ECH and REALITY fields are separate nested objects.
- Protocol-specific schemas must be checked against the corresponding official Mihomo proxy pages and the tagged v1.19.34 Go structs/builders before accepting additional aliases. Do not copy fields from Clash-family forks without verifying Mihomo's own schema.

### sing-box

- Shared TLS: [official sing-box TLS configuration](https://sing-box.sagernet.org/configuration/shared/tls/). The 1.14.10 stable schema distinguishes outbound and inbound fields; 1.15-only fields such as certificate_sha256 must not be retroactively claimed as stable 1.14.10 support. Outbound uTLS, REALITY, ECH, pins, client certificate/key material and TLS version bounds are independently scoped.
- Tagged source evidence should take precedence over rolling testing branch definitions. Retain the source object only after its shape has passed version-pinned structural validation.

### OpenVPN

- [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) defines directive arity and option semantics.
- [OpenVPN cipher negotiation](https://github.com/OpenVPN/openvpn/blob/master/doc/man-sections/cipher-negotiation.rst) explains the 2.5+ data-ciphers negotiation order, 2.6 defaults, optional ? cipher prefix, and the compatibility role of data-ciphers-fallback/legacy cipher. The importer must not treat a legacy cipher as an unconditional negotiated cipher in TLS mode.

### Verification boundary

These references are source-format evidence, not proof that the importer currently implements every field. Every new accepted setting requires positive and malformed-input regression cases, preservation assertions, and explicit diagnostics for settings that cannot be represented by a standalone node. Native-core validation remains a separate acceptance layer.


## Step 59 implementation — Mihomo WireGuard address validation (2026-12-20)

The Mihomo WireGuard importer now validates top-level `ip` as an IPv4 address/prefix and `ipv6` as an IPv6 address/prefix. Each peer's `allowed-ips` item must parse as an IPv4 or IPv6 CIDR with a prefix length within the address family's bounds. This follows the documented distinction between local interface addresses and peer AllowedIPs. The complete peer array remains preserved; no cryptographic key validation was added because existing accepted fixtures and upstream client representations may use key material that requires separate decoding/compatibility decisions. Regression coverage includes wrong address families, malformed addresses, out-of-range prefixes, and invalid AllowedIPs. Commit sequence: `146b115f`, `74defec9`, `5e6f5a59`. Maintainer verification pending.


## Steps 54, 59, 64 and 79 implementation notes — 2026-12-20

- **Mihomo REALITY (Step 54):** short-id now accepts only even-length hexadecimal text up to 16 characters. The existing public-key and ML-KEM option preservation is unchanged. Regression cases cover non-hex text, odd-length text, and overlong values. This is structural validation, not a check that a key matches a particular server.
- **Mihomo WireGuard (Step 59):** top-level ip/ipv6 fields are parsed as the corresponding address family with optional prefix lengths; peer AllowedIPs entries must be valid IPv4/IPv6 CIDRs with in-range prefixes. Full peer arrays remain preserved. Synthetic test keys are intentionally not cryptographically validated.
- **Mihomo SSH (Step 64):** host-key and host-key-algorithms sequences remain bounded to 64 entries and each populated item must be non-empty, control-free and at most 8192 bytes. Empty list remains possible to represent the documented accept-all behavior; empty elements are rejected.
- **OpenVPN (Step 79):** the 2.6 optional cipher marker is accepted only once at the beginning of a data-ciphers entry; it is retained in the normalized list. The cipher allowlist still validates the underlying cipher name. This does not reinterpret legacy cipher as an unconditional negotiated cipher.

Commits: WireGuard `146b115f`, `74defec9`, `5e6f5a59`; SSH `a2c3c072`, `3cec4bea`; REALITY `54093e9c`, `7226c080`; OpenVPN `071334f1`, `4f5f9cb6`. A recovery commit (`6a5979d5`) restored the Mihomo test file after an erroneous duplicate-prefix edit and re-applied the SSH regression additions. Maintainer verification pending.


## Additional protocol-schema increments — 2026-12-20

The following source-backed schema increments are committed and await maintainer verification:

- **Mihomo TrustTunnel (Step 67):** validates QUIC boolean, congestion-controller and BBR profile enums, bounded multiplex counts, nonzero min-streams/max-connections, and max-streams conflicts. TrustTunnel's documented client-fingerprint example is admitted by the scoped fingerprint allowlist. It does not claim that every optional TrustTunnel field is now covered.
- **Mihomo MASQUE (Step 68):** validates base64-encoded key strings, local IPv4/IPv6 CIDR family, MTU, network modes, the documented h3-l4proxy/UDP incompatibility, congestion/BBR settings, handshake timeout and nested IP-stack mode/controller. The implementation uses bounded structural checks; it does not cryptographically parse the ECDSA key material.
- **Mihomo ShadowQUIC (Step 69):** validates QUIC version lists, boolean switches, congestion/BBR enums, non-empty bounded bandwidth strings, and bounded keepalive/window/concurrency values.
- **Mihomo Sudoku (Step 70):** validates the AEAD enum, padding 0–100 bounds/order, 8-symbol custom-table composition (2 x, 2 p, 4 v), bounded custom-table lists, multiplex enum, and typed HTTPMask nested fields.
- **sing-box uTLS (Step 71):** validates the documented fingerprint enum (including `randomized`) while preserving the enabled fingerprint under the normalized `fp` option. Empty fingerprint remains accepted because upstream defaults to Chrome.
- **sing-box REALITY (Step 72):** enabled REALITY requires a non-empty public key; short IDs are empty or even-length hexadecimal strings up to 16 characters. The importer does not prove that the public key belongs to a server.
- **sing-box ECH (Step 73):** non-empty inline config and config_path cannot both be set. An empty inline config remains compatible with DNS-resolved configuration.
- **sing-box WebSocket (Step 76):** arbitrary string-valued header mappings are accepted and preserved as `ws_headers`; Host is additionally normalized to the shared host option. Header names and values reject controls, and values reject CR/LF/NUL.
- **OpenVPN (Step 79):** optional `?` is accepted once at the beginning of each data-ciphers entry and retained in the output list. The underlying cipher remains checked against the supported set.

Implementation/test commits: TrustTunnel `f448f28b`, `fcb95e90`, `6c26f508`; ShadowQUIC `92a7f601`, `3ab4d83f`; Sudoku `bfd6ad21`, `4af8059b`, `7f0473c1`; MASQUE `f1cc1fb3`, `9a1f30b3`, `ba1fbc05`; sing-box uTLS `6f5372f3`, `86006c3e`; REALITY `9a13f20d`, `2cb5e2b3`; ECH `3bbb9ff5`, `9bdf7098`; WebSocket `b246a2bb`, `0db3f57e`; OpenVPN `071334f1`, `4f5f9cb6`. Verification remains pending; no Rust checks have been run in the user's local environment for these commits.


## Steps 51–80 implementation and audit completion — 2026-12-20

The thirty-step schema cycle now has implementation or explicit existing-coverage regression increments across all planned areas. This is a maintainer-verification-pending checkpoint, not a claim that the Rust suite passes.

### Mihomo

- CA fields are type-checked and bounded: ca paths are limited to 4096 bytes and reject controls; ca-str inline material is limited to 256 KiB and permits PEM line breaks/tabs while rejecting other controls. Both fields remain separately preserved.
- SNI/server-name and name-cert-verify values reject whitespace/control injection and names longer than 253 bytes. Root and nested TLS aliases for server name, ALPN and client fingerprint are checked for conflicts.
- Hysteria v1 up/down values must be non-empty bounded strings; hop interval and receive windows are bounded. Hysteria2 bandwidth and handshake-timeout fields are typed/bounded; hopping interval tests cover positive single values/ranges and malformed/comma-separated forms.
- WireGuard local addresses and AllowedIPs are checked as IP/CIDR values with correct family and prefix bounds. Existing MTU and reserved-field validation remains; no cryptographic key validation is claimed.
- SSH requires a password or private key, passphrases require a private key, and host-key lists are bounded and reject empty/control-bearing items.
- TrustTunnel, MASQUE, ShadowQUIC and Sudoku gained protocol-specific typed/bounded validation as described in the coverage plan. TrustTunnel's documented client fingerprint field is included in the fingerprint allowlist.
- Mieru transport/multiplex/handshake enums and traffic-pattern base64 behavior have positive and negative regression coverage.

### sing-box

- TLS uTLS fingerprint values follow the documented list; empty uses the upstream Chrome default.
- Enabled REALITY requires a non-empty public key and validates short-ID hexadecimal shape.
- ECH inline config values are base64-decoded and non-empty; non-empty inline config conflicts with config_path.
- TLS SHA-256 pin fields validate base64 and decoded 32-byte length. This includes certificate_sha256 even though the official docs mark that field as introduced in 1.15.0; consumers targeting 1.14.10 should not infer that this particular field is available there.
- Outbound client certificate/key material must be supplied as a pair.
- WebSocket custom headers, HTTP/HTTPUpgrade headers, HTTP method/timeouts, and gRPC keepalive/permit_without_stream fields are validated and retained in structured options.

### OpenVPN

- OpenVPN 2.6 optional data-cipher marker is validated and preserved.
- The existing connection-block expander was audited and now has a regression test demonstrating per-block remote port/protocol isolation. The attempted change to the flat parser was reverted because the actual connection-aware parser already expands blocks independently.

### Main commits in this cycle

Mihomo: `146b115f`, `54093e9c`, `f448f28b`, `92a7f601`, `bfd6ad21`, `f1cc1fb3`, `2fef2831`, `a7796b15`, `460dc87c`, `6572cd9c`.
Structured sing-box: `dcd62d48`, `82797fd7`, `6f5372f3`, `9a13f20d`, `3bbb9ff5`, `aea3727f`, `7eb80f97`, `b246a2bb`, `cc13c3fb`, `c9ec3583`.
OpenVPN: `4f5f9cb6` (optional cipher support), `79db01a3` (connection-block regression coverage). Additional test, recovery and documentation commits are listed in Git history.

All Steps 51–80 remain pending maintainer local verification. Do not mark the cycle verified until focused package tests, workspace tests, formatting and Clippy all pass.


## Local verification fixes for Steps 51–80 — 2026-12-20

The maintainer's first local verification found source-generation escaping and test-call issues before Rust compilation. Corrected Mihomo PEM control-character matching to use Rust newline/carriage-return/tab character literals, corrected sing-box HTTP header CR/LF/NUL character literals in both validation paths, borrowed the temporary replaced ShadowQUIC fixture strings when calling `parse_profile`, and applied rustfmt's required wrapping to the OpenVPN connection-block regression assertions. These are compile/format corrections only; they do not change accepted input semantics. OpenVPN's focused package tests passed locally (25/25) in the reported run. The Mihomo, sing-box, workspace, formatting and Clippy checks must be rerun before this cycle can be marked verified.


## Mihomo protocol option preservation and fixture corrections — 2026-12-20

The first focused local run showed that several protocol validators accepted fields that were then removed by the generic exclusion list. The Mihomo node conversion now explicitly re-adds validated TrustTunnel QUIC/TLS fields, ShadowQUIC transport/congestion/window fields, Sudoku AEAD/padding/table/HTTPMask fields, and MASQUE address/MTU/network/congestion/timeout fields as typed JSON options. Validation remains structural; these settings are not executed by the importer.

The MASQUE negative fixtures now mutate a single existing YAML field rather than appending duplicate mapping keys (which made the YAML itself invalid before validation). The TLS alias regression exercises the lower-level proxy parser directly because the public profile parser intentionally rejects mapping-valued `tls:` entries: the checked native Mihomo schema requires `tls` to be a boolean. This preserves alias-conflict regression coverage without broadening native profile acceptance. The five focused Mihomo tests and the full package/workspace checks still require maintainer rerun.


## sing-box TLS regression fixture corrections — 2026-12-20

The maintainer's focused tests exposed three fixture expectation errors rather than parser defects. The certificate_sha256 preservation assertion now expects the exact valid Base64 pins supplied by its fixture (the previous expected values were synthetic non-Base64 labels). The WebSocket invalid-header fixture now contains actual CR/LF characters rather than the two-character escaped text sequence, so it genuinely exercises header-injection rejection. The advanced TLS fixture now uses a valid non-empty Base64 ECH config value (`AQ==`) rather than the invalid literal `fixture`. The implementation continues to validate pin digests as 32 decoded bytes, reject control characters in header values, and validate inline ECH config encoding. Official sing-box docs identify `certificate_sha256` as a client TLS field introduced in 1.15.0, while `certificate_public_key_sha256` predates it; version compatibility must remain explicit.

### Sing-box ECH fixture assertion correction

- Updated the advanced TLS preservation test's expected ECH config from the prior invalid placeholder `fixture` to the valid Base64 fixture `AQ==`, matching the input fixture introduced for ECH validation.
- Test-only correction; importer validation and option preservation behavior are unchanged.

## sing-box TLS engine-specific fields and ECH PEM — 2026-12-20

- Official shared TLS documentation distinguishes the Go engine from Apple and Windows engines. Apple/Windows support only the documented common subset; they do not support disable_sni, cipher_suites, curve_preferences, client certificate/key fields, fragment, kernel_tx, kernel_rx, ech, utls, or reality. The importer now rejects those Go-only fields when either non-Go engine is selected rather than retaining unusable settings.
- ECH client config is a PEM line array with block type ECH CONFIGS, not a list of independent Base64 strings. The importer now checks the PEM envelope and Base64 body, allows an empty array/string for DNS discovery, and rejects raw Base64, malformed labels and malformed bodies. It does not decode or semantically validate the ECHConfigList internals.
- Evidence: official sing-box shared TLS docs https://sing-box.sagernet.org/configuration/shared/tls/ and tagged upstream implementation behavior showing pem.Decode with block type ECH CONFIGS.

## sing-box TLS/transport field follow-ups — Steps 81–87 (2026-12-20)

- Step 81: the sing-box v1.14.10 shared TLS schema explicitly limits Apple/Windows engines to common TLS fields; Go-only options are now rejected when a non-Go engine is selected.
- Step 82: outbound ECH config is a PEM line array/string containing one ECH CONFIGS block. The upstream implementation uses PEM decoding and checks the block type. The importer validates the envelope and Base64 payload, not the inner ECHConfigList.
- Step 83: outbound TLS spoof is a whitelisted SNI; the importer rejects empty values, IP literals, whitespace/control characters and overlong names. It does not check privileges or platform availability.
- Steps 84–85: TLS and HTTP/gRPC transport duration fields now use the upstream duration syntax (compound units, fractions, sign, microsecond spellings and the upstream day extension) rather than accepting arbitrary strings.
- Step 86: WebSocket max_early_data is bounded to uint32, matching the v1.14.10 Go option type.
- Evidence: https://sing-box.sagernet.org/configuration/shared/tls/ ; https://sing-box.sagernet.org/configuration/shared/v2ray-transport/ ; tagged v1.14.10 option/tls.go and option/v2ray_transport.go.

## Steps 81–110 — sing-box TLS/transport and Mihomo XHTTP (2026-12-20)

### sing-box 1.14.10

- Outbound TLS engine validation follows the tagged Go option struct and the platform TLS engine's unsupported-field checks. Apple/Windows engine selections reject Go-only fields.
- ECH client config is a PEM block of type ECH CONFIGS, represented as a line array or full string. The importer validates the PEM envelope and Base64 payload; it does not parse the inner ECHConfigList.
- TLS spoof_method is an enum independent of the spoof hostname for the Go engine: an empty spoof disables injection and a method alone remains inert. Apple/Windows reject either non-empty spoof field per tagged ValidateSystemTLSOptions. IP literals are rejected for non-empty spoof SNI.
- TLS handshake/fragment fallback and HTTP/gRPC transport timers use the tagged sing duration syntax, including compound units, fractions, microsecond spellings and the upstream day extension.
- WebSocket max_early_data is uint32. V2Ray HTTPHeader is map[string]Listable[string], so WS/HTTP/HTTPUpgrade header values accept a string or string array while rejecting control characters.
- The QUIC V2Ray transport is a valid empty-options transport in the tagged v1.14.10 option union.
- Source-native TLS flags and nested uTLS/REALITY objects are preserved with their JSON types, including disabled TLS settings. Profile-level log, ntp, certificate, certificate_providers, http_clients, network_namespaces and services sections are archived instead of being mistaken for missing outbounds. Root outbounds accept sing-box type or Xray protocol discriminators.

### Mihomo v1.19.34 XHTTP

- Expanded the VLESS-only xhttp-opts schema to cover the tagged VlessOption/XHTTPOptions and nested reuse/download structures: padding, session/sequence placement, uplink method/data, chunk/range controls, reuse settings, download proxy fields, headers, ALPN and TLS sub-options.
- Numeric range strings are parsed with Mihomo's min-max semantics; positive requirements are applied to POST sizing/intervals, session-length lower bounds and session ID space capacity. The session table alphabet must provide more than 2.1 billion possible IDs; uuid and empty-table modes retain their documented special behavior.
- Reuse max-concurrency and max-connections cannot both be active. Padding placement/key/header/method are gated by x-padding-obfs-mode; x-padding-header is limited to header/queryInHeader placement.
- Download settings validate receive-buffer bounds, port/boolean/list types, ECH Base64 config, certificate/key pairing and REALITY fields. The complete xhttp-opts object is preserved in a namespaced typed option.
- Evidence: https://sing-box.sagernet.org/configuration/shared/tls/ ; https://sing-box.sagernet.org/configuration/shared/v2ray-transport/ ; tagged sing-box v1.14.10 option/tls.go, option/v2ray_transport.go, common/tlsspoof/spoof.go and SagerNet/sing common/json/badoption duration decoder; https://wiki.metacubex.one/en/config/proxies/transport/ ; tagged Mihomo v1.19.34 adapter/outbound/vless.go and transport/xhttp/config.go.

**Implementation status:** Steps 81–110 have source-backed implementation and regression coverage committed. Maintainer formatting, focused package tests, workspace tests and warning-denied Clippy are pending.


### sing-box TLS engine validation precision correction — 2026-12-20

The tagged v1.14.10 common/tls/system_client.go checks effective option values, not mere field presence: empty/false defaults are accepted; enabled ECH/uTLS/REALITY, active fragment/record_fragment, disable_sni, non-empty cipher/curve/client-certificate settings, active kernel TLS and non-empty spoof options are unsupported by Apple/Windows. certificate_public_key_sha256 conflicts with certificate or certificate_path on those engines. The importer now mirrors these conditions. For the Go engine, empty spoof disables injection and spoof_method alone remains inert. Apple/Windows reject either non-empty spoof or spoof_method, matching ValidateSystemTLSOptions. Outbound certificate is Listable[string], so a line array is accepted and preserved. Evidence: tagged https://github.com/SagerNet/sing-box/blob/v1.14.10/common/tls/system_client.go and option/tls.go.

### sing-box TLS default and engine semantics — 2026-12-20

The tagged OutboundTLSOptions.Enabled field is a bool with false as its zero value. A present tls object without enabled:true is therefore inactive; the importer now archives the complete TLS object under tls_config rather than activating TLS implicitly. System TLS engine validation is skipped for disabled TLS. When enabled, Apple/Windows checks are value-based: false/empty unsupported fields are accepted; active unsupported features are rejected. The outbound certificate field is Listable[string], and certificate_public_key_sha256 conflicts with custom certificate material on system engines. Evidence: tagged option/tls.go and common/tls/system_client.go at sing-box v1.14.10.

### Mihomo XHTTP validation correction — 2026-12-20

The public Mihomo transport reference documents only `x-padding-placement` as conditional on `x-padding-obfs-mode`; padding key and method are not gated by that flag, so the importer now accepts them independently while continuing to validate their enum/type and header-placement relationships. `session-length` requires a positive lower bound when `session-table` is non-empty or `uuid`; an empty table leaves the length inactive. UUID mode does not need a generated alphabet-capacity calculation, but still rejects a zero starting length. Reference: https://wiki.metacubex.one/en/config/proxies/transport/ and the MetaCubeX Mihomo XHTTP documentation.


## Local verification follow-up — sing-box profile metadata and ECH fixture

- Root `experimental` is now retained in the sing-box profile archive alongside other profile-level sections. Its settings are preserved as data and are not activated as runtime behavior.
- The advanced outbound TLS fixture now uses the documented PEM `ECH CONFIGS` envelope. A bare Base64 payload is not a valid sing-box ECH `config` line array; this corrects the fixture without relaxing validation.


## Local verification follow-up — sing-box TLS engine and spoof defaults

- The Apple/Windows engine fixture no longer includes `certificate_sha256`, which was added in sing-box 1.15.0 and is outside the importer’s 1.14.10 target. The fixture retains supported common TLS settings; the engine validator continues to reject unsupported active features.
- For the Go engine, an empty `spoof` disables SNI spoofing; `spoof_method` alone does not activate it and remains a valid inert setting. Apple/Windows reject any non-empty `spoof` or `spoof_method`, as required by the tagged system-engine validator.

## XHTTP root-option validation placement correction — 2026-12-20

The Mihomo XHTTP range and session-capacity validators now run against the top-level `xhttp-opts` mapping, where `x-padding-bytes`, `uplink-chunk-size`, POST sizing/intervals, `session-table` and `session-length` are defined. They were previously called from the nested `download-settings` validator, which neither owns those keys nor allows them in its schema; consequently malformed top-level ranges bypassed checks. The validation rules themselves are unchanged: ranges must be ordered/non-negative (and positive where required), session-length must have a positive lower bound, and the selected alphabet's minimum-length space must exceed 2.1 billion. Evidence: https://wiki.metacubex.one/en/config/proxies/transport/.


## Mihomo VMess mKCP and Mekya transport schemas — 2026-12-20

The Mihomo transport reference documents mKCP and Mekya as VMess-only transports. mKCP accepts the typed `uint32` tuning fields (`mtu`, `tti`, uplink/downlink capacity, write/read buffers), a boolean congestion flag, string seed, and the documented packet-header enum (`none`, `srtp`, `utp`, `wechat-video`, `dtls`, `wireguard`; empty header remains accepted as the default). Mekya requires its matching `mekya-opts` object with a URL and supports integer aggregation/request/polling/pool controls plus a nested KCP object using the same mKCP schema. Both complete option objects are retained as typed source options. The importer does not claim that Proxyctl's current adapter can activate these transports.

Evidence: https://wiki.metacubex.one/en/config/proxies/transport/ and Mihomo v1.19.34 API types for `mkcp.Config` and `mekya.Config`.


## Mihomo XHTTP receive-buffer integer boundary — 2026-12-20

The `max-receive-buffer-per-stream` field in both root `xhttp-opts` and nested `download-settings` is bounded to the signed 32-bit range `0..=2147483647`, not the platform-sized Go `int` range. The validator now enforces the documented upper bound at both locations. Evidence: https://wiki.metacubex.one/en/config/proxies/transport/.

## sing-box v1.14.10 outbound DialerOptions and Xray v26.11.9 SocketConfig — 2026-12-20

### sing-box

The source audit is pinned to `SagerNet/sing-box` tag `v1.14.10`, especially `option/outbound.go`, `option/types.go`, and `constant/network.go`.

- `DialerOptions` embeds `AbstractDialerOptions`. The tagged struct defines `detour`, `bind_interface`, `inet4_bind_address`, `inet6_bind_address`, `bind_address_no_port`, `protect_path`, `routing_mark` (`FwMark`, uint32 or base-0 string (decimal, hexadecimal, binary, or octal)), `reuse_addr`, `netns`, `connect_timeout`, `tcp_fast_open`, `tcp_multi_path`, `disable_tcp_keep_alive`, `tcp_keep_alive`, `tcp_keep_alive_interval`, `udp_fragment`, `domain_resolver`, `network_strategy`, `network_type`, `fallback_network_type`, `fallback_delay`, and deprecated `domain_strategy`.
- `DomainResolveOptions` accepts either a server string or an object. The object requires `server` and supports `timeout`, `strategy`, `disable_cache`, `disable_optimistic_cache`, `rewrite_ttl` (uint32), and `client_subnet`.
- v1.14.10 `DomainStrategy` values are empty/`as_is`, `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, and `ipv6_only`. `NetworkStrategy` values are `default`, `fallback`, and `hybrid`. `InterfaceType` values are `wifi`, `cellular`, `ethernet`, and `other`.
- The importer validates these typed fields and retains their source values. `inet4_bind_address` and `inet6_bind_address` are not included in the validation claim because the complete `badoption.Addr` wrapper semantics were not audited here. OS-specific support, referenced tag existence, namespace availability and runtime network behavior are not tested.

Evidence:
- https://github.com/SagerNet/sing-box/blob/v1.14.10/option/outbound.go
- https://github.com/SagerNet/sing-box/blob/v1.14.10/option/types.go
- https://github.com/SagerNet/sing-box/blob/v1.14.10/constant/network.go
- https://sing-box.sagernet.org/configuration/shared/dial/

### Xray

The source audit is pinned to `XTLS/Xray-core` tag `v26.11.9`, `infra/conf/transport_sockopt.go`.

- `SocketConfig` defines signed int32 fields `mark`, `tcpKeepAliveInterval`, `tcpKeepAliveIdle`, `tcpWindowClamp`, `tcpMaxSeg`, and `tcpUserTimeout`; `tcpFastOpen` accepts bool or numeric JSON values.
- String/boolean fields include `tproxy`, `domainStrategy`, `dialerProxy`, `tcpCongestion`, `interface`, `addressPortStrategy`, `acceptProxyProtocol`, `penetrate`, `v6only`, and `tcpMptcp`.
- `domainStrategy` and `addressPortStrategy` are checked against the tagged builder's accepted values. Happy Eyeballs uses bool/uint64/uint32 fields with source defaults. `customSockopt` is an array of string-valued records; `trustedXForwardedFor` is a string array.
- The importer preserves the complete source object. It does not activate privileged socket behavior, verify kernel congestion-control availability, or prove that a particular operating system supports an option.

Evidence:
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_sockopt.go
- https://xtls.github.io/config/transports/sockopt.html



### Structured dial/socket validation follow-ups

- sing-box routing marks now follow Go base-0 integer string prefixes (decimal, `0x`, `0b`, `0o`, and leading-zero octal) and remain bounded to uint32.
- Xray enum fields now reject non-string JSON values rather than accidentally treating failed string extraction as an absent/default value.
- Xray `tcpFastOpen` numeric behavior follows the tagged builder's positive-value clamp to `math.MaxInt32`; values below the int32 minimum are rejected. A regression covers the clamp boundary.
- Additional follow-up commits: sing-box `2a77ff29`, `b3ba0ad0`, `2552a949`; Xray `e86a78c3`, `b9d2e1c0`.

## Xray v26.11.9 TLS and REALITY client security schema — 2026-12-20

Primary source: XTLS/Xray-core tag v26.11.9.

- infra/conf/transport_security.go defines TLSConfig, TLSCertConfig, and outbound REALITY client/server fields. TLS allowInsecure=true now triggers a removed-feature error. Certificate inline data and keys are []string; file paths and usage are strings; OCSP stapling is uint64; one-time loading and chain building are booleans. Unknown certificate usage strings fall back to encipherment, so the importer validates the type but does not reject unknown usage labels.
- TLS fingerprint names are resolved through transport/internet/tls.GetFingerprint. TLS permits the special unsafe value, while nil-returning random presets are not accepted by the TLS builder. REALITY requires a non-nil fingerprint lookup, so unsafe and nil-returning random presets are invalid there. The importer pins the reviewed registry names and preserves the exact source spelling while applying case-insensitive validation.
- pinnedPeerCertSha256 is a comma-separated list of hexadecimal SHA-256 digests; colons are removed before decoding and each decoded digest must be 32 bytes. verifyPeerCertByName is a comma-separated string list.
- echServerKeys uses standard Base64 and is decoded into a sequence of uint16-length-prefixed private-key and ECHConfig records by ConvertToGoECHKeys. The importer checks Base64 and record framing, not the cryptographic key material. echConfigList accepts standard Base64 directly or a DNS resolver URL form handled by ApplyECH (https://, h2c://, or udp://, optionally prefixed by name+).
- ALPN is a StringList; the builder rejects multiple entries when one is fromMitm. Curve preferences are also a StringList. TLS version strings are switched only for 1.0, 1.1, 1.2, and 1.3; unknown strings are ignored by the builder, so the importer preserves unknown string values rather than asserting they are valid negotiated versions.
- REALITY client password is the current alias for legacy publicKey; a non-empty password overwrites publicKey in the upstream builder, while an empty password is treated as absent. The importer accepts the empty-password fallback to publicKey; if both aliases are non-empty but differ, it rejects the ambiguity rather than silently selecting one. Its public key is raw URL-safe Base64 decoding to 32 bytes. shortId is hex decoded into an eight-byte destination and must be at most 16 hex characters. mldsa65Verify uses raw URL-safe Base64 and must decode to 1952 bytes. Empty SpiderX defaults to /; non-empty SpiderX must begin with /.

Evidence:
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_security.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/tls.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/config.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/ech.go


Implementation follow-ups: Xray TLS/REALITY validation `0aac05d1`; empty password alias fallback `73a9cdfe` and `e2aefc72`.


### Xray TLS/REALITY regression fixture correction — 2026-12-20

Updated legacy structured-importer fixtures to use source-valid encodings now required by the Xray v26.11.9 audit: 32-byte raw URL-safe Base64 REALITY public keys, 1952-byte ML-DSA-65 verification material, correctly framed Base64 ECH server-key records, and Base64 ECHConfigList data. Multiple SHA-256 pins are comma-separated; colon separators belong within an individual digest, not between separate digests. These are fixture corrections, not validation relaxations. The SHA-256 pair loop now uses fixed-size slice chunks to satisfy the Rust 1.100 Clippy lint.


Xray fixture follow-up: the advanced TLS fixture's ECH server-key payload now contains a complete uint16-length-prefixed key/config pair (not a truncated record). The REALITY/TLS test checks `pinnedPeerCertSha256` through the established `pcs` mapped option; it is intentionally not duplicated in the namespaced advanced-TLS object. This preserves existing adapter-facing option mapping.

Xray ECH fixture byte-level correction: the minimal framed record `[0,1,1,0,1,2]` is Base64 `AAEBAAEC` (one-byte private key followed by a one-byte ECH config). The previous fixture literal did not encode the complete framing accepted by `valid_xray_ech_server_keys`; both the input and preservation expectation now use `AAEBAAEC`.


## Xray v26.11.9 outbound transport settings audit — Steps 181–210

The audit is pinned to `XTLS/Xray-core` tag `v26.11.9`, primarily `infra/conf/transport_method.go` and `transport/internet/kcp/config.go`.

- WebSocket settings include host, path, string-valued header map, acceptProxyProtocol and uint32 heartbeatPeriod. The builder extracts a Host header case-insensitively only when the independent host is empty; an explicit host wins. The importer retains the original object and emits the effective host/path.
- HTTPUpgrade settings include host, path, string-valued headers and acceptProxyProtocol. The tagged builder rejects Host in the custom headers map, case-insensitively.
- gRPC settings include authority, serviceName, multiMode, signed int32 idle_timeout/health_check_timeout/initial_windows_size, permit_without_stream and user_agent. The builder normalizes non-positive timeouts and negative initial windows to defaults; the importer preserves the source values.
- KCP settings use uint32 numeric fields, a string seed and a raw JSON header field. The tagged builder defaults MTU=1350, TTI=50, cwndMultiplier=1 and maxSendingWindow=2 MiB. It rejects MTU below 21, TTI outside 10..1000, cwndMultiplier below 1, or a zero sending-buffer size (integer maxSendingWindow / MTU). There is no upper MTU bound in this builder.
- KCP header is represented as json.RawMessage in the tagged config; this importer preserves it without claiming to interpret or activate it.

Evidence:
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/kcp/config.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/websocket/config.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/httpupgrade/config.go



## Xray v26.11.9 RAW/TCP header authenticator and removed HTTP transport — 2026-12-20

Primary sources are pinned to XTLS/Xray-core tag `v26.11.9`:

- `infra/conf/transport_internet.go` defines `StreamConfig` with `rawSettings` and `tcpSettings` as aliases for the same `TCPConfig`. If both are supplied, the upstream builder assigns `RAWSettings` over `TCPSettings`; the importer rejects simultaneous aliases to avoid ambiguous source intent.
- `infra/conf/transport_method.go` defines `TCPConfig.header` as raw JSON, loaded by a discriminator with `none` and `http` variants. `acceptProxyProtocol` is boolean. The importer retains false/default values but rejects true for outbound imports because it is listener-side proxy-protocol acceptance rather than an outbound node setting.
- The HTTP authenticator has optional `request` and `response` objects. Request fields are `version`, `method`, `path`, and `headers`; response fields are `version`, `status`, `reason`, and `headers`. Header values and request paths use Xray's custom `StringList`.
- `infra/conf/common.go` implements `StringList.UnmarshalJSON`: a JSON string is split on commas, or a JSON array of strings is accepted. Header maps are `map[string]*StringList`; null/non-string list values fail when the HTTP config is built. The importer validates these forms and archives the complete source TCP settings object. It does not execute header camouflage.
- The same `TransportProtocol.Build()` in `transport_internet.go` returns a removed-feature error for `h2`, `h3`, and `http` (legacy HTTP transport). The importer therefore rejects `h2` and `http` rather than claiming that the old HTTP/2 transport is active. Xray's current StreamConfig no longer has an `httpSettings` field.

Evidence:
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go
- https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/common.go

## Mihomo v1.19.34 Hysteria2 outbound QUIC options

The tagged adapter/outbound/hysteria2.go defines cwnd, udp-mtu, and handshake-timeout as Go int fields, and the four stream/connection receive-window fields as uint64. The importer validates these source types and preserves their numeric values. It does not impose a uint32 ceiling on the signed integer fields or reject negative values solely on the basis of sign; the source adapter itself passes these values into congestion, MTU, and timeout setup.

The exact quic-go dependency used by Mihomo v1.19.34 is github.com/metacubex/quic-go at 2548683b76f4. Its populateConfig replaces each zero receive-window value independently with the corresponding protocol default. Its validateConfig clamps only MaxStreamReceiveWindow and MaxConnectionReceiveWindow to the QUIC-varint maximum; it does not compare initial and maximum windows. The importer therefore accepts zero values and does not invent initial/max ordering checks. Values remain preserved as source options; no QUIC connection is constructed by the importer.

Evidence:
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria2.go
- https://github.com/MetaCubeX/quic-go/blob/2548683b76f4/config.go
- https://wiki.metacubex.one/en/config/proxies/hysteria2/

## Mihomo v1.19.34 TUIC outbound options

The tagged adapter/outbound/tuic.go defines TuicOption fields including token/uuid/password, ip, heartbeat-interval, ALPN, reduce-rtt, request-timeout, udp-relay-mode, congestion-controller, disable-sni, max-udp-relay-packet-size, fast-open, max-open-streams, cwnd, bbr-profile, certificate/private-key, receive windows, disable-mtu-discovery, max-datagram-frame-size, SNI, ECH options, and the UDP-over-stream extension.

The constructor chooses TUIC v4 when token is non-empty; otherwise it creates v5 from UUID/password. It defaults request-timeout when zero, heartbeat when <= 0, max UDP relay packet size when zero, max-open-streams when zero, cwnd when zero, and max-datagram-frame-size when zero. Receive windows are assigned to quic-go and replaced with TUIC-specific defaults when zero. UDP-over-stream version zero is normalized to the legacy version; only the current and legacy versions are accepted.

The importer validates credential ownership, scalar source types, ALPN string arrays, TLS certificate pairing and ECH structure. Numeric options are checked against the Go int representation rather than imposing positivity constraints that conflict with source defaults. This does not certify runtime usefulness of unusual negative values and does not instantiate a TUIC/QUIC client.

Evidence:
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/tuic.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/docs/config.yaml


TUIC integer decoding regression: YAML positive integers can be represented by serde_yaml as unsigned values even when they fit the tagged Go `int` fields. The importer accepts either signed or unsigned YAML integer representation up to `i64::MAX`, while rejecting floats, strings, and out-of-range values. The UDP-over-stream version enum is normalized through the same safe integer conversion before checking its accepted values. This is a YAML representation detail, not a change to Mihomo's source schema.


## sing-box v1.14.10 OpenVPN client endpoint schema — Steps 331–360

Pinned upstream sources:
- [option/openvpn.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/openvpn.go)
- [protocol/openvpn/client.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/openvpn/client.go)
- [OpenVPN client endpoint documentation](https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/)

- OpenVPNClientEndpointOptions embeds DialerOptions, ServerOptions and common OpenVPN endpoint settings. Its v1.14.10 field inventory includes TLS and static-key modes, one server or an ordered servers list, network selection, tunnel addresses/routes, authentication, TLS material/control-wrap, data-channel and timing options, interface settings, UDP NAT behavior and UDP timeout. The importer validates the nested client schema before archiving the original endpoint object.
- mode defaults to tls; only tls and static_key are accepted. server and servers are mutually exclusive and one must be supplied. A top-level server requires a nonzero uint16 server_port; each servers record requires its own server and port, with an optional per-remote network override.
- Network values follow the tagged enum udp, udp4, udp6, tcp, tcp4, tcp6; each remote can override the top-level network. Address and route fields use listable IP prefixes. Peer-address fields are IP literals and are family-specific.
- TLS mode requires a tls object and rejects active static-key, key-direction and legacy cipher fields. Static-key mode rejects TLS, username/password authentication, pull behavior, TLS renegotiation/handshake settings and TLS data-cipher fields; it requires static key material plus tunnel addresses and matching peer addresses for each configured IP family.
- Outbound TLS fields are typed against OpenVPNOutboundTLSOptions, including listable inline material/fingerprints, path strings, certificate enums/version bounds and nested control-wrap. A control-wrap key is required when a wrap type is selected; direction is meaningful only for tls_auth. remote_certificate_eku and remote_certificate_tls conflict in the tagged client builder.
- udp_mapping and udp_filtering are the three tagged NAT behavior enums. udp_timeout accepts an unsigned 32-bit seconds value or a duration string. The endpoint's on_demand field was added in sing-box 1.15.0 and is deliberately rejected by the v1.14.10 strict allowlist.
- The importer archives the complete endpoint in sing-box.endpoints; it does not flatten it into a ProxyNode, load certificate/key files, execute OpenVPN, create interfaces/routes, or activate system-level behavior. The existing generic dialer validator does not fully interpret the custom inet4_bind_address/inet6_bind_address wrappers; those remain retained source values rather than a complete semantic validation claim.


## sing-box v1.14.10 WireGuard endpoint schema — Steps 361–390

Pinned upstream sources:
- [option/wireguard.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/wireguard.go)
- [protocol/wireguard/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/wireguard/endpoint.go)
- [transport/wireguard/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/transport/wireguard/endpoint.go)
- [WireGuard endpoint documentation](https://sing-box.sagernet.org/configuration/endpoint/wireguard/)

- The tagged WireGuardEndpointOptions fields are system, name, uint32 MTU, listable local address prefixes, private key, uint16 listen port, peer list, duration-valued UDP timeout, UDP mapping/filtering enums, uint32 UDP NAT maximum, Go-int worker count, and embedded DialerOptions. The importer validates these source field types and preserves the complete endpoint object.
- Each peer contains optional endpoint address/port, public key, optional pre-shared key, listable allowed-IP prefixes, uint16 persistent keepalive, and a byte-array reserved field. The tagged endpoint constructor requires non-empty allowed IPs for every configured peer and accepts reserved bytes only when the supplied length is exactly three. WireGuard keys are standard Base64 and decode to 32-byte key material before being passed to wireguard-go.
- The endpoint constructor rejects a non-empty detour together with a nonzero listen port. MTU zero is a source default (1408); worker count remains a source Go int, and zero is preserved for the runtime's default behavior.
- UDP NAT mapping/filtering use the endpoint-independent, address-dependent, and address-and-port-dependent enum values. The v1.14.10 schema does not contain later gso or on_demand fields; the strict allowlist rejects them.
- This is source-schema validation and archival only. The importer does not read or activate a system interface, create a WireGuard device, install routes, resolve peer domains, or establish a tunnel. Common custom dialer address wrappers remain preservation-only, as in the earlier endpoint audit.


## sing-box v1.14.10 Tailscale endpoint schema — Steps 391–420

Pinned upstream sources:
- [option/tailscale.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/tailscale.go)
- [protocol/tailscale/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/tailscale/endpoint.go)
- [option/inbound.go at v1.14.10 — UDPTimeoutCompat](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/inbound.go)

- Tailscale endpoint options embed DialerOptions and include state directory, auth key, control URL, ephemeral mode, hostname, route acceptance, exit-node settings, advertised routes/tags, listener and DERP relay ports/endpoints, system-interface settings, UDP timeout, SSH server settings, and Taildrop directory.
- Advertised routes are arrays of netip.Prefix values. The endpoint constructor rejects default routes (0.0.0.0/0 and ::/0); advertise_exit_node cannot be combined with a non-empty exit_node.
- Advertise tags are listable strings. Relay static endpoints are arrays of netip.AddrPort values. SSH server accepts either a boolean or a strict object containing enabled, disable_pty, disable_sftp, and disable_forwarding.
- UDPTimeoutCompat accepts an unsigned 32-bit integer interpreted as seconds or the common duration string representation. Ports are uint16 and system_interface_mtu is uint32.
- This is strict source-schema validation and archival only. The importer does not authenticate to a tailnet, start a Tailscale daemon, create interfaces, advertise routes, accept routes, enable SSH, or create Taildrop state. Runtime platform/security-feature availability is not certified.


## sing-box v1.14.10 OpenConnect client endpoint schema — Steps 421–450

Pinned upstream evidence:
- [OpenConnect option types, sing-box v1.14.10](https://pkg.go.dev/github.com/sagernet/sing-box/option@v1.14.10)
- [option/openconnect.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/openconnect.go)
- [protocol/openconnect/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/openconnect/endpoint.go)
- [OpenConnect endpoint documentation](https://sing-box.sagernet.org/configuration/endpoint/openconnect/)

The v1.14.10 option model embeds DialerOptions and defines a required server URL; flavor enum; username/password/auth-group/cookie; token, mobile, CSD, HIP, TNCC and Fortinet host-check nested objects; DTLS, compression, IPv6, keepalive, PFS, MTU, DPD/reconnect/TNCC timing, queue and insecure-crypto settings; TLS trust/client/MCA material; and authentication form-entry overrides. The tagged type uses uint16 for dtls_local_port, uint32 for MTU/base MTU/queue length/UDP NAT maximum, uint64 for token counter, and duration wrappers for UDP timeout and timing fields.

- The server URL defaults to https when no scheme is supplied; user information, query and fragment are unsupported. The documented flavor values are anyconnect, gp, fortinet, f5, pulse and nc.
- A configured token requires a recognized mode and exactly one of secret or secret_path. The token counter is an unsigned 64-bit value. Mobile identity requires platform_version, device_type and device_unique_id together.
- CSD/HIP expose wrapper paths. TNCC has typed wrapper/device/user-agent/machine-identification fields and certificate records. Fortinet host-check contains two strings.
- TLS supports listable peer fingerprints and CA material plus path alternatives; client certificate/key and MCA certificate/key must each be configured as pairs. Inline material conflicts with its corresponding path.
- Form entries match by submission_key or by form_id plus name; promote conflicts with value. OpenConnect docs also specify compression_disabled conflicts with compression_mode=all, tcp_keep_alive_enabled conflicts with disable_tcp_keep_alive, and non-negative DPD/reconnect/TNCC durations. MTU and base_mtu are bounded at 65535.
- on_demand is documented as added in sing-box 1.15.0 and is not part of the v1.14.10 option struct; the strict allowlist rejects it.
- This importer validates the source structure and selected documented cross-field constraints, then archives the complete endpoint. It does not authenticate, launch OpenConnect, invoke CSD/HIP/TNCC wrappers, create a tunnel interface, or change host routes/DNS. It does not verify PEM material, certificate fingerprints, token secrets, or server reachability.


## sing-box v1.14.10 OpenVPN server endpoint schema — Steps 451–480

Pinned upstream sources:
- [option/openvpn.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/openvpn.go)
- [protocol/openvpn/server.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/openvpn/server.go)
- [protocol/openvpn/endpoint.go at v1.14.10](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/openvpn/endpoint.go)
- [OpenVPN Server endpoint documentation](https://sing-box.sagernet.org/configuration/endpoint/openvpn-server/)

- The server option model embeds ListenOptions and common OpenVPN endpoint settings. It includes mode/network, remote peer settings for UDP static-key mode, max_clients, address pools, peer addresses, topology, duplicate-CN policy, username/password users, static key material, inbound TLS, data-channel cipher settings, MSS/replay controls, pushed routes/DNS/search domains/DHCP options, keepalive and renegotiation timing.
- The tagged constructor defaults mode to TLS, network to UDP, MTU to the OpenVPN transport default, and topology to subnet in TLS mode or p2p in static-key mode. Address pools are required, valid, and limited to one IPv4 and one IPv6 prefix. TLS mode requires TLS options and rejects static-key-only fields; static-key mode rejects TLS, users, duplicate-CN, push, TLS timing/renegotiation and TLS data-cipher fields.
- Static-key mode requires exactly one inline/path static key source, validates key direction, requires a peer address for each configured IP family and rejects a peer address without its matching local address. UDP static-key mode requires remote plus nonzero remote_port; TCP static-key mode rejects those fields. max_clients is 0 or 1 in static-key mode and has a documented maximum of 16,777,215.
- TLS mode requires server certificate and private key material, with inline/path exclusivity. Client certificate verification policy is require/optional/none; require/optional need client CA material or peer fingerprints. TLS control-wrap supports tls_auth/tls_crypt/tls_crypt_v2, requires a key when configured, restricts direction to tls_auth and force_cookie to tls_crypt_v2. remote_certificate_eku conflicts with explicit remote_certificate_tls.
- Push options include listable routes, DNS addresses, search domains, DHCP strings, redirect-gateway flags, DNS server records and ping durations. Each modern DNS server requires an addresses list; addresses may be IP literals or IP:port (IPv6 with brackets), with DNSSEC and transport enums. The importer validates shape and type but does not resolve or contact DNS servers.
- The endpoint constructor creates a listener and OpenVPN server, and its Start path starts the tunnel device. Import-time validation must never invoke these paths. The importer archives the complete endpoint and must not bind sockets, authenticate clients, create interfaces/routes, push settings, or activate system networking.


Implementation checkpoint: `valid_singbox_openvpn_server_endpoint` now applies the nested validator during endpoint archival. The validator covers the tagged listener fields, OpenVPN shared endpoint settings, TLS/static-key ownership, address-family cardinality, user record types, server TLS material and verification policy, control-wrap constraints, pushed routes/DNS and DNS server records, cipher/replay/MSS/timing fields, and source integer bounds. `UDPTimeoutCompat` accepts uint32 seconds or a duration string. Pushed DNS address targets accept IP literals or socket addresses with nonzero ports. A focused regression archives TLS and static-key fixtures and rejects malformed/conflicting variants. This does not start the endpoint or perform any listener, tunnel, route, or authentication action.


## sing-box v1.14.10 Cloudflare Origin CA certificate provider

Official upstream sources:
- `option/origin_ca.go` defines `CloudflareOriginCACertificateProviderOptions`: listable `domain`, `data_directory`, `api_token`, `origin_ca_key`, `request_type`, `requested_validity`, and `http_client`.
- `service/origin_ca/service.go` normalizes hostnames by trimming whitespace/trailing dots, lowercasing, rejecting empty/IP hostnames, allowing only a single leading `*.` wildcard with a multi-label suffix, de-duplicating and sorting. It requires at least one domain and exactly one non-empty credential source: API token or Origin CA key.
- Request type is case-insensitive on decode and limited to `origin-rsa` / `origin-ecc`, defaulting to RSA. Requested validity is a uint16 enum: 0, 7, 30, 90, 365, 730, 1095, or 5475 days; zero selects the 5475-day default.
- `http_client` accepts a shared-client tag string or an inline HTTP client object. The v1.14.10 object supports engines `go` / `apple`, versions 0–3 (zero defaults to HTTP/2), headers with listable string values, HTTP/2 or QUIC-specific fields by version, outbound TLS, and common DialerOptions. The upstream Apple engine excludes HTTP version selection/fallback and HTTP2/QUIC-specific fields.
- The provider constructor resolves an HTTP transport, and the Start path can load/store private keys and certificates, call Cloudflare's API, and renew certificates. Importer validation only archives configuration; it must not resolve credentials, issue network requests, generate keys, write certificate data, or run renewal.

Implementation checkpoint: a strict validator is now applied to `cloudflare-origin-ca` entries in top-level `certificate_providers`. It validates hostname/domain list shape and wildcard/IP restrictions, exactly-one credential source, request type and validity enums, and the inline/shared HTTP-client envelope including version-specific fields and typed nested TLS options. ACME and Tailscale provider entries retain their existing archival behavior with basic discriminator/tag validation. Runtime provider behavior remains outside the importer.


## sing-box v1.14.10 ACME and Tailscale certificate providers — Steps 511–540

Pinned sources:
- `option/acme.go`, `option/certificate_provider.go`, `option/tls_acme.go`
- `protocol/tailscale/certificate_provider.go`
- [ACME provider documentation](https://sing-box.sagernet.org/configuration/shared/certificate-provider/acme/)
- [Tailscale provider documentation](https://sing-box.sagernet.org/configuration/shared/certificate-provider/tailscale/)
- [DNS-01 challenge documentation](https://sing-box.sagernet.org/configuration/shared/dns01_challenge/)
- [HTTP client documentation](https://sing-box.sagernet.org/configuration/shared/http-client/)

ACME provider fields include listable required domains, storage/default-server/email/provider/account-key strings, HTTP/TLS-ALPN challenge toggles, uint16 alternate ports, external-account key ID/MAC key, DNS-01 challenge, key type enum (ed25519/p256/p384/rsa2048/rsa4096), profile, and shared/inline HTTP client. DNS-01 has common duration/resolver/override-domain fields and provider-discriminated AliDNS, Cloudflare and ACME-DNS credentials. The ACME docs identify ZeroSSL's EAB/email/account-key requirements and the HTTP/DNS challenge behaviors; importer validation checks structural types and enums without attempting provider authentication or issuance.

Tailscale certificate provider requires a non-empty endpoint tag referring to a Tailscale endpoint. Its constructor resolves that endpoint and its Start path obtains a local Tailscale client; importer only checks the strict provider envelope and archives it. It does not resolve endpoint dependencies or initialize Tailscale.

Implementation checkpoint: ACME and Tailscale provider types now have dedicated strict validation in top-level `certificate_providers`, complementing Cloudflare Origin CA validation. ACME validates domain list shape, challenge and provider-specific option schemas, key type, external-account object, alternate ports, and HTTP-client compatibility. Tailscale requires a non-empty endpoint reference. All provider records remain profile-only.


## sing-box v1.14.10 shared HTTP-client registry and versioned schema — Steps 541–570

Pinned upstream sources:
- `option/http.go` defines `HTTPClient` and `HTTPClientOptions`, including string references and inline objects.
- `option/outbound.go` defines the embedded DialerOptions and domain-resolver representation.
- `option/tls.go` defines outbound TLS options.
- `option/options.go` enforces required and unique tags for top-level HTTP clients.
- [HTTP Client documentation](https://sing-box.sagernet.org/configuration/shared/http-client/), [HTTP2 fields](https://sing-box.sagernet.org/configuration/shared/http2/), [QUIC fields](https://sing-box.sagernet.org/configuration/shared/quic/), and [Dial fields](https://sing-box.sagernet.org/configuration/shared/dial/).

HTTP client version 0/2 uses HTTP/2 fields; version 1 accepts neither HTTP/2 nor QUIC fields; version 3 replaces HTTP/2 fields with QUIC initial-packet-size and path-MTU-discovery settings. The shared validator enforces these mutually exclusive field groups. Apple engine does not support an explicit version, disable_version_fallback, HTTP2/QUIC fields, or TLS options outside the documented subset. Headers use listable string values. TLS now reuses the structured sing-box outbound TLS validator; dial fields reuse the common DialerOptions validator. Top-level `http_clients` entries require unique non-empty tags, and certificate-provider tags follow the upstream duplicate-tag/default-index behavior.


## sing-box v1.14.10 root certificate, logging, NTP and network-namespace sections — Steps 571–600

Pinned sources: `option/certificate.go`, `option/options.go`, `option/ntp.go`, `option/netns.go`, and the corresponding certificate, NTP and network-namespace documentation.

- Root `certificate` accepts store values system (default/empty), mozilla, chrome or none; certificate PEM lines, certificate paths and certificate-directory paths are listable strings.
- Root `log` supports disabled, level (trace/debug/info/warn/warning/error/fatal/panic), output and timestamp.
- Root `ntp` requires a server string, supports uint16 server_port, enabled/write_to_system booleans, duration interval and common DialerOptions.
- Root `network_namespaces` is a discriminated array. Default/omitted type requires tag and path; unshare requires tag and optionally pid_file. Tags must be unique. The importer validates and archives these options only; it does not open or create namespaces, write pid files, or change process network context.


## sing-box v1.14.10 service registry envelope — Steps 601–630

Pinned sources: `option/service.go`, `include/registry.go`, `include/tailscale.go`, `include/tailscale_stub.go`, `include/quic.go`, `include/oom_killer.go`, and `include/usbip.go`.

The core service registry includes `api`, `resolved`, and `ssm-api`; build-tag-dependent registrations include `hysteria-realm` (QUIC), `derp` (Tailscale), and `usbip-server`/`usbip-client` (USB/IP); `oom-killer` is registered by the default include path. CCM and OCM are explicitly removed in v1.14.10 and their option decoding returns errors. The importer validates the service array and strict type/tag envelope, recognizes the upstream registered service type set, rejects removed/unknown types, and archives the complete option payload. Service-specific nested option schemas remain envelope-only and are not claimed as validated. Build-tag presence and runtime/platform support are not inferred.


## sing-box v1.14.10 experimental root options — Steps 631–660

Pinned sources: `option/experimental.go`, `option/debug.go`, and the experimental cache-file, Clash API and V2Ray API documentation.

- Experimental root object is strict and contains optional `cache_file`, `clash_api`, `v2ray_api`, and `debug`.
- Cache file validates enabled/store booleans, path/cache ID strings and RDRC timeout duration; deprecated `store_rdrc` remains accepted by the v1.14.10 option struct.
- Clash API validates controller/UI/download/detour/secret/default-mode strings, listable CORS origins, private-network boolean and deprecated cache-related fields with their original scalar types.
- V2Ray API validates listen and nested stats enabled/inbound/outbound/user string arrays.
- Debug validates listen/trace strings, signed integer GC/stack/thread controls, panic/OOM booleans and memory-limit string/unsigned numeric representation.
- These sections are profile configuration only; importer does not start listeners, expose APIs, create cache files, or change process debug/runtime settings.


## sing-box v1.14.10 DNS root and transport registry envelope — Steps 661–690

Pinned sources: `option/dns.go`, `include/registry.go`, `include/quic.go`, and the Tailscale/OpenConnect/OpenVPN include files.

The DNS root schema includes servers, rules, final server, reverse_mapping and DNS client options (strategy, timeout, cache flags/capacity, optimistic mode and client subnet). The importer validates these root scalar/object shapes and the server registry discriminators: tcp, udp, tls, https, hosts, local, mdns, fakeip, resolved, quic, dhcp, tailscale, openconnect and openvpn. The legacy empty/legacy transport and unknown type are rejected. DNS server-specific nested option objects and DNS rule semantics remain archived without claiming full nested schema validation; build-tag availability is not inferred.


## sing-box v1.14.10 route root schema — Steps 691–720

Pinned sources: `option/route.go`, `option/outbound.go`, and the v1.14.10 Route / Route Rule / Rule Action documentation.

The root route schema now validates strict top-level keys, GeoIP/Geosite legacy object shapes, rule and rule-set arrays as object envelopes, final/default interface/default HTTP-client strings, process/neighbor/interface flags, listable DHCP lease paths, firewall mark numeric/base-prefixed forms, default domain resolver, default network strategy/type/fallback type and fallback delay. It rejects default_network_strategy combined with default_interface, matching the documented conflict. Individual route-rule, rule-set, and action semantics remain preserved as nested profile data and are not claimed as fully validated.


## Share-link URI path preservation — Steps 721–750

The generic URI parser previously retained authority, userinfo, query parameters and fragment/name, but silently dropped non-root path segments. It now stores a non-root parsed path in the source-native `uri_path` option entry, preserving percent-encoded path text. Query entries remain ordered and repeated; a same-named query option remains a separate ordered entry. This does not claim that a particular protocol's path is semantically understood or executable.


## Share-link SOCKS URI scheme semantics — Steps 751–780

The generic parser now preserves explicit SOCKS5 identity for `socks5://` and `socks5h://` as `socks_version=5`; `socks5h://` additionally retains `remote_dns=true`. `socks4://` and `socks4a://` remain distinguished by their existing `socks_version` values. Semantics were cross-checked against the official curl `CURLOPT_PROXY` documentation: SOCKS4a and SOCKS5h send hostnames for proxy-side resolution, while SOCKS4 and SOCKS5 resolve locally. The importer records source semantics only; it does not claim that every destination adapter consumes these fields.


## NaiveProxy share-link defaults — Steps 781–810

The NaiveProxy URI specification describes `naive+https` and `naive+quic`, basic-auth userinfo, optional port defaulting to 443, query options such as padding/extra-headers, and a descriptive fragment. The generic URI parser now supplies port 443 for those two schemes when omitted, while preserving explicit ports and retaining query values (including encoded extra-header line breaks) as ordered source-native options. It does not interpret padding/extra-headers into runtime flags or construct NaiveProxy chains.


## Hysteria 2 and Hysteria Realms URI semantics — Steps 811–840

Pinned evidence:
- [Official Hysteria 2 URI Scheme](https://www.hy2.app/docs/developers/URI-Scheme/)
- [v2rayN Hysteria2Fmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/Hysteria2Fmt.cs)
- [v2rayN HyRealm model and tests](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Models/Dto/HyRealm.cs)

The standard `hysteria2://` and `hy2://` schemes default to port 443 when omitted; explicit `:0` remains invalid. Hysteria Realm URIs use `hysteria2+realm` (HTTPS, default 443) or `hysteria2+realm+http` (HTTP, default 80). In Realm mode, userinfo is the rendezvous token, the path is the realm name, and the Hysteria password is supplied separately in the `auth` query parameter. The parser now preserves the token as `realm_token`, maps query auth into the secret field, retains realm path and repeated STUN values, and rejects incomplete Realm links missing token, realm name or auth. This is source-level URI preservation only; no Realm rendezvous or Hysteria connection is attempted.


## Hysteria 2 URI multi-port authority support — Steps 841–870

The official Hysteria 2 URI scheme permits the authority port component to contain comma-separated individual ports and ranges (for example `1234,5000-6000,7044,8000-9000)); Realm mode explicitly does not support this syntax. The parser now parses/validates individual ports and ascending ranges, uses the first range's starting port for the required normalized numeric `ProxyNode.port`, and preserves the complete authority value in `uri_server_ports`. IPv6 authorities are supported. Invalid empty members, zero/out-of-range ports, malformed ranges and Realm multi-port authorities are rejected. The importer emits a compatibility warning because a target adapter must explicitly consume `uri_server_ports` to implement port hopping; otherwise only the first port is usable.


## Base64-encoded share-link subscriptions — Steps 871–900

Evidence: [v2rayN subscription documentation](https://github.com/2dust/v2rayN/wiki/Description-of-subscription) documents protocol-standard share links in subscription content; [v2rayN SubscriptionHandler](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/SubscriptionHandler.cs) explicitly detects and Base64-decodes the downloaded main subscription before combining additional subscription content.

The share-link importer now detects and imports Base64-encoded newline-delimited proxy links, supporting standard and URL-safe Base64 with or without padding and line-wrapped whitespace. Decoding is attempted only when the original text contains no recognized proxy scheme, and decoded text must contain at least one recognized scheme. The resulting document format is recorded as `share-link-base64-subscription`; direct plain-text links remain `share-link-list`. Input limits are checked before decoding and decoding is capped at 32 MiB. This is local-file/text decoding only: no subscription URL is fetched, no gzip decompression is attempted, and no refresh/merge lifecycle is provided.


## v2rayN internal share-link format — Steps 901–930

Pinned evidence:
- [v2rayN subscription/internal-link specification](https://github.com/2dust/v2rayN/wiki/Description-of-subscription)
- [v2rayN InnerFmt parser](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/InnerFmt.cs)
- [ProfileItem](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Models/Entities/ProfileItem.cs), [ProtocolExtraItem](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Models/Entities/ProtocolExtraItem.cs), [TransportExtraItem](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Models/Entities/TransportExtraItem.cs), [EConfigType](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Enums/EConfigType.cs), and [ECoreType](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Enums/ECoreType.cs).

The importer now parses `v2rayn://<config-type>/<URL-safe-base64-json>` with ConfigVersion 4 and checks the path discriminator against numeric ConfigType. It accepts the documented ProfileItem scalar fields, optional Xray/sing-box CoreType, and object or flattened-JSON-string ProtoExtra/TransportExtra forms. It normalizes common identity, TLS, transport and FinalMask fields while preserving full extension objects as `v2rayn_proto_extra` and `v2rayn_transport_extra`. It validates required VMess/VLESS IDs, Shadowsocks password/method, TUIC user/password, and Reality public key. It deliberately does not preserve or trust IndexId for graph links. Custom, outbound file-backed, policy-group and proxy-chain records are rejected because the normalized ProxyNode model cannot safely represent their graph/file semantics; no external file is written. Only Xray and sing-box CoreType values are accepted.


## AnyTLS peer-to-SNI compatibility alias — Steps 931–960

Compatibility evidence: [v2rayN issue #9803](https://github.com/2dust/v2rayN/issues/9803) documents subscription links using `anytls://.../?peer=<server-name>` and the expectation that `peer` is the TLS SNI. The generic AnyTLS URI parser now adds an `sni` option from the last non-empty `peer` value when no non-empty explicit `sni` is supplied. The original `peer` entry remains preserved. An explicit `sni` takes precedence when both are present; neither value is dropped. This is a compatibility alias, not a claim that `peer` is part of an official AnyTLS URI standard.


## WireGuard share-link query aliases — Steps 961–990

Pinned evidence: [v2rayN WireguardFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/WireguardFmt.cs) reads publickey, presharedkey, reserved, address, mtu, dns and fm query fields; it places the private key in URI userinfo. The generic importer now canonicalizes publickey/privatekey, address/localAddress, presharedkey, keepalive/persistentKeepaliveInterval and fm aliases case-insensitively. FinalMask JSON is parsed into structured data. Public/private keys are moved into SecretString-backed identity/secret fields and removed from option entries; preshared key, address, DNS, MTU, reserved bytes and keepalive remain preserved as options. Repeated query entries remain ordered. This does not activate a WireGuard device or validate cryptographic keys.


## ShadowsocksR URI decoding and defaults — Steps 991–1020

Pinned evidence:
- [SSR QR-code scheme](https://github.com/shadowsocksrr/shadowsocks-rss/wiki/SSR-QRcode-scheme)
- [Potatso ShadowsocksR URI documentation](https://potatso.com/docs/protocols/shadowsocksr/)

The SSR payload is URL-safe Base64; its inner structure has six colon-separated fields and optional `/?` query. The protocol defaults to `origin` and obfs defaults to `plain` when their fields are empty. Password is separately Base64-encoded. The parser now strips exactly one trailing slash delimiter so standard-Base64 passwords ending in `/` are not truncated. Query values are form-decoded once, then Base64-decoded for remarks, obfs/protocol parameters, group, and Over-TLS domain/path fields. A second percent-decoding pass was removed to prevent double decoding. Group remains subscription metadata and is not placed on the node. Newer Over-TLS flags/client ID and UDP/UOT options remain preserved as source-native strings.


## Shadowsocks SIP003 plugin options — Steps 1021–1050

Pinned source: [SIP002 URI Scheme](https://github.com/shadowsocks/shadowsocks-org/wiki/SIP002-URI-Scheme). SIP002 specifies the plugin query parameter and uses the TOR_PT_SERVER_TRANSPORT_OPTIONS-style syntax; colons, semicolons, equals signs and backslashes inside plugin values are escaped with backslashes.

The SS parser now percent-decodes URI query components once without converting literal plus to space. It retains the raw `plugin` entry and additionally records `plugin_name` plus ordered structured `plugin_options` entries. Escaped delimiters are unescaped; key/value options are represented as string values and bare flags as boolean true. Repeated plugin parameters remain separate entries. Malformed/dangling escapes and empty option keys are rejected. No plugin executable is loaded or invoked.


## SIP008 custom fields and extension preservation — Steps 1051–1080

Pinned source: [official SIP008 Online Configuration Delivery specification](https://shadowsocks.org/doc/sip008.html) and [SIP008ext proposal](https://github.com/shadowsocks/shadowsocks-org/issues/168).

SIP008 requires version 1 and a servers array, with optional bytes_used/bytes_remaining; bytes_remaining is only valid when bytes_used is present. The specification explicitly permits custom fields at root and server level. The importer continues accepting legacy documents with an omitted version for compatibility, but rejects an explicitly unsupported version, malformed counters and bytes_remaining without bytes_used. Server IDs are valid UUIDs when present; duplicate IDs are rejected case-insensitively. The full SIP008 root object, including unknown root/server custom fields and SIP008ext protocol arrays, is archived as profile data. The importer converts only the standard Shadowsocks `servers` array; non-empty extension `*_servers` arrays are preserved and reported as skipped rather than silently discarded.


## Standard VMess URI links — Steps 1081–1110

Pinned evidence:
- [Xray-core VMess share-link discussion](https://github.com/XTLS/Xray-core/discussions/716)
- [v2rayN VmessFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/VmessFmt.cs)
- [v2rayN VMess URI tests](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib.Tests/Fmt/VmessFmtTests.cs)
- [v2rayN VMess security list](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Global.cs)

The parser now supports both legacy Base64 JSON `vmess://` links and standard `vmess://uuid@host:port?...#name` links. Standard URI query values are percent-decoded once with literal plus preserved. The `encryption` parameter is VMess cipher security, distinct from `security` transport TLS/REALITY; the v2rayN supported values are aes-128-gcm, chacha20-poly1305, auto, none and zero. Missing/unknown encryption follows v2rayN behavior and normalizes to auto, retaining an unknown source value separately. SNI, ALPN, fingerprint, transport host/path and other query values remain source-native options.


## VLESS URI normalization and defaults — Steps 1111–1140

Pinned evidence: [v2rayN BaseFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/BaseFmt.cs), [v2rayN Global transport/security constants](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Global.cs), and the [Xray-core VMess/VLESS URI discussion](https://github.com/XTLS/Xray-core/discussions/716).

The generic VLESS URI parser now defaults missing/empty encryption to `none`, maps `type=tcp` to normalized `network=raw`, recognizes v2rayN's raw/xhttp/kcp/grpc/ws/httpupgrade/xdrive transport names, and falls back unknown types to raw while retaining the original in `source_type`. It applies source-client defaults for raw/KCP header type, WS/HTTPUpgrade/XHTTP path, and gRPC mode. It adds canonical transport aliases for header type, gRPC service/authority, KCP seed/MTU and XHTTP mode/extra, while retaining every original query entry. This does not claim that every target adapter supports each transport.


## Trojan URI TLS and transport options — Steps 1141–1170

Pinned evidence: [v2rayN TrojanFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/TrojanFmt.cs) and shared [BaseFmt URI query handling](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/BaseFmt.cs).

Trojan share links now use the same source-client transport normalization as VLESS: default raw network, TCP-to-raw alias, supported transport allowlist with unknown fallback to raw/source_type, header/path/gRPC defaults, and canonical transport aliases. Trojan's `allowInsecure=1` and `insecure=1` aliases add normalized boolean `insecure=true`; original query values remain preserved. TLS/REALITY, SNI, ALPN, fingerprint, public-key, short-ID, ECH, certificate pin and FinalMask query fields remain retained. No TLS connection is attempted.


## TUIC URI TLS and credential options — Steps 1171–1200

Pinned evidence: [v2rayN TuicFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/TuicFmt.cs) and shared [BaseFmt URI query handling](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/BaseFmt.cs).

TUIC URI userinfo is split once into UUID/username and password, retained in identity/secret fields. The parser applies shared TLS/REALITY, SNI, ALPN, fingerprint, public-key, short-ID, ECH, certificate-pin and FinalMask query normalization, and maps `allow_insecure=1` to boolean `insecure=true`. `congestion_control` remains a source-native option. The original query values remain preserved; no QUIC/TUIC connection is attempted.


## Hysteria 2 URI option aliases — Steps 1201–1230

Pinned evidence: [v2rayN Hysteria2Fmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/Hysteria2Fmt.cs).

The parser now maps `insecure=1` to boolean `insecure=true`; maps `pinSHA256` to `cert_sha256` when `pcs` is absent; and follows v2rayN behavior by enabling insecure when that fallback pin is used. Explicit `pcs` takes precedence over `pinSHA256` and does not itself imply insecure. `obfs-password`, `mport`, and Gecko packet-size options receive canonical aliases; colon separators in mport are normalized to hyphens. When `obfs=gecko`, absent minimum/maximum packet sizes default to 512/1200. Original URI query entries remain preserved. No certificate pin is verified and no Hysteria connection is made.


## Hysteria v1 URI defaults and compatibility — Steps 1231–1260

Pinned source: [official Hysteria v1 URI Scheme](https://v1.hysteria.network/docs/uri-scheme/).

The Hysteria v1 URI scheme uses query `auth`, optional `protocol` defaulting to `udp`, required positive `upmbps`/`downmbps`, optional `peer` (TLS SNI), `insecure=1`, ALPN, and optional `obfs=xplus` with `obfsParam`. The parser now applies the udp default, normalizes `peer` to SNI, bandwidth and obfs aliases, and maps insecure=1 to boolean true. It also accepts common `up`/`down` aliases. The importer warns when required bandwidth is missing/non-positive or protocol/obfs values are outside the documented set; source values remain preserved. Hysteria v1 is distinct from Hysteria2, and no QUIC connection is attempted.


## SOCKS URI aliases and v2rayN legacy Base64 links — Steps 1261–1290

Pinned evidence: [v2rayN SocksFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/SocksFmt.cs) supports both a direct URI userinfo form and a legacy `socks://<Base64(username:password@host:port)>` form. The importer now defaults generic `socks://` to SOCKS5, retains explicit socks4/socks4a/socks5/socks5h distinctions, and imports the legacy Base64 payload with URL-safe or standard Base64. Legacy credentials are stored in identity/secret fields, server/port and fragment are retained, and malformed payloads are rejected. The importer does not infer a SOCKS4 variant from the legacy v2rayN format.


## HTTP and HTTPS proxy URI defaults — Steps 1291–1320

The generic URI parser now distinguishes `http://` and `https://` proxy URLs explicitly: HTTP defaults to port 80 and records `tls=false`; HTTPS defaults to port 443 and records `tls=true`. An explicit `tls` query parameter takes precedence over the scheme-derived default. Credentials remain in identity/secret fields, and query/fragment values are preserved. This follows the registered HTTP/HTTPS URI default-port semantics; no HTTP proxy connection is attempted.


## Shadowsocks URI credential and authority edge cases — Steps 1321–1350

Pinned source: [SIP002 URI Scheme](https://github.com/shadowsocks/shadowsocks-org/wiki/SIP002-URI-Scheme).

The SS parser now accepts case-insensitive scheme spelling, validates non-empty bounded method/password values and rejects control characters in credentials. It continues supporting standard/URL-safe Base64 with or without padding, percent-encoded userinfo, whole-payload Base64, bracketed IPv6, password values containing colons, literal-plus fragment semantics, and SIP003 plugin query parsing. No cipher execution or plugin loading occurs.


## ShadowsocksR URI validation and scheme casing — Steps 1351–1380

The SSR parser now treats scheme spelling case-insensitively and validates method/password bounds and control characters, in addition to the earlier origin/plain defaults, Base64 trailing-delimiter handling, and one-pass query decoding. It continues to require a nonzero uint16 port and preserve protocol/obfs parameters without claiming plugin execution.


## Userinfo credential preservation and AnyTLS defaults — Steps 1381–1410

Pinned evidence:
- [v2rayN TrojanFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/TrojanFmt.cs)
- [v2rayN Hysteria2Fmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/Hysteria2Fmt.cs)
- [v2rayN AnyTLS format](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/AnytlsFmt.cs)
- [Hysteria2 URI scheme](https://v2.hysteria.network/docs/developers/URI-Scheme/)

Trojan, Hysteria2 and AnyTLS use the complete decoded URI userinfo as their authentication string. When a raw colon causes the URL parser to split username/password, the importer now rejoins them with the colon instead of dropping the username component. Percent-encoded colons remain a single component and are preserved. AnyTLS now defaults to port 443, and `insecure=1` maps to boolean `insecure=true`; the existing `peer`-to-SNI alias remains. No authentication is attempted.


## NaiveProxy HTTPS/QUIC URI semantics — Steps 1411–1440

Pinned evidence:
- [v2rayN NaiveFmt](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/NaiveFmt.cs)
- [v2rayN NaiveFmt tests](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib.Tests/Fmt/NaiveFmtTests.cs)
- [v2rayN Naive userinfo tests](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib.Tests/Fmt/NaiveFmtUserInfoTests.cs)

The parser applies port 443 when omitted for both `naive+https` and `naive+quic`, preserves the transport distinction, and marks QUIC with `naive_quic=true`. Userinfo is split before percent decoding: `username:password` populates both fields, while a single userinfo component is the password with no username. Positive `insecure-concurrency` is preserved as a numeric canonical option. Query/fragment values remain retained; no Naive connection is attempted.


## Juicity URI credentials and QUIC/TLS options — Steps 1441–1470

Pinned sources: [official Juicity README/link format](https://github.com/juicity/juicity/blob/main/README.md) and [official client configuration](https://github.com/juicity/juicity/blob/main/cmd/client/README.md).

The parser validates UUID userinfo plus non-empty password, requires an explicit nonzero port, defaults congestion control to `bbr`, and accepts `bbr`, `cubic` or `new_reno`. `allow_insecure` accepts 0/1 and normalizes to boolean `insecure`; `peer` is accepted as an SNI alias when explicit SNI is absent. `pinned_certchain_sha256` accepts a 32-byte Base64/URL-safe Base64 or 64-hex digest. Original query entries remain preserved. The importer does not establish a QUIC connection or verify the remote certificate chain.


## Share-link list BOM/CRLF and Base64 subscription robustness — Steps 1471–1500

The share-link importer now strips UTF-8 BOM markers at the beginning of each candidate line, not only the whole file, and does so during scheme detection, parseability checks, Base64 subscription detection, and import. CRLF handling remains line-oriented; blank/comment lines are ignored without changing subsequent entry numbering. Base64 subscription decoding continues to remove ASCII whitespace, supports standard/URL-safe padded/unpadded Base64, and now recognizes decoded content with a BOM. No remote subscription fetch is performed.


## URI source-entry preservation and normalized options (2026-12-21)

The share-link URI parser retains decoded query parameters as ordered `OptionEntry` records, including repeated keys, empty values, and literal plus signs. Protocol normalization may append derived defaults/aliases after those source entries; tests therefore assert source-key sequences rather than assuming the complete `option_entries` vector contains query data only. The compatibility `options` map remains last-value-wins. Hysteria v1's explicit `insecure=0` remains present as a source string and is not promoted to an enabled boolean. Shadowsocks SIP002 repeated `plugin` parameters remain separate source entries even though the importer also derives plugin convenience metadata. These distinctions preserve source fidelity without asserting that every destination adapter consumes repeated values.


## sing-box v1.14.10 schema corrections — maintainer feedback (2026-12-21)

The Route documentation states that `default_network_strategy` conflicts with `default_interface`; the route regression fixture now exercises the strategy without the conflicting interface. DNS fixtures use the current typed HTTPS server shape. The DNS Server documentation still describes an empty type as legacy, so this fixture update does not imply that legacy server formats are universally unsupported.

ACME DNS-01 `propagation_timeout` is a Go duration except for the documented exact `-1` sentinel, which disables propagation checks. The importer accepts that sentinel only for this field; generic duration parsing remains unchanged.

The service registry root page lists the registered service types, while the API, Resolved and SSM API pages document nested fields. The importer now validates a limited subset: API/Resolved listen address and port; SSM API listen address/port, required non-empty server mapping and optional cache path. It rejects unknown keys in these subsets. Other registered services remain type/tag envelope-only; this is not complete nested-service schema validation. The root schema remains profile archival only and never starts a service.


## HTTP client HTTP/3 field exclusivity — maintainer regression (2026-12-21)

The shared HTTP Client schema says version `3` replaces HTTP/2 fields with QUIC fields. The validator now rejects HTTP/2 fields when version 3 is selected; version 2 continues to reject QUIC-only fields, and version 1 rejects both groups. The Cloudflare Origin CA fixture and shared-registry HTTP/3 fixture had incorrectly combined HTTP/2 tuning fields with HTTP/3 QUIC fields; both now retain only QUIC options. The shared-registry test also asserts the QUIC field and rejects an HTTP/2 field under version 3. Regression commits: `333117b9`, `7a4ddfbe`, `994a2180`, `9bf48d8d`. Reference: https://sing-box.sagernet.org/configuration/shared/http-client/ . The maintainer reports focused structured tests, formatting, full workspace tests and warning-denied Clippy passed.


## NapsternetV NPVS Gen-2 unlock method byte (2026-12-21)

Pinned maintained reference: [NPVS developer guide](https://github.com/TheLouisMahdi/npvt-terminal-converter/blob/7c2c37460eef62aa3ead5c8b5025eb577d816be4/docs/NPVS.md). The Gen-2 v5 compact header defines method byte 0 as recipient-private-key, 1 as creator passphrase, and 2 as AppKey. This importer intentionally supports only method 1. It now emits distinct unsupported-method diagnostics for 0 and 2 and does not request/try a creator password for unsupported key methods. The reference also documents 125-byte recipient records, an 80-byte creator-passphrase wrap block, and a 64-byte outer signature-like field; the latter's signing algorithm/message/trust policy remain unverified. Commit: `4f1669a5`.
## 19. Mihomo v1.19.34 REALITY public-key encoding

Primary reference: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/reality.go (RealityOptions.Parse()).

- A non-empty REALITY public key is decoded with Base64 RawURLEncoding and must decode to exactly 32 bytes before it is passed to X25519 public-key construction. Standard Base64 and padded URL-safe forms are not interchangeable with this tagged contract.
- The short ID is hex-decoded into the fixed REALITY short-ID buffer; the importer already enforces even-length hexadecimal text and the eight-byte maximum.
- The importer now applies the 32-byte Raw URL-safe Base64 check to both top-level reality-opts and nested XHTTP download-settings reality-opts. This is structural validation only; it does not prove that the key corresponds to a server or that a handshake succeeds.
- An empty public key causes Parse() to return no REALITY config; short ID/server name/ML-KEM alone therefore do not activate REALITY. The importer preserves this inert object as structured source metadata and does not emit active REALITY security options. VLESS and VMess require TLS for an active security mode and reject combinations of REALITY with ShadowTLS, Restls, JLS or (VMess) TLSMirror. Trojan has implicit TLS and rejects multiple active security modes. The importer now enforces these source-constructor relationships for the supported protocol set.

## 20. Mihomo v1.19.34 Hysteria v1 and WireGuard source audit targets

Primary references: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/hysteria.go and adapter/outbound/wireguard.go; official [Hysteria](https://wiki.metacubex.one/en/config/proxies/hysteria/) and [WireGuard](https://wiki.metacubex.one/en/config/proxies/wg/) documentation.

: plain integer strings are interpreted as Mbps; uppercase K/M/G/T are decimal multipliers; uppercase `B` means bytes and lowercase `b` means bits (converted to bytes by division by eight); the suffix is `ps`; and the parsed result must be nonzero for Hysteria `Speed()`. The importer mirrors this grammar, including integer overflow wrapping, and rejects rates that resolve to zero. See [tagged mbps.go](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/utils/mbps.go).
- Hysteria's receive windows are Go int values copied to unsigned QUIC fields. Negative values must be rejected before conversion. Port hopping, hop interval defaults, ALPN defaults, fast-open and MTU discovery flags must match the tagged constructor rather than generic YAML type acceptance.
- WireGuardOption includes simplified peer fields, a peers list, ip-stack, workers, MTU, UDP, persistent-keepalive, remote DNS, refresh-server-ip-interval and nested amnezia-wg-option. The current importer has a dedicated multi-peer validator but does not yet validate the complete simplified key/AllowedIPs shape or every field in this option struct.
- AmneziaWGOption is versioned: v1.5-era S3/S4 and I1-I5 fields, v1.5-only J1/J2/J3/itime, v3-only header-protection/content-padding/rekey fields, and v3.1 random-trailers/disable-cookies. The v3 fields require version 3 and cannot be combined with the v1.5-only group. Exact semantic ranges and the tagged constructor's validator must be followed before these options are marked covered.
- A WireGuard node projection remains a convenience representation; multi-peer arrays and interface/profile semantics must remain preserved as structured source data and must not be described as a complete profile executor.
## 21. Mihomo v1.19.34 VLESS Encryption

Primary references: MetaCubeX/mihomo tag v1.19.34, transport/vless/encryption/factory.go and common.go.

- Empty string and `none` disable encryption. Otherwise the value is dot-delimited: `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.<key-or-padding>...` with at least one key segment.
- Key segments use Base64 Raw URL encoding without padding. Decoded keys are either 32 bytes (X25519 public key) or 1184 bytes (ML-KEM-768 encapsulation key). The importer validates encoding and length but does not independently verify ML-KEM key contents or handshake compatibility.
- Segments shorter than 20 characters are treated as padding fragments. Padding fragments are joined and parsed as dot-delimited triples. The first length fragment must have both size bounds at least 35; total padding length is capped at 65,553 bytes; gap values are millisecond durations. The importer bounds numeric parsing and duration multiplication to avoid overflow.

## 22. Mihomo v1.19.34 ECH parsing

Primary reference: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/ech.go (ECHOptions.Parse).

- `enable` defaults false. When false, Parse returns without decoding config or resolving query-server-name; the importer preserves the source object but does not reject ignored config contents on that basis.
- When enabled with a non-empty config, Mihomo uses standard Base64 decoding (CR/LF ignored). The importer mirrors this and does not claim to parse the decoded ECHConfigList; the tagged parser only decodes it at this stage.
- When enabled with empty config, query-server-name is used for DNS discovery and must be a usable TLS/DNS name. ECH parsing itself is not gated on the outbound TLS boolean; the resulting ECH config is only applied if a TLS transport is actually constructed.

## 23. Mihomo v1.19.34 Hysteria v1 and WireGuard clarifications

- Hysteria v1's `auth` is standard Base64; if non-empty it overrides `auth-str`. If empty, `auth-str` is used as raw bytes. The importer now mirrors this precedence and empty fallback, preserves the encoded `auth` secret, and retains `auth-str` separately.
- `ports` is a comma-separated list of individual decimal ports or `start-end` ranges. The tagged parser accepts reversed range endpoints by swapping them; slash/stride syntax is not accepted. The importer rejects zero and out-of-range ports, whitespace, empty segments and slash syntax.
- `hop-interval` is a Go int in seconds; zero selects the constructor's 10-second default. The importer accepts zero, rejects negative values and rejects duration multiplication overflow.
- `recv-window` and `recv-window-conn` are Go int values converted to unsigned QUIC window fields. The importer rejects negative values but does not impose an arbitrary u32 ceiling; values above u32 are structurally valid on the tagged 64-bit target.
- Hysteria v1 exposes `certificate` and `private-key` as a pair, but does not expose CA/CA-string fields in its tagged option struct. Those CA keys are not treated as supported Hysteria settings.
- WireGuard private/public/preshared keys are parsed as standard Base64 32-byte keys. Peer AllowedIPs are CIDR prefixes, endpoint server/port are required, and reserved bytes are exactly three uint8 values; the importer accepts the source's weakly typed comma-separated decimal string or array form. The source selects multi-peer behavior only when the peers slice has at least one entry; null or an empty peers array falls back to the simplified top-level endpoint, which the importer now mirrors. When peers are nonempty, the embedded top-level pre-shared-key and reserved fields are not used; the importer therefore validates those fields only in simplified mode and validates each peer's own fields in multi-peer mode.
- WireGuard `MTU` zero selects the source default; workers must not be negative; persistent keepalive is bounded by the UAPI uint16 field; refresh-server-IP-interval is seconds converted to time.Duration. IP stack modes are auto/mips/gvisor and congestion controllers are cubic/reno/bbr/bbr3; gvisor requires the with_gvisor build tag.

## 24. Mihomo v1.19.34 AmneziaWG nested option schema

Primary reference: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/wireguard.go; AmneziaWG v1/v3 device UAPI implementations at the exact dependency revision in the tagged go.mod.

- The AmneziaWG option object has a fixed allowlist. Version 3 selects the v3 implementation; versions 0/1/2 use the legacy implementation. Version 0 (omitted) is treated as the legacy default; S3/S4 and I1-I5 are accepted as legacy v1.5+ fields. H1-H4 are single decimal uint32 values in v1.x and may use min-max ranges in v2+; J1/J2/J3/itime are removed starting in v2+. Version 3 requires the v3-specific key/range/boolean fields.
- S3/S4 and I1-I5 are v1.5+ fields; J1/J2/J3/itime are v1.5-only; H1-H4 are numeric strings in v1.x and numeric-or-range values in v2+; v3 fields cannot be combined with the v1.5-only J/itime group.
- The importer now validates the nested allowlist, version gates, integer/nonnegative basics, H1-H4 decimal/range syntax, default-header substitution (values with Min <= 4 use default message types 1/2/3/4), non-overlapping effective header ranges, v3 uint32 ranges, 32-byte Base64 header-protection key and v3 booleans. Empty optional v3 strings are treated as unset. Full semantic parsing of I1-I5/J1-J3 tag-junk generators and every JC/JMin/JMax/S1-S4 protocol-specific bound remains open; this batch is explicitly a schema baseline, not native AWG validator parity.
