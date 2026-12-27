# WireGuard and mobile importer upstream clarification notes

**Reviewed:** 2026-12-21  
**Purpose:** Record source-backed boundaries before the next importer implementation batches. These notes distinguish official format behavior from third-party reverse-engineering evidence and from this repository's parser coverage.

## sing-box 1.14.10 / 1.15.0-beta.4 schema split

Exact source pins used by the dual-version audit:
- `SagerNet/sing-box@v1.14.10`: `option/tls.go`, `option/outbound.go`, `option/naive.go`, `option/http.go`, `option/hysteria.go`, `option/hysteria2.go`, `option/ssh.go`, `option/ikev2.go`/`sstp.go`/`masque.go` absence, and `include/registry.go`/`include/quic.go`.
- `SagerNet/sing-box@v1.15.0-beta.4`: corresponding option files and registries.

Confirmed differences implemented or tracked in `SING_BOX_DUAL_VERSION_AUDIT.md`: outbound TLS `certificate_sha256` exists only in beta4; TLS `fragment` changes from bool to enum while beta4's custom unmarshal retains documented legacy bool/`record_fragment` behavior; dialer `inet4_bind_address`/`inet6_bind_address` change from IP-only `badoption.Addr` to IP-or-prefix `BindAddress`; `connection_rotation_interval` is added to Naive outbound and shared HTTP client transport options in beta4; beta4 adds IKEv2, SSTP and MASQUE endpoint types and Tailcat registry entries. Hysteria/Hysteria2 listable field types also change to legacy listable aliases in beta4 and remain under compatibility review.

Do not infer that every registered upstream type maps to a standalone `ProxyNode`. The exact outbound registry includes groups/internal actions and removed stubs; endpoint-only and overlay types remain archived profile data. The optional `with_quic` build tag affects Hysteria, Hysteria2 and TUIC registration and must be recorded during native validation.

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

- REALITY `support-x25519mlkem768` is a bool field decoded through Mihomo's weakly typed structure decoder, so YAML booleans and integer zero/nonzero values are accepted; the importer retains the original scalar. The v1.19.34 `RealityOptions` struct has no nested `servername` field. `servername` belongs to the outbound's top-level VLESS/VMess/Trojan options; nested `reality-opts.servername` is not normalized as SNI.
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
## 36. Mihomo v1.19.34 REALITY public-key encoding

Primary reference: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/reality.go (RealityOptions.Parse()).

- A non-empty REALITY public key is decoded with Base64 RawURLEncoding and must decode to exactly 32 bytes before it is passed to X25519 public-key construction. Standard Base64 and padded URL-safe forms are not interchangeable with this tagged contract.
- The short ID is hex-decoded into the fixed REALITY short-ID buffer; the importer already enforces even-length hexadecimal text and the eight-byte maximum.
- The importer now applies the 32-byte Raw URL-safe Base64 check to both top-level reality-opts and nested XHTTP download-settings reality-opts. This is structural validation only; it does not prove that the key corresponds to a server or that a handshake succeeds.
- An empty public key causes Parse() to return no REALITY config; short ID/server name/ML-KEM alone therefore do not activate REALITY. The importer preserves this inert object as structured source metadata and does not emit active REALITY security options. VLESS and VMess require TLS for an active security mode and reject combinations of REALITY with ShadowTLS, Restls, JLS or (VMess) TLSMirror. Trojan has implicit TLS and rejects multiple active security modes. The importer now enforces these source-constructor relationships for the supported protocol set.

## 37. Mihomo v1.19.34 Hysteria v1 and WireGuard source contract

Primary references: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/hysteria.go and adapter/outbound/wireguard.go; official [Hysteria](https://wiki.metacubex.one/en/config/proxies/hysteria/) and [WireGuard](https://wiki.metacubex.one/en/config/proxies/wg/) documentation.

- The exact v1.19.34 common/utils/mbps.go StringToBps regex is ^(\d+)\s*([KMGT]?)([Bb])ps$. Plain integer strings mean Mbps; uppercase K/M/G/T are decimal multipliers; uppercase B means bytes and lowercase b means bits (converted to bytes by division by eight). Both up/down strings must parse to nonzero byte rates before numeric up-speed/down-speed overrides are applied. The importer mirrors the grammar and bounds integer overflow.
- Hysteria v1 auth uses standard Base64 and ignores CR/LF. A non-empty auth takes precedence over raw auth-str; empty auth falls back to auth-str. The Stash obfs-protocol alias overrides protocol when non-empty. Port hopping uses comma-separated individual decimal ports or start-end ranges; reversed endpoints are swapped by Mihomo, while slash/stride syntax is not accepted. Zero hop-interval selects the 10-second default; negative or duration-overflow values are unsafe. Receive-window fields are Go int values copied to unsigned QUIC fields. ALPN is a string slice (an explicit empty slice is distinct from an absent value), fast-open/disable-mtu-discovery are booleans, and client certificate/private-key are a pair. CA/CA-string are not fields in the tagged HysteriaOption struct.
- WireGuard private/public/preshared keys use standard Base64 and decode to 32 bytes. Peer AllowedIPs are CIDR prefixes, peer endpoint server/port are required, and reserved is exactly three uint8 values. Empty/null peers fall back to the simplified top-level endpoint. When peers are nonempty, top-level embedded pre-shared-key/reserved fields are ignored; peer-local values apply. The importer validates these source shapes and preserves the complete peer array as structured data, but a single-node projection is not a full multi-peer profile executor.
- WireGuard MTU zero selects the source default; workers must not be negative; persistent keepalive is bounded by the UAPI uint16 field; refresh-server-ip-interval is seconds converted to time.Duration. IP-stack modes are auto/mips/gvisor and congestion controllers are cubic/reno/bbr/bbr3; gvisor additionally requires Mihomo's with_gvisor build tag.
- AmneziaWG nested validation is a baseline only. Version 3 selects the v3 implementation; versions 0/1/2 use legacy. H1-H4 are decimal uint32 values in v1.x and may be ranges in v2+; effective values with Min <= 4 use default message types 1/2/3/4, and custom ranges must not overlap. J1/J2/J3/itime are removed from v2+; v3 header-protection/content-padding/rekey fields require version 3. Full I1-I5/J1-J3 generator grammar and every JC/JMin/JMax/S1-S4 semantic bound remain open for the next Mihomo batch.
## 38. Mihomo v1.19.34 VLESS Encryption

Primary references: MetaCubeX/mihomo tag v1.19.34, transport/vless/encryption/factory.go and common.go.

- Empty string and `none` disable encryption. Otherwise the value is dot-delimited: `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.<key-or-padding>...` with at least one key segment.
- Key segments use Base64 Raw URL encoding without padding. Decoded keys are either 32 bytes (X25519 public key) or 1184 bytes (ML-KEM-768 encapsulation key). The importer validates encoding and length but does not independently verify ML-KEM key contents or handshake compatibility.
- Segments shorter than 20 characters are treated as padding fragments. Padding fragments are joined and parsed as dot-delimited triples. The first length fragment must have both size bounds at least 35; total padding length is capped at 65,553 bytes; gap values are millisecond durations. The importer bounds numeric parsing and duration multiplication to avoid overflow.

## 39. Mihomo v1.19.34 ECH parsing

Primary reference: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/ech.go (ECHOptions.Parse).

- `enable` defaults false. When false, Parse returns without decoding config or resolving query-server-name; the importer preserves the source object but does not reject ignored config contents on that basis.
- When enabled with a non-empty config, Mihomo uses standard Base64 decoding (CR/LF ignored). The importer mirrors this and does not claim to parse the decoded ECHConfigList; the tagged parser only decodes it at this stage.
- When enabled with empty config, query-server-name is used for DNS discovery and must be a usable TLS/DNS name. ECH parsing itself is not gated on the outbound TLS boolean; the resulting ECH config is only applied if a TLS transport is actually constructed.

## 40. Mihomo v1.19.34 Hysteria v1 and WireGuard clarifications

- Hysteria v1's `auth` is standard Base64; if non-empty it overrides `auth-str`. If empty, `auth-str` is used as raw bytes. The importer now mirrors this precedence and empty fallback, preserves the encoded `auth` secret, and retains `auth-str` separately.
- `ports` is a comma-separated list of individual decimal ports or `start-end` ranges. The tagged parser accepts reversed range endpoints by swapping them; slash/stride syntax is not accepted. The importer rejects zero and out-of-range ports, whitespace, empty segments and slash syntax.
- `hop-interval` is a Go int in seconds; zero selects the constructor's 10-second default. The importer accepts zero, rejects negative values and rejects duration multiplication overflow.
- `recv-window` and `recv-window-conn` are Go int values converted to unsigned QUIC window fields. The importer rejects negative values but does not impose an arbitrary u32 ceiling; values above u32 are structurally valid on the tagged 64-bit target.
- Hysteria v1 exposes `certificate` and `private-key` as a pair, but does not expose CA/CA-string fields in its tagged option struct. Those CA keys are not treated as supported Hysteria settings.
- WireGuard private/public/preshared keys are parsed as standard Base64 32-byte keys. Peer AllowedIPs are CIDR prefixes, endpoint server/port are required, and reserved bytes are exactly three uint8 values; the importer accepts the source's weakly typed comma-separated decimal string or array form. The source selects multi-peer behavior only when the peers slice has at least one entry; null or an empty peers array falls back to the simplified top-level endpoint, which the importer now mirrors. When peers are nonempty, the embedded top-level pre-shared-key and reserved fields are not used; the importer therefore validates those fields only in simplified mode and validates each peer's own fields in multi-peer mode.
- WireGuard `MTU` zero selects the source default; workers must not be negative; persistent keepalive is bounded by the UAPI uint16 field; refresh-server-IP-interval is seconds converted to time.Duration. IP stack modes are auto/mips/gvisor and congestion controllers are cubic/reno/bbr/bbr3; gvisor requires the with_gvisor build tag.

## 41. Mihomo v1.19.34 AmneziaWG nested option schema

Primary reference: MetaCubeX/mihomo tag v1.19.34, adapter/outbound/wireguard.go; AmneziaWG v1/v3 device UAPI implementations at the exact dependency revision in the tagged go.mod.

- The AmneziaWG option object has a fixed allowlist. Version 3 selects the v3 implementation; every other integer version selects the legacy implementation, and omitted/version 0 is treated as the legacy default. S3/S4 and I1-I5 are v1.5+ fields; J1/J2/J3/itime are v1.5-only and removed starting in v2+. H1-H4 are decimal uint32 values in v1.x and may use min-max ranges in v2+. Version 3 requires the v3-specific key/range/boolean fields and cannot be combined with the v1.5-only J/itime group.
- The importer now validates the nested allowlist, version gates, integer/nonnegative basics, H1-H4 decimal/range syntax, default-header substitution (values with Min <= 4 use default message types 1/2/3/4), non-overlapping effective header ranges, v3 uint32 ranges, 32-byte Base64 header-protection key and v3 booleans. Empty optional v3 strings are treated as unset. Full semantic parsing of I1-I5/J1-J3 tag-junk generators and every JC/JMin/JMax/S1-S4 protocol-specific bound remains open; this batch is explicitly a schema baseline, not native AWG validator parity.


## 42. Mihomo v1.19.34 AmneziaWG generator parser contracts

Pinned sources:

- Mihomo `adapter/outbound/wireguard.go` at tag `v1.19.34`: https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/wireguard.go
- The exact AmneziaWG dependency in that tag's `go.mod`: `github.com/metacubex/amneziawg-go v0.0.0-20260908071407-0c1c6f40ecd7`.
- Legacy parser: https://github.com/MetaCubeX/amneziawg-go/blob/0c1c6f40ecd7/device_v1/awg/tag_parser.go and `tag_generator.go`.
- v3 parser: https://github.com/MetaCubeX/amneziawg-go/blob/0c1c6f40ecd7/device/obf.go and the `obf_*.go` files.

Mihomo selects the v3 device only when `amnezia-wg-option.version == 3`; every other integer version (including values outside 0–3) uses the legacy device. This makes the two I1-I5 grammars materially different.

- Legacy `ParseTagJunkGenerator` supports `b`, `c`, `t`, `r`, `rc`, `rd`, and `wt`. The `wr` creator is commented out and therefore unsupported. Counter and timestamp tags are each unique within a packet spec. Random generator sizes above 1,000 are rejected by upstream; the source does not reject negative sizes before later slice allocation, so the importer rejects negative values. Legacy byte tags accept `0x` and `0X`; odd hex digit counts are normalized by adding a leading zero. The legacy timestamp and counter generators each produce 8 bytes. The legacy UAPI handles each I1-I5 and J1-J3 key independently: every nonempty field is parsed and appended to its corresponding generator group. It does not require field indices to be consecutive; Mihomo emits fields in fixed numeric order.
- The v3 `newObfChain` parser supports `b`, `t`, `r`, `rc`, `rd`, `d`, `ds`, and `dz`. It does not support the legacy `c` or `wt` tags. V3 static bytes require lowercase `0x`, nonempty even-length hex. The v3 timestamp is 4 bytes. I1-I5 are stored in a five-slot array and sent in slot order; unlike legacy, gaps are allowed. J1-J3 are not part of the v3 parser.
- The upstream v3 random/data-size constructors do not impose nonnegative or upper bounds before later slicing/allocation. The importer therefore imposes an explicit bounded resource policy on generated lengths and aggregate packet size. This is an importer safety limit, not a claim about the source protocol's numeric type.
- Both upstream parsers are permissive in places (for example, ignored trailing text/extra tokens); the importer intentionally rejects malformed delimiters, extra arguments, unknown tags, and non-whitespace text outside tag brackets rather than silently discarding user input.

Mihomo's tagged `wireguard.go` forwards I/J strings to the selected device UAPI and does not itself parse their generator grammar. Native parity therefore depends on the pinned dependency parser, not merely on the Mihomo YAML struct's string fields.

Numeric source contract:

- Legacy `jc` is parsed as Go `int` and rejected when negative; v3 `jc`, `jmin` and `jmax` are parsed as uint32. Legacy `jmin`/`jmax` are Go ints; the legacy post-config validator rejects `jmax < jmin`, and when `jc > 0` and the two bounds are equal it increments `jmax` before checking the segment ceiling.
- Legacy `jmax` must remain below `MaxSegmentSize`. The pinned dependency's platform constants are 65,535 bytes on the default and Android builds, 2,016 on Windows, and 1,700 on iOS (`device/queueconstants_*.go` and `device_v1/queueconstants_*.go`). The importer selects the corresponding compile-target ceiling.
- V3 parses each `s1`-`s4` as uint16. If a nonzero HeaderProtectionKey is configured, the UAPI requires all four paddings to be at least `HeaderCipherNonceSize` (12 bytes). Legacy validation checks effective packet sizes 148+S1, 92+S2, 64+S3 and 32+S4 against MaxSegmentSize and rejects duplicate effective sizes.
- The importer applies an explicit 4,096 junk-count and per-packet-size ceiling, plus a 4,096-byte aggregate generator-output ceiling. These are importer resource limits, not upstream protocol maxima. It also validates Jmin/Jmax ordering for v3, whose UAPI parser accepts uint32 values without checking the range relation, and bounds v3 effective packet sizes to the target platform's receive ceiling.
- The importer intentionally rejects negative random lengths even where the legacy Go constructors fail to reject them before later slice allocation. This avoids allowing a profile that can panic when its generator runs.

References: https://github.com/MetaCubeX/amneziawg-go/blob/0c1c6f40ecd7/device_v1/device.go, https://github.com/MetaCubeX/amneziawg-go/blob/0c1c6f40ecd7/device_v1/uapi.go, https://github.com/MetaCubeX/amneziawg-go/blob/0c1c6f40ecd7/device/uapi.go, and https://github.com/MetaCubeX/amneziawg-go/tree/0c1c6f40ecd7/device/queueconstants_default.go.


Additional implementation edge cases:

- V3 header-protection enablement is based on whether the decoded 32-byte key is nonzero, not merely whether the YAML string is nonempty. The pinned UAPI checks `!HeaderProtectionKey.IsZero()` before enforcing the 12-byte minimum for each S padding. Therefore an all-zero 32-byte key does not activate that minimum.
- The importer applies a 1 MiB budget to `Jc × effective Jmax`, including the legacy equal-bound increment. This is a local memory/traffic resource ceiling layered on top of the per-count and per-packet limits; it is not an upstream protocol maximum.
- Boundary tests derive the segment ceiling from the build target: 65,535 bytes for default/Android, 2,016 for Windows and 1,700 for iOS. This avoids baking Linux's limit into tests intended to run on other targets.


## 43. Mihomo v1.19.34 TLSMirror embedded traffic generator

Pinned sources:

- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/tlsmirror.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/vmess.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/tlsmirror/config.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/tlsmirror/traffic.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/tlsmirror/conn.go

The adapter maps the documented fields directly into `tlsmirror.Config`, `TrafficGenerator`, `TrafficStep`, `TrafficHeader` and `TrafficTransferCandidate`. `TrafficGenerator.Build()` returns nil if `steps` is absent or empty, so an empty generator is inert and should not impose carrier-ALPN restrictions.

When steps are present, the runtime selects an HTTP transport using the negotiated ALPN. `newTrafficHTTPTransport` accepts only `h2`, `http/1.1` or the empty ALPN (HTTP/1.1 fallback); other values close/fail the carrier. The host is used as `url.URL.Host`; the runtime sets the HTTP Host header to `URL.Hostname()`, so a configured `example.com:8443` yields URL.Host with the port but Host header `example.com`. The upstream test explicitly asserts this behavior. Path is assigned to `url.URL.Path`; method is assigned to the HTTP request. Headers are appended in list order, with `value` and every item in `values` both appended when both are present.

Each step's `wait-time` is the same two-field `TimeSpec` as top-level `defer-instance-derived-write-time`: unsigned `base-nanoseconds` and `uniform-random-multiplier-nanoseconds`. Runtime computes base plus a random value below the multiplier, then casts the uint64 result to signed `time.Duration`. The importer checks the maximum possible sum to prevent uint64 addition or signed-duration overflow.

A `next-step` list contains int32 weights and zero-based `goto-location` indices. Runtime sums weights into int32, errors if the total is nonpositive, and terminates if the selected index is outside the steps array. The importer requires each weight to be positive, checks the sum against int32::MAX and bounds every target. This also avoids the upstream selection loop's problematic behavior with zero-weight candidates.

VMess collects ShadowTLS, Restls, JLS, REALITY and TLSMirror as security modes and rejects more than one. TLSMirror itself requires TLS and is VMess-only. The importer now enforces those mutual exclusions rather than merely validating each option object independently.

The importer applies 256-entry collection bounds and string-size limits to avoid unbounded nested allocations. These are importer resource policies, not upstream schema maxima. HTTP token, host, path and header validation is intentionally stricter than the Go structs' passive field types because malformed values otherwise fail or become unsafe only when the traffic generator writes the request.


Importer disposition for this source contract: the validated complete `tlsmirror-opts` mapping is retained on the node as `tlsmirror_opts`; this includes the nested ordered steps, headers, values, waits and transition arrays. The importer does not reduce the traffic generator to a lossy summary. The implementation also checks VMess's full security-mode set (ShadowTLS, Restls, JLS, REALITY, TLSMirror), resolves ALPN from the normalized top-level field (including the source's nested TLS-map input), and applies explicit caps to ALPN entries, key text, header names and nested strings.


## 44. Mihomo v1.19.34 HTTP, HTTP/2, WebSocket and gRPC transport contracts

Pinned sources:

- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/vmess.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/vmess/http.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/vmess/h2.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/vmess/websocket.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/gun/gun.go

### HTTP

The VMess HTTPOptions fields are Method string, Path []string and Headers map[string][]string. An empty method uses the HTTP client's GET default. An empty path list uses /; non-empty path lists and header value lists are selected at runtime. The endpoint server is the default Host; the exact Host header entry can override it. Header values are added through Go's HTTP request machinery, so malformed names and CR/LF values fail at request construction. The importer accepts the source's scalar/sequence weak forms, validates method/path/header data, and preserves the original object and array order.

### HTTP/2

The VMess HTTP2Options fields are Host []string and Path string. When the host list is empty, VMess assigns www.example.com; otherwise the transport selects a host from the list. The importer preserves the raw object and ordered host list, applies the source empty-list default to its normalized representation, and requires the h2 network selector because the VMess constructor otherwise takes the default TCP path.

### WebSocket

The VMess constructor selects WebSocket only for network: ws; without that selector it takes the default TCP path and ignores ws-opts. WebSocket headers are a map[string]string; the Host header is read through http.Header.Get, used for the request Host and, when no explicit TLS server name exists, the TLS server name.

Before dialing, StreamWebsocketConn parses the configured path. If the query's first ed value is non-empty and parses as a Go int, it overrides MaxEarlyData, sets EarlyDataHeaderName to Sec-WebSocket-Protocol, deletes every ed query value, and re-encodes the remaining query with Go's sorted url.Values.Encode behavior. Invalid/empty numeric values do not trigger the override. The importer preserves the raw ws-opts, validates URL path/fragment escapes, and emits the effective path/ed/eh projection for successful overrides.

V2rayHttpUpgradeFastOpen is retained independently; upstream only uses it in the V2Ray HTTP-upgrade branch when the upgrade flag is also enabled.

### gRPC

The source GrpcOptions contains GrpcServiceName, GrpcUserAgent, PingInterval, MaxConnections, MinStreams and MaxStreams; it has no grpc-mode field. An empty service name defaults to GunService; a service name beginning with / is used as the path, otherwise it becomes /<service>/Tun. Ping interval is interpreted as seconds and converted to time.Duration.

The gun client uses MaxConnections and MinStreams when max-connections is positive. Otherwise it uses MaxStreams when positive. If all three pool values are zero it defaults to one connection. These fields are not mutually exclusive; when max-connections is positive, max-streams is simply not the selected pool mode. The importer preserves all fields and does not reject combinations the source accepts.

### Unsupported fields and nulls

The v1.19.34 VMess option struct has no http-upgrade-opts field and no httpupgrade transport case. The importer archives that unknown extension opaquely but does not manufacture a transport. Null option objects and scalar/map/slice fields are treated as zero/nil defaults where Go's struct decoder does so; raw source objects remain available alongside normalized projections.


## 45. Mihomo v1.19.34 certificate pins, uTLS profiles and client-certificate activation

Pinned sources:

- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/ca/config.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/tls/utls.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/vmess.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/vless.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/trojan.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria2.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/tuic.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/anytls.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/trusttunnel.go

### Certificate fingerprint

The source certificate Fingerprint is a server-certificate SHA-256 pin, not a browser/uTLS profile. NewFingerprintVerifier removes all colon characters, trims outer whitespace, hex-decodes the result and requires exactly 32 bytes. Empty string means no pin. Browser profile names such as chrome are not valid certificate pins. The importer mirrors the byte-length and decoding contract while retaining the original field value.

The top-level pin is active for VMess/VLESS only when TLS is enabled. Trojan, Hysteria v1/v2, TUIC, AnyTLS and TrustTunnel construct TLS and use their source pin fields. Hysteria2 RealmOpts has its own fingerprint, but its TLS configuration is created only when RealmOpts.Enable is true. XHTTP DownloadSettings fingerprint is active only when DownloadSettings.TLS is true.

### Client fingerprint

ClientFingerprint selects a uTLS ClientHello profile and is independent from the certificate pin. GetFingerprint treats empty and none as disabled, handles random specially, and then performs an exact registry lookup. The v1.19.34 registry includes chrome, firefox, safari, ios, android, edge, 360, qq, chrome120, firefox120, safari16, chrome_psk, chrome_psk_shuffle, chrome_padding_psk_shuffle, chrome_pq, chrome_pq_psk and randomized. The lookup is case-sensitive; ios is valid while iOS is not. Deprecated entries remain accepted because they remain in the tagged source map.

Top-level ClientFingerprint is consumed by VMess/VLESS when TLS is enabled, by Trojan/AnyTLS/TrustTunnel TLS, by Snell shadow-tls/restls/jls obfs modes, and by Shadowsocks shadow-tls/restls/jls plugins. Other source-supported but inactive contexts preserve the raw value without projecting an active fp option. XHTTP DownloadSettings has its own ClientFingerprint field, gated by its TLS boolean.

### Client certificate material and unsupported CA fields

The source TLS key-pair loader uses a certificate/key pair only when material is supplied. Both empty/null values mean no client certificate; one-sided material is invalid when the TLS context is active. Values may be file paths or inline PEM. The importer checks pairing and types but deliberately does not read local paths or attempt certificate/key parsing.

Hysteria2Option has no per-proxy ca or ca-str fields in v1.19.34, just as HysteriaOption does not. These fields are rejected rather than presented as working per-proxy CA configuration.


## 46. Mihomo v1.19.34 Shadowsocks v2ray-plugin and gost-plugin schemas

Pinned sources:

- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/shadowsocks.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/structure/structure.go
- https://wiki.metacubex.one/config/proxies/ss/

The v2rayObfsOption and gostObfsOption structs share Mode, Host, Path, Mux, TLS, ECHOpts, Fingerprint, Certificate, PrivateKey, Headers, SkipCertVerify and NameCertVerify. v2rayObfsOption additionally has V2rayHttpUpgrade and V2rayHttpUpgradeFastOpen. The constructor initializes Host to bing.com and Mux to true, but leaves Mode empty; it rejects every mode other than websocket. Therefore the importer no longer invents a websocket mode when plugin-opts or mode is absent.

TLS configuration is constructed only when the plugin TLS boolean is true. In that branch Mihomo parses ECH options and builds its TLS config from fingerprint, certificate/key, skip-cert-verify and name-cert-verify. When TLS is false, the importer still validates field shapes/types but does not treat fingerprint, client certificate pairing or ECH contents as active TLS configuration.

Headers is a string map. The importer validates header-token names and header values, rejects control/CRLF injection, and applies bounded entry/value/aggregate sizes. Host and path are checked before serialization into the semicolon-delimited plugin option. The structured plugin_opts value is preserved in addition to the normalized plugin string, so TLS and other source fields are not lost merely because they do not fit that string representation.

The tagged common/structure decoder uses weak boolean conversion for integer and unsigned integer values: zero becomes false and nonzero becomes true. It does not convert string or floating-point values to booleans. The importer mirrors the integer/unsigned behavior for plugin flags and ECH enable. It intentionally keeps text fields canonical-string-only rather than coercing numeric host/path/header/fingerprint values, even though the upstream decoder can coerce some numeric scalars to strings.

The v2ray HTTP-upgrade flags are specific to v2rayObfsOption and are rejected on gost-plugin. The official proxy documentation identifies websocket as the supported mode for both plugin types.


## 47. Mihomo v1.19.34 Hysteria2 port-range parser

Pinned source: [`adapter/outbound/hysteria2.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria2.go), [`common/utils/ranges.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/utils/ranges.go), [`common/utils/range.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/utils/range.go), and [`transport/hysteria/conns/udp/hop.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/hysteria/conns/udp/hop.go).

Hysteria2 passes `ports` to `utils.NewUnsignedRanges[uint16]`. The tagged utility accepts comma and slash separators, ignores empty list entries, caps the range-list at 28 entries, trims whitespace and square brackets around endpoints, accepts a single port or an inclusive start-end range, and normalizes reversed endpoints via `NewRange`. The outbound then expands the ranges into the server-port list. The importer mirrors these source semantics while deliberately rejecting port zero and values outside the valid nonzero u16 port domain. Hysteria v1 uses a separate `parsePorts` implementation: comma-separated entries only, exactly zero or one hyphen per entry, and reversed endpoints are also swapped. Do not share Hysteria2's slash/empty-entry grammar with Hysteria v1. Regression coverage verifies reversed Hysteria2 ranges and comma/slash/empty-entry syntax; no live server connection is attempted.


Additional source-contract correction (2026-12-22): the pinned legacy `device_v1/uapi.go` cases for `i1`-`i5` and `j1`-`j3` each call `ParseTagJunkGenerator` and then `AppendGenerator`; there is no check that earlier numbered fields are present. Sparse legacy slots therefore work and are accepted by the importer. The importer also follows the adapter's exact version dispatch: only integer 3 selects v3; all other integer versions select legacy. The previous importer-only 0–3 version restriction and legacy contiguity rejection have been removed. This is a compatibility correction, not a relaxation of tag grammar or generator resource limits.


A further null-default audit (2026-12-22) followed the pinned Mihomo `common/structure/structure.go` decoder: `isNil(data)` returns without assigning, leaving each struct field at its Go zero value. Therefore explicit nulls in AmneziaWG's optional integer, string, and boolean fields are inert defaults, including v3-only fields when a non-v3 version is selected. The importer now treats null as absent for Version, JC/JMin/JMax, S1-S4, H1-H4, I/J generator fields, itime, HeaderProtectionKey, v3 timing strings, RandomTrailers and DisableCookies. Added legacy and v3 null-field regression fixtures. Source: https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/structure/structure.go. Commits: `d5fb141f`, `472ebdb3`, `141b2969`. Maintainer verification pending.


M2 v3 inactive-junk edge correction (2026-12-22): `device/noise-protocol.go` evaluates `max-min` only inside the loop bounded by `JunkPacketCount`. Thus a reversed v3 range with `jc == 0` is not used and is accepted by the importer; the same reversed range with `jc > 0` is rejected to prevent unsigned underflow and oversized allocation. The legacy post-config path checks range ordering unconditionally. Commits: `c9f167eb`, `de284e09`, `211ca767`. Maintainer verification pending.


Mihomo TLSMirror null/inactive-field audit — 2026-12-22: the tagged `TLSMirrorOptions.Build()` returns nil when `PrimaryKey` is empty, and VMess counts TLSMirror as a security mode only when the primary key is nonempty. Therefore `tlsmirror-opts: null`, an empty mapping, or a null/empty primary key is inert; it must not require TLS, impose ALPN restrictions, or conflict with REALITY. The importer now treats these as inactive while still validating nonempty keys as standard Base64 decoding to exactly 32 bytes. Explicit null optional struct fields (cipher suites, watermark flag, time specs, padding, enrolment, generator steps, step flags/path/method/name, headers/next-step) now follow Mihomo's zero-value decoder defaults. Null/empty steps remain an inert generator and do not restrict ALPN. Added regression coverage for inactive options alongside REALITY and active TLSMirror configurations containing null defaults. Pinned source: `adapter/outbound/tlsmirror.go`, `adapter/outbound/vmess.go`, and `common/structure/structure.go` at Mihomo `v1.19.34`. Commits: `c800c05d`, `1f4af565`, `1bca7c20`, `c2388bc5`. Maintainer verification pending.


TLSMirror inactive-generator follow-up — 2026-12-22: semantic ALPN selection is now applied only when the TLSMirror primary key is nonempty; when inactive, the importer still checks the generator's mapping/list/field validity but does not impose carrier-ALPN restrictions. A null or empty steps field disables the generator and permits otherwise unsupported ALPN, matching `TLSMirrorTrafficGenerator.Build()` returning nil for zero steps. Commits: `912cf9cb`, `cb1e2eb8`. Maintainer verification pending.


TLSMirror ALPN null edge — 2026-12-22: a null ALPN slice decodes to nil in Mihomo's structure decoder and therefore selects the same empty-ALPN HTTP/1.1 fallback as an absent ALPN list. The importer now treats null as supported rather than rejecting an otherwise valid active generator. Added an active TLSMirror regression with null ALPN. Commits: `91b17521`, `d38d495b`. Maintainer verification pending.


TLSMirror explicit empty ALPN ID correction — 2026-12-22: no negotiated ALPN is represented by an absent/null/empty ALPN list, not by an empty string entry. The runtime fallback accepts negotiated ALPN `""`, `h2` and `http/1.1`; an explicit empty protocol ID in the configured list is invalid. The importer now rejects `alpn: [""]` while retaining absent/null/empty-list fallback behavior. Commits: `48a49582`, `c20e85d3`. Maintainer verification pending.


TLSMirror ALPN shape follow-up — 2026-12-22: Mihomo's VMess option declares ALPN as `[]string`; scalar strings are not weakly converted to a string slice by the pinned structure decoder. The TLSMirror validator now requires a sequence (or absent/null) and rejects both scalar `alpn: h2` and empty string list entries. Added regression coverage. Commits: `9ace4ee9`, `6a36f479`. Maintainer verification pending.


VMess security-mode activation correction — 2026-12-22: pinned `NewVmess` counts parsed security configs, not the mere presence of their YAML objects. `ShadowTLSOptions.Parse` is inactive when password is empty and version is zero; Restls is inactive when password/version-hint/script are all empty; JLS is inactive when username/password are both empty; TLSMirror is inactive when primary-key is empty. The importer now counts only those active values when enforcing mutual exclusivity and REALITY conflicts. Regression tests cover empty/null option objects alongside REALITY and TLSMirror, plus each active conflicting mode. Commits: `fc994507`, `5356b73e`. Maintainer verification pending.


TLSMirror empty ALPN-list regression — 2026-12-22: an empty `[]string` is the explicit no-ALPN configuration and uses the runtime's HTTP/1.1 fallback. Added a nonempty traffic-generator test for `alpn: []` alongside null/absent ALPN and invalid explicit empty-string IDs. Commit: `ddf3fa24`. Maintainer verification pending.


TLSMirror hostname validation follow-up — 2026-12-22: the earlier shared host-header predicate rejected whitespace and malformed port/IPv6 syntax but did not validate DNS label boundaries. TLSMirror now additionally checks nonempty labels, 63-byte label and 253-byte hostname bounds, alphanumeric label boundaries, and alphanumeric/hyphen contents while retaining IPv4, bracketed IPv6 and Unicode IDN labels. Added malformed-label regressions. Commits: `9eb91875`, `bc533ca8`. Maintainer verification pending.


TLSMirror nested ALPN null precedence — 2026-12-22: a null top-level ALPN value is treated as absent when resolving the effective protocol, allowing the importer-supported nested TLS ALPN fallback to apply. Added a regression where top-level `alpn: null` and nested `tls.alpn: [h3]` must be rejected for an active nonempty traffic generator. Commits: `5bb077dd`, `da784a85`. Maintainer verification pending.


M5 client-certificate whitespace edge — 2026-12-22: the pinned CA loader activates client-certificate loading when either string has nonzero byte length; it does not trim whitespace. The importer previously treated whitespace-only certificate/key strings as empty. It now uses exact string emptiness for pair semantics while continuing not to open paths or parse PEM. Both whitespace strings form a supplied pair; one whitespace string with an empty/null counterpart is one-sided and rejected in active TLS. Commits: `c078a08b`, `b4032513`. Maintainer verification pending.


XHTTP download-settings inheritance and security-mode follow-up — 2026-12-22: the pinned `XHTTPDownloadSettings` uses pointers for TLS, fingerprint, client-fingerprint, certificate/key, server/name, port, ALPN, skip-cert-verify, headers and nested TLS/security options. Nil (including YAML null) falls back to the parent VLESS/XHTTP option; an explicit empty string overrides the parent. The importer now computes effective download TLS and effective inherited pin/profile/certificate pair before validation. It also resolves inherited ShadowTLS/Restls/JLS/REALITY configs, rejects multiple active download security modes, and rejects an active mode when effective download TLS is false. Empty nested option objects override inherited modes with an inactive config; null/omitted objects inherit. Removed the unsupported `download-settings.max-receive-buffer-per-stream` field (it belongs to parent XHTTP options, not `XHTTPDownloadSettings`) and moved the fixture field to the parent. Added regressions for inherited TLS, one-sided inherited certificate pairs, parent-key fallback, null pointer fallback, inherited REALITY, empty overrides and multiple modes. Pinned source: `adapter/outbound/vless.go` v1.19.34. Commits: `70d442c3`, `3ff4fa21`, `cbce5df6`, `bbe68a1b`, `0ee3a74f`, `99567402`, `c55c1c32`, `f5cc1afd`, `cd05c469`. Maintainer verification pending.


REALITY option audit correction (2026-12-27): exact v1.19.34 `RealityOptions` contains only `public-key`, `short-id` and `support-x25519mlkem768`; `servername` is not a nested REALITY field (the outbound has a separate top-level `servername`). The importer previously mis-normalized nested `reality-opts.servername` into SNI. It is now rejected by the importer’s strict known-key policy rather than treated as a native setting. The pinned structure decoder uses `WeaklyTypedInput`, so `support-x25519mlkem768` accepts boolean and integer zero/nonzero inputs; the importer now validates that exact weak-bool shape while retaining the original YAML scalar type. Explicit null remains the decoder’s zero-value default for declared fields. Regression coverage was updated. The REALITY public-key decoder also now ignores embedded CR/LF, matching Go's `RawURLEncoding.DecodeString`; a newline-bearing key regression was added. The same M1 pass found that `transport/vless/encryption/common.go` requires the first padding probability to be at least 100; the importer had checked only the first padding lengths. The validator now rejects a first probability below 100 and has a regression for `50-35-35`. The importer retains its explicit 0–100 probability bound as a stricter canonical-input policy for later segments. The same audit found that top-level `alpn` is declared as `[]string` across the relevant outbound option structs; Mihomo's structure decoder rejects a scalar string, but the importer helper had admitted one. The helper now accepts only absent/null or a sequence of strings (including an explicit empty sequence), with positive/negative regressions. Source: `adapter/outbound/reality.go`, `adapter/outbound/vless.go`, `adapter/outbound/vmess.go`, `adapter/outbound/hysteria.go`, `adapter/parser.go`, `common/structure/structure.go` and `transport/vless/encryption/common.go` at v1.19.34. Code commits: `66b7b0a0`, `500db7ab`, `69006d91`, `23f44b18`, `09503f25`, `e323c0cb`, `47733519`, `25dd1ef8`. Maintainer verification pending.
WireGuard source audit correction (2026-12-27): pinned v1.19.34 `WireGuardPeerOption` declares `AllowedIPs []string` and `Reserved []uint8`. Mihomo's weak structure decoder does not convert comma-separated strings into `[]string`, so `allowed-ips` must be a sequence; for `[]uint8` only, a scalar is decoded as standard Base64 bytes (or a numeric sequence). The importer previously accepted comma-separated `allowed-ips` and `reserved` strings; both paths now match the source shape. The audit also found that top-level reserved bytes are validated even with a non-empty `peers` list, and that optional value-struct fields use zero-value semantics for null. The importer now validates embedded peer field types even when those fields are inactive, checks top-level reserved bytes for both peer layouts, and preserves those bytes in the imported options because Mihomo uses them for the endpoint bind even with multiple peers. It also accepts null defaults for optional fields, applies weak bool conversion to `udp`/`remote-dns-resolve`, and uses the pinned weak-int conversion for WireGuard port, MTU, workers, keepalive and refresh-interval fields (including numeric strings and integral floats). `dns` is validated as a string sequence, with null and an empty sequence retaining their source zero/empty semantics. Regression fixtures were corrected and expanded. Sources: `adapter/outbound/wireguard.go`, `common/structure/structure.go` and `adapter/parser.go` at v1.19.34. Code commits: `f2fed85e`, `4396dde1`, `a36f1b33`, `a8ab65ed`, `6666f7d6`. Maintainer verification pending.
Hysteria v1 null-default correction (2026-12-27): the pinned HysteriaOption uses value fields for optional strings, booleans and integers. The source structure decoder leaves those fields at their zero values when YAML supplies null. The importer previously rejected null optional ports, protocol/auth/obfs/SNI strings, boolean flags, speed overrides, hop interval and receive windows, and could stringify nulls into the literal string "null" during option normalization. It now accepts the source zero defaults, uses the pinned weak-bool/integer conversions for the typed flags and numeric fields, and omits nulls from normalized string options. Required up/down speeds remain required and are still rejected when null or empty. Empty `ports` is equivalent to the unset value, and the effective protocol is selected after `obfs-protocol` overrides `protocol`; the importer now applies validation to that effective value rather than rejecting an overridden base value. Added null/empty-default and override regressions. Source: adapter/outbound/hysteria.go, adapter/parser.go and common/structure/structure.go at v1.19.34. Code commits: 84f06b9d, 0835bc82, d5b28be0, 7d600654, 6f9f6115, 8816821b. Maintainer verification pending.
AmneziaWG v3 boolean decoder correction (2026-12-27): `RandomTrailers` and `DisableCookies` are bool fields decoded by the pinned `WeaklyTypedInput` decoder, so integer zero/nonzero values are accepted as false/true. The importer previously required YAML booleans; it now uses the same weak-bool conversion while retaining the source scalar in the nested option archive. Added a positive integer-bool regression; string values such as `yes` remain invalid. A further audit of `common/structure.Decoder` found that weakly typed int and string fields also accept numeric strings and numeric YAML values (including floats converted to integers or formatted strings). The importer now applies those source conversions to AmneziaWG version/integer fields, H1–H4, generator strings and v3 string-range fields before semantic validation. Regression coverage includes string integers, a float-backed integer and numeric v3 range values. M1-30 remains a schema baseline; complete I1–I5/J1–J3 generator semantics stay in the next AmneziaWG batch. Source: `adapter/outbound/wireguard.go`, `adapter/parser.go` and `common/structure/structure.go` at v1.19.34. Code commits: `16a4d5dc`, `9ad0638a`, `d00f48f5`, `cec29ddc`. Maintainer verification pending.
Common Mihomo option decoder correction (2026-12-27): the pinned `BasicOption`/outbound structs declare boolean `skip-cert-verify`, `udp`, and (where present) `tls` selectors; the shared structure decoder applies weak bool conversion, accepting integer zero/nonzero. The importer now uses the same conversion for supported TLS selectors, normalizes `skip-cert-verify` to the internal `insecure` option, and validates supported `udp`/`remote-dns-resolve` fields with weak-bool conversion while preserving their original source scalars in `OptionEntry`. It does not invent a TLS selector for protocols whose native option struct has no `tls` field; unsupported top-level TLS flags remain opaque instead of being reinterpreted. Only VLESS/VMess use native `servername`; other outbound structs use their own `sni` field, so the importer no longer lets an unrelated `sni` alias override VLESS/VMess `servername`. UDP on an outbound with no native UDP field (for example HTTP) is rejected by the importer's stricter protocol allowlist even though Mihomo's structure decoder ignores unknown keys. `remote-dns-resolve` is also weak-bool decoded for WireGuard/Masque/OpenVPN. Their `dns` fields are `[]string`: null and empty sequences are valid zero/empty values, while scalar strings and non-string list items are not. Source: `adapter/outbound/base.go`, `vless.go`, `trojan.go`, `hysteria.go`, `hysteria2.go`, `tuic.go`, `anytls.go`, `socks5.go`, `http.go`, `wireguard.go`, `adapter/parser.go` and `common/structure/structure.go` at v1.19.34. Regression tests cover integer TLS/skip-verify/UDP values and malformed string booleans; maintainer verification pending.


XHTTP parent/reuse null-default correction — 2026-12-22: the pinned `XHTTPOptions` is a value struct, so a null options object and null scalar/map fields leave zero values. Its nested `XHTTPReuseSettings` fields likewise default when null; `DownloadSettings` is a pointer and null means no override. The importer now accepts null parent XHTTP options, null string/range/bool/receive-buffer fields, null header values, and null reuse settings fields while preserving validation for non-null values. Added regression coverage. Commits: `e7325044`, `07b10b87`, `08670f83`. Maintainer verification pending.


M6 numeric TLS activation correction — 2026-12-22: the pinned Shadowsocks websocket plugin decoder applies Mihomo's weak boolean conversion to `tls`, so any nonzero integer (including negative values) activates TLS. The importer previously validated the numeric value but detected active TLS using only a YAML boolean, allowing malformed fingerprints or one-sided certificates through when `tls: 1`. It now uses the same weak boolean helper for activation and adds numeric-positive/negative regressions. Commits: `5623755f`, `760a083d`. Maintainer verification pending.


Mihomo transport header null-value defaults — 2026-12-22: HTTP transport headers are `map[string][]string` (null values become nil slices and null list elements become empty strings); WebSocket/plugin/XHTTP headers are string maps (null values become empty strings). TLSMirror header `Value`/ `Values` likewise default to empty string/nil slice. The importer now mirrors these defaults without weakening name/value validation for non-null entries. Added HTTP, WS and TLSMirror regression cases. Commits: `ad5e3059`, `fc408a6f`. Maintainer verification pending.


HTTP Host override validation follow-up — 2026-12-22: nonempty `Host` values in WebSocket, XHTTP, Shadowsocks websocket-plugin and TLSMirror traffic-generator header maps now use the same host/port/IPv6/IDN validation as their dedicated host fields. Empty/null Host values remain inert defaults. Header names are validated even when their values are null. Commits: `425c21ea`, `8595cb5d`. Maintainer verification pending.


XHTTP header Host validation compile correction — 2026-12-22: `valid_xhttp_headers` now binds each mapping key to a local `name` before checking its value. This keeps the case-insensitive Host-specific hostname validation inside the key's lexical scope and removes the unresolved-name compiler error. The regression fixture now includes a valid XHTTP Host override and the invalid-input set includes a Host value containing whitespace. Upstream schema remains pinned to Mihomo v1.19.34 `XHTTPOptions.Headers map[string]string` / `XHTTPDownloadSettings.Headers *map[string]string` in `adapter/outbound/vless.go`. Commits: `1ce1c6a4`, `1170fdda`. Maintainer verification pending.


XHTTP Host regression fixture syntax correction — 2026-12-22: the negative YAML fixture contains a double-quoted scalar inside the Rust source string. It now uses a Rust raw string literal (`r#"headers: { Host: "bad host" }"#`) so the test source compiles while preserving the intended YAML input. This is a test-source syntax-only correction; it does not change importer behavior. Commit: `010f1e40`. Maintainer verification pending.


VMess/TLSMirror null ALPN decode correction — 2026-12-22: Mihomo v1.19.34 `VmessOption.ALPN` is `[]string`. A YAML null value decodes as a nil slice, not a scalar or malformed sequence. The shared optional string-or-sequence validator now treats null as absent, allowing the TLSMirror traffic-generator's existing no-negotiated-ALPN HTTP/1.1 fallback to apply. Explicit scalar ALPN and empty-string list entries remain invalid. Source schema: `adapter/outbound/vmess.go` (`VmessOption.ALPN []string`); `common/structure` decoding semantics. Commit: `21c3728f`. Maintainer verification pending.


## 7. Mihomo v1.19.34 AnyTLS outbound schema

Reviewed: 2026-12-22.

Version-pinned references:
- [Mihomo v1.19.34 outbound package and AnyTLSOption declaration](https://pkg.go.dev/github.com/metacubex/mihomo@v1.19.34/adapter/outbound#AnyTLSOption)
- [MetaCubeX AnyTLS configuration documentation](https://wiki.metacubex.one/en/config/proxies/anytls/)

The tagged AnyTLSOption embeds BasicOption and declares name, server, port, password, ALPN, SNI, ECH, ShadowTLS, ResTLS, JLS, client-fingerprint, skip-cert-verify, name-cert-verify, certificate fingerprint, client certificate/private-key, UDP, client-metadata, idle-session-check-interval, idle-session-timeout, min-idle-session and disable-reuse. It has no user-selectable plaintext/TLS switch: AnyTLS is TLS-based by protocol definition. It does not declare REALITY options, and the official docs explicitly state AnyTLS+REALITY is unsupported.

Importer implications:
- Keep AnyTLS source TLS semantics separate from VMess/VLESS/Trojan's optional tls flag. ECH, certificate pins, client fingerprints and client certificate pairing are active in the AnyTLS TLS context.
- Reuse the version-pinned ShadowTLS, ResTLS and JLS nested validators, but permit them for AnyTLS and preserve the complete structured objects. Only constructor-active configurations count as enabled; empty/null option structs are inert. Reject simultaneous active modes and active REALITY.
- The three idle-session controls are signed Go int fields. Preserve zero/default behavior and guard duration multiplication against overflow; any additional count/string caps are importer resource policy and must be documented as such, not presented as Mihomo limits.
- Keep certificate fingerprint (SHA-256 certificate pin) distinct from client-fingerprint (uTLS profile selector). Keep certificate and private-key content/path opaque and secret-safe.
- Do not infer native adapter support from schema acceptance. The importer only validates and preserves source data; Proxyctl owns runtime capability decisions.


## Mihomo v1.19.34 AnyTLS constructor and nested-option semantics — 2026-12-22

Pinned source references:
- [`AnyTLSOption` and `NewAnyTLS`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/anytls.go)
- [`ShadowTLSOptions.Parse`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/shadowtls.go)
- [`RestlsOptions.Parse`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/restls.go)
- [`JLSOptions.Parse`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/jls.go)
- [`restls-client-go` v0.1.9 record-script parser](https://github.com/metacubex/restls-client-go/blob/v0.1.9/restls_utils.go)

The pinned `AnyTLSOption` declares no `tls` enable/disable field and no REALITY field. AnyTLS is TLS-based by definition. The importer must validate ECH, certificate pins, client fingerprints and client certificate pairing regardless of an extraneous `tls` key. To avoid silent loss, the unrecognized `tls` value is retained as opaque source data; it does not alter TLS activation or override the explicit AnyTLS `sni`. The upstream option does declare both `certificate` and `private-key`, so both are preserved as sensitive opaque values and excluded from diagnostic output.

The nested mode constructors define their active/default semantics:
- ShadowTLS returns no config only when password is exactly empty and version is zero. Its constructor maps version zero to v2 and does not require a nonempty password. The importer therefore validates the integer version range and exact source types, but does not impose a trimmed-password requirement.
- ResTLS returns no config only when password, version hint and script are all empty. When active, the version hint must map case-insensitively to TLS 1.2 or TLS 1.3. Empty passwords are accepted by the pinned constructor, and an empty script selects the dependency's default script. The importer mirrors `restls-client-go` v0.1.9 `parseRecordScript`: empty comma-separated records are skipped; target lengths are at most 32,767; random ranges are at most 32,767 with target-plus-range at most 32,768; response counts must be below 255; and trailing/unknown record content is rejected. The importer additionally caps script size and rejects control characters.
- JLS returns no config only when both username and password are exactly empty. Its constructor checks exact emptiness, so whitespace-only values are nonempty and must not be rejected solely by trimming.

The three AnyTLS session controls are signed Go `int` fields. Idle interval/timeout values are converted to nanoseconds at runtime; the importer checks multiplication overflow while preserving signed inputs. `min-idle-session` is likewise signed; the 4,096 upper bound is importer resource policy, not a Mihomo protocol maximum. ALPN and metadata limits are also importer safety policy, not upstream maxima.

Explicit null nested option objects are retained as inert/default source values. Inert REALITY objects (empty, null, or empty public key) are preserved without activating REALITY; an active REALITY public key is rejected because AnyTLS does not support REALITY. Multiple simultaneously active ShadowTLS/ResTLS/JLS modes are rejected.


## Mihomo v1.19.34 AnyTLS password byte semantics — 2026-12-22

Pinned source: [transport/anytls/client.go](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/anytls/client.go). `NewClient` computes `sha256.Sum256([]byte(config.Password))` directly. It does not trim the password and does not return an error for an empty password. The importer retains a deliberate required/non-empty credential policy (missing/null/exact-empty values are rejected), but whitespace-only strings are valid non-empty source bytes and must be preserved unchanged. This distinction is importer policy versus constructor behavior; it must not be documented as an upstream whitespace rejection. Regression coverage verifies exact preservation and redacted Debug output. No server authentication is attempted.


## Mihomo v1.19.34 nested TLS constructor defaults — 2026-12-22

Pinned source evidence:

- [`adapter/outbound/anytls.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/anytls.go): `AnyTLSOption` has no `tls` field; AnyTLS creates a TLS config unconditionally. Any importer-retained `tls` key is opaque source data and must not act as a VLESS/VMess TLS enable switch.
- [`adapter/outbound/restls.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/restls.go): the options parser returns inactive only when password, version hint and script are all exactly empty; otherwise it calls `NewRestlsConfig`.
- [`transport/restls/restls.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/restls/restls.go): the constructor delegates to `restls-client-go`; password emptiness is not rejected by the Mihomo wrapper.
- [`adapter/outbound/shadowtls.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/shadowtls.go) and [`transport/shadowtls/client.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/shadowtls/client.go): ShadowTLS options are inactive only when both password and version are zero/empty; `NewConfig` defaults version zero to v2 and validates the version range without requiring a password.

Regression expectations must therefore accept ResTLS with `version-hint: tls13` and an empty password, and ShadowTLS with `version: 2` and an empty password. They must still reject active ResTLS without a valid version hint, invalid ShadowTLS versions, malformed scripts, and security modes when VLESS TLS is disabled. AnyTLS has no structured `tls` field in its pinned option type. The importer retains the scalar/null source values it explicitly handles without treating them as a TLS switch; it does not claim support for an undocumented nested TLS mapping.


## Mihomo v1.19.34 Trojan Shadowsocks fallback — M8

Pinned source files:
- [`adapter/outbound/trojan.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/trojan.go)
- [`transport/shadowsocks/core/cipher.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/shadowsocks/core/cipher.go)
- [`common/structure/structure.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/structure/structure.go)

Findings:
- `TrojanOption.SSOpts` is a value struct with `enabled`, `method`, and `password`; absent/null values leave the zero-value disabled configuration.
- `NewTrojan` initializes the fallback cipher only when `SSOpts.Enabled` is true. In that branch an exact-empty password is an error, and an empty method defaults to `AES-128-GCM`.
- `core.PickCipher` uppercases the method before lookup. Its pinned AEAD registry contains `AEAD_AES_{128,192,256}_GCM`, `AEAD_CHACHA20_POLY1305`, `AEAD_XCHACHA20_POLY1305`, `AEAD_CHACHA8_POLY1305`, `AEAD_XCHACHA8_POLY1305`, and `AEAD_AES_{128,192,256}_CCM`. Accepted aliases include `AES-{128,192,256}-GCM`, `AES-{128,192,256}-CCM`, `CHACHA20-IETF-POLY1305`, `XCHACHA20-IETF-POLY1305`, `CHACHA8-IETF-POLY1305`, and `XCHACHA8-IETF-POLY1305`.
- The stream registry contains `RC4-MD5`, `AES-{128,192,256}-CTR`, `AES-{128,192,256}-CFB`, `CHACHA20`, `CHACHA20-IETF`, and `XCHACHA20`. `DUMMY` is also explicitly accepted.
- Mihomo's structure decoder treats null as no assignment and supports integer-to-bool conversion when weak typing is enabled. It also has generic weak numeric-to-string conversion, but the importer deliberately requires canonical string values for credential and cipher text to avoid silently converting malformed YAML into secrets or cipher names.
- The importer validates the enabled cipher registry but does not instantiate the cipher, derive keys, or claim a successful Trojan/Shadowsocks handshake. Native validation remains a separate evidence requirement.


## Mihomo v1.19.34 final-coverage phase — 2026-12-22

Phase pin: MetaCubeX Mihomo tag `v1.19.34`. The current final-coverage sequence begins at M9 after the completed M1–M8 batches. This is importer schema work, not a claim of Proxyctl runtime support.

### M9 source baseline — Shadowsocks outbound

Primary tagged references:
- [`adapter/outbound/shadowsocks.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/shadowsocks.go)
- [`transport/shadowsocks/core/cipher.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/shadowsocks/core/cipher.go)
- [`common/structure/structure.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/structure/structure.go)

The tagged `ShadowSocksOption` embeds `BasicOption` and declares `name`, `server`, `port`, `password`, `cipher`, `udp`, `plugin`, `plugin-opts`, `udp-over-tcp`, `udp-over-tcp-version`, and `client-fingerprint`. The constructor calls `shadowsocks.CreateMethod` for the configured cipher and password; plugin dispatch is performed separately. The source defaults `udp-over-tcp-version == 0` to the legacy UOT version, accepts the current and legacy UOT version constants, and rejects other values. The kcptun plugin forces UDP-over-TCP on.

The tagged cipher registry exposes AEAD and stream families, maps legacy/common spellings to canonical names, uppercases the requested cipher before lookup, and has a DUMMY implementation. The importer must derive its exact allowlist from the pinned registry/aliases rather than a generic Shadowsocks list. Cipher construction/credential derivation and network handshakes remain outside importer scope.

Plugin option structs and constructor defaults are deliberately split into M10. M6 already audited v2ray-plugin and gost-plugin; M10 must cover the remaining plugin families and cross-plugin activation semantics without duplicating completed work.

## Mihomo v1.19.34 Shadowsocks outbound — M9

Pinned source:
- Mihomo adapter/outbound/shadowsocks.go: ShadowSocksOption, NewShadowSocks, UDP-over-TCP defaults and plugin dispatch.
- Mihomo go.mod: selects github.com/metacubex/sing-shadowsocks2 v0.2.8.
- sing-shadowsocks2 v0.2.8 cipher registry: cipher/method_registry.go, shadowaead/method.go, shadowaead_2022/method.go, and shadowstream/method.go register the exact accepted method names. Registry lookup is exact/case-sensitive; the old Mihomo transport/shadowsocks/core/PickCipher registry is not the constructor used by this outbound.

M9 implementation validates the complete registered method-name set, including the exact lowercase `none` passthrough; encrypted methods require a nonempty password while `none` ignores the password. It rejects case/unknown-method mismatches, validates optional UDP/UOT scalar shapes, and preserves whitespace-only non-empty passwords for encrypted methods. The UOT constructor accepts its current and legacy constants, maps zero to the legacy value, and rejects other integers; the exact numeric constants still need to be traced from the pinned sing v0.5.9 dependency before importer validation is tightened. Plugin schemas remain M10. No native validator or cipher instantiation is performed by the importer.


### Mihomo M9 implementation progress — Shadowsocks core (2026-12-22)

The first M9 implementation slice is now on main. The importer validates the Shadowsocks cipher against the exact case-sensitive method registry compiled into Mihomo v1.19.34 through github.com/metacubex/sing-shadowsocks2 v0.2.8: classic AEAD, stream, and 2022 methods are represented, including the registry's less-common methods. It also checks the YAML scalar types for udp, udp-over-tcp, and udp-over-tcp-version. Passwords are checked for exact emptiness rather than trimmed emptiness, so whitespace-only source passwords are preserved as bytes.

Implementation commit: 3c2dba7f; regression commit: 103d33d6. The regression covers every registered method name, case/unknown-method rejection, malformed optional flag types, and whitespace-password preservation. This is importer-side schema validation only: it does not instantiate cipher methods, derive keys, validate a server, or perform a handshake. The exact UOT version-value/default parity, BasicOption field audit, plugin-specific behavior and native Mihomo validation remain open; they are not claimed complete by this slice. Maintainer local test execution is pending.


## Mihomo v1.19.34 Shadowsocks plugin constructor audit — M10

Pinned implementation:
- adapter/outbound/shadowsocks.go: exact dispatch branches for obfs, v2ray-plugin, gost-plugin, shadow-tls, restls, jls and kcptun; option structs simpleObfsOption, shadowTLSOption and kcpTunOption.
- transport/shadowtls/client.go: ShadowTLS versions 1–3; version zero is defaulted to 2 in the option path; TLS option consumes host, fingerprint, certificate, private key, client fingerprint, skip verification, name verification and ALPN. Default ALPN is applied when the option field is nil.
- transport/kcptun/common.go: Config fields and FillDefaults; mode values normal/fast/fast2/fast3 set tuning presets, but unknown values are not rejected there. Crypt selection falls back to AES for unknown values in NewBlock. Do not invent strict enum rejection for either field.
- transport/kcptun/client.go: NewClient calls FillDefaults; kcptun plugin branch forces UDP-over-TCP true.
- transport/simple-obfs/http.go and tls.go: simple-obfs transport behavior; the outbound constructor only dispatches the plugin identifier "obfs".

The importer preserves the source plugin-opts mapping independently from the normalized plugin field. This avoids flattening kcptun's key or discarding plugin-native TLS data. This work validates schema and constructor-level semantics only; it does not instantiate the plugin transports, validate certificates against a server, or execute handshakes.


### M10 follow-up — ShadowTLS decoder parity (2026-12-22)

A follow-up corrected two source-parity details found during review: ShadowTLS host is optional in the pinned option struct/constructor and is no longer required by the importer; version accepts absent/null as the constructor default (2), and weakly typed numeric strings are parsed while malformed containers are rejected. Added a regression for omitted host and a quoted numeric version. Commits: adbf4562 (implementation), 702af8d8 (test). These are still pending maintainer execution.


## 48. Mihomo v1.19.34 ShadowsocksR constructor schema

Pinned source files:
- [`adapter/outbound/shadowsocksr.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/shadowsocksr.go)
- [`transport/shadowsocks/core/cipher.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/shadowsocks/core/cipher.go)
- [`transport/ssr/protocol/protocol.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/ssr/protocol/protocol.go)
- [`transport/ssr/obfs/obfs.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/ssr/obfs/obfs.go)
- [`adapter/outbound/base.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/base.go)

The constructor's cipher behavior is not equivalent to the regular Shadowsocks outbound. It rewrites exact lowercase `none` to `dummy`, calls `core.PickCipher`, then requires the resulting cipher to be a stream cipher unless it is the dummy implementation. The exact stream registry is `RC4-MD5`, `AES-128/192/256-CTR`, `AES-128/192/256-CFB`, `CHACHA20`, `CHACHA20-IETF`, and `XCHACHA20`. Normal cipher lookup is case-insensitive through uppercasing; `none` rewrite is not. AEAD methods are rejected by the SSR stream-cipher assertion.

The exact protocol registry is `origin`, `auth_sha1_v4`, `auth_aes128_md5`, `auth_aes128_sha1`, `auth_chain_a`, and `auth_chain_b`. The exact obfs registry is `plain`, `http_simple`, `http_post`, `random_head`, `tls1.2_ticket_auth`, and `tls1.2_ticket_fastauth`. Both are case-sensitive and have no empty-name fallback.

Password, protocol-param and obfs-param are strings. The constructor does not require a nonempty password; empty bytes are used by the KDF without a source-side rejection. The auth-aes128 and auth-chain constructors split their protocol parameter on colon and only use a numeric uint32 prefix plus the following key when valid; otherwise they log a warning and fall back to the cipher key/random user ID. The importer preserves the exact parameter rather than trying to normalize it. UDP is an explicit bool consumed by the base adapter; omitted/null values use false. UOT is not declared by the SSR option struct and must not be represented as a native SSR capability.


### M11 implementation note — typed source preservation

The importer validates string/null shapes for SSR password and parameters and uses the pinned weak-bool helper for UDP. When producing `OptionEntry`, it now serializes the original YAML value directly: protocol/obfs and parameters remain strings, UDP remains a boolean, and explicit nulls remain JSON null. The legacy `uot` key is retained as opaque extension data only; it is not part of `ShadowSocksROption`. Synthetic regressions cover empty/null/absent/whitespace passwords, weak integer UDP conversion, parameter fallback, typed preservation and redacted Debug output. Commits: `b510bde0`, `59527d96`, `2457503d`. Maintainer verification pending.


SSR UDP normalization follow-up: `udp` is a Go bool decoded with weak integer conversion. The importer converts non-null bool/integer values to a normalized JSON boolean; explicit null is retained as null source data, and omission remains absent/default false. Commit: `4ea93c5a`.


M11 follow-up commits — 2026-12-22: `aa37a239` fixes the SSR credential match-arm syntax; `4ea93c5a` normalizes non-null weakly decoded UDP values to bool while retaining explicit null; `6ad9be89` and `af65cab1` apply formatting to the validator and regression assertions. These changes are included in the pending maintainer verification set.


M11 null UDP fixture correction (2026-12-22): the maintainer's first run exposed an overbroad test assumption. The pinned SSR field is a Go bool and the importer decoder does not admit explicit YAML null for `udp`; null parameter strings remain accepted as zero-value strings. The fixture now tests null protocol/obfs parameters with UDP omitted, and separately expects `udp: null` to be skipped. This is a decoder admission distinction, not a change to the SSR constructor. Regression correction: `cc702625`. Maintainer rerun pending.


## Mihomo v1.19.34 SOCKS5 and HTTP outbound constructor semantics — M12 (2026-12-22)

Pinned sources: [`socks5.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/socks5.go), [`http.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/http.go), [`base.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/base.go), and [`structure.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/structure/structure.go).

The exact `Socks5Option` fields are BasicOption + name, server, port, username, password, tls, udp, skip-cert-verify, name-cert-verify, fingerprint, certificate and private-key. `NewSocks5` only creates TLS configuration when tls is true; the TLS ServerName is server. During both TCP CONNECT and UDP ASSOCIATE, an RFC 1929 user object is supplied only if username is nonempty. Password alone therefore does not activate authentication; username with an empty password still supplies the user object. UDP support is copied from the option bool into Base and defaults false. UDP ASSOCIATE calls `ResolveUDP` before dialing, so unresolved destination names are resolved locally using the configured IP preference; do not describe this as a remote-DNS option.

The exact `HttpOption` fields are BasicOption + name, server, port, username, password, tls, sni, skip-cert-verify, name-cert-verify, fingerprint, certificate, private-key and headers (`map[string]string`). `NewHttp` only creates TLS configuration when tls is true; SNI defaults to server and a nonempty explicit sni overrides it. The CONNECT request adds Basic Proxy-Authorization only when both username and password are nonempty. Headers are copied after generated Host/User-Agent/Proxy-Connection defaults and before auth insertion, so custom headers can replace those defaults; the generated auth header is then added when the two credentials are nonempty. HTTP's BaseOption does not set UDP true and HttpOption declares no UDP field.

The pinned structure decoder ignores null input for ordinary scalar fields, leaving Go zero values. Weak string conversion accepts string, signed/unsigned integer and float inputs; booleans are not convertible. Weak bool conversion accepts bool and signed/unsigned integers; any nonzero integer is true, while numeric strings are not accepted. For map fields, a null map is ignored; non-null map values must decode to strings, and a null map value is an error. These are source decoder semantics; importer resource limits and explicit type-policy decisions must be documented separately.

TLS-related option fields are still decoded even when tls is false, but constructors only build and use the TLS configuration in the active branch. This means schema/type validation and active TLS semantic validation must remain distinct. The importer does not perform certificate parsing, TLS handshakes, proxy authentication, SOCKS UDP relay or DNS queries.


M12 TLS clarification: both option structs' `fingerprint` field is passed to `ca.GetTLSConfig` as a certificate SHA-256 pin, not a uTLS browser fingerprint. `component/ca/fingerprint.go` explicitly rejects browser labels (for example `chrome`) and directs users to the separate `client-fingerprint` setting; neither SOCKS5 nor HTTP option struct declares that setting. The active pin accepts colon-separated or plain 64-hex-character SHA-256. `NewTLSKeyPairLoader` is invoked when either certificate or private-key is nonempty; a one-sided pair fails parsing/path loading. These semantics only apply when the outbound's tls flag activates `ca.GetTLSConfig`.


M12 importer type-policy note: Mihomo's generic weak string decoder can coerce numeric username/password/SNI/certificate/key and HTTP header map values to strings. This importer intentionally requires canonical YAML strings for credentials, TLS names/material and header names/values rather than silently converting numbers into secrets or wire headers. Boolean fields retain the constructor decoder's bool/integer compatibility and are normalized to booleans. This is a deliberate stricter importer admission policy, not a claim that Mihomo's decoder rejects numeric strings or numbers for string-typed fields.


## Mihomo v1.19.34 shared BasicOption / dialer notes — M14

Pinned source: adapter/outbound/base.go and common/structure/structure.go.

- BasicOption YAML fields: tfo (bool), mptcp (bool), interface-name (string), routing-mark (int), ip-version (constant.DNSPrefer), dialer-proxy (string).
- Internal-only fields excluded from YAML decoding: DialerForAPI, TunnelForAPI and ProviderName.
- BaseOption receives Name, Addr, Type, ProviderName, UDP and shared socket/dial preferences. Name/provider/address/UDP semantics must be checked at each outbound constructor and source integration boundary.
- Base.DialOptions appends interface binding only for non-empty interface; routing mark only when nonzero; IP stack preference for IPv4-only, IPv6-only, IPv4-prefer or IPv6-prefer; TFO/MPTCP only when true. Dual-stack/default adds no explicit preference.
- BasicOption.NewDialer gives DialerForAPI precedence; otherwise a non-empty DialerProxy selects proxydialer.NewByName with the internal tunnel; otherwise dialer.NewDialer is used. Importers preserve the reference and never resolve or activate it.
- structure.Decoder ignores nil values, weakly converts integer/unsigned/float/string inputs for Go int, weakly converts integer/unsigned values for bool, weakly converts numeric scalars to strings, and invokes TextUnmarshaler before ordinary kind decoding. DNSPrefer.UnmarshalText lowercases recognized values; unknown text falls back to DualStack. The importer intentionally rejects unknown IP-version strings rather than silently changing the requested preference, but now accepts case variants of recognized strings.
- Importer strictness may remain narrower than Mihomo's weak decoder where coercion would be surprising or unsafe, but every such divergence must be deliberate, tested and documented rather than mistaken for upstream schema rejection.

M14-B1 implementation: case-insensitive validation for the five recognized IP-version values, preserving source spelling in OptionEntry; unknown/type cases remain rejected. Commits: 90d985a48e137992e74ccbe8ef26adfd74019b29, 0eb0bd9ddf00caa084b633c5144fc292630d22d1. Maintainer verification pending.


M14-B2 null semantics: the v1.19.34 structure.Decoder checks isNil(data) before field-kind or TextUnmarshaler decoding and returns without changing the destination. Explicit null therefore leaves BasicOption/BaseOption fields at their pre-existing zero/default values. Importer regression covers UDP, dialer-proxy, interface-name, routing-mark, tfo, mptcp and ip-version null values, preserving those source nulls in the archival option entries while accepting the node. Commits: 67534ae1b676f72f8074e73ff6659bbc1d7e00cd, b8f7c443928b39886ee74d6e6b2ae13706369a7e. Maintainer verification pending.


M14-B3 weak bool decoding: adapter/parser.go creates structure.NewDecoder with WeaklyTypedInput=true for all outbound adapters. The decoder's bool path accepts bool and signed/unsigned integer kinds (zero maps false, nonzero maps true); it does not accept strings or floats. Importer shared UDP/TFO/MPTCP validation now matches this conversion contract while retaining original scalar types in OptionEntry. Regression coverage includes integer 1/0 and rejects quoted/string bools. Commits: 72b8155dea5adfadadaa72e1fd11c2f2d3015010, 94f9af6528665b302a99fb15b9e4fb18c00a105d. Maintainer verification pending.

M14-B4 routing-mark detail: the v1.19.34 decoder's Go int path accepts signed integers directly, unsigned integers by int64 conversion, floats by integer conversion, and strings through strconv.ParseInt with base 0 and the destination int width. This is not a uint32 field. The importer mirrors the supported scalar forms for admission but archives the original YAML value unchanged. It does not claim that negative or large values are operationally valid on every OS/kernel; those effects belong to native validation/runtime testing. Implementation and regression commits: f407e28b, 0cbc30d8, 40530650, 15bd5855, d9376f93. Maintainer verification pending. The current parser intentionally does not implement Go's base-0 underscore separators; a quoted `1_000` remains rejected and is covered as a strict-importer divergence.

M14-B5 UDP constructor audit (v1.19.34): for the importer-supported outbound set, option.UDP is copied into Base for VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, WireGuard, Snell, Mieru, TrustTunnel, MASQUE, AnyTLS and SOCKS5. OpenVPNOption declares UDP but NewOpenVPN passes UDP: true to Base regardless of the option. Hysteria, Hysteria2, TUIC, ShadowQUIC and Sudoku pass UDP: true without declaring a UDP field. SSH passes false without a field; HTTP has no UDP field and leaves Base false. Since adapter/parser.go uses the strict unknown-field check, a UDP key on a struct without that field is rejected, including when its value is null. The importer now mirrors this field-presence rule instead of preserving unsupported UDP on HTTP. Implementation/test commits: 7bf4b3f6, 4a4accad.

M14-B6 endpoint decoding policy: Mihomo's `structure.Decoder` weakly converts numeric values into string-typed fields and applies weak integer conversions to unsigned port fields. The importer deliberately requires canonical string values for `server` and optional `name`, and rejects non-string name instead of dropping it. Port admission is restricted to positive decimal integer values, decimal strings, or integral floats in 1..=65535; it does not emulate negative-to-unsigned wrapping, fractional truncation, or base-0 string parsing for endpoint ports. The existing importer tests include decimal string/integral float acceptance and invalid boundary/type cases. Constructor endpoint exceptions: OpenVPN defaults missing port to 1194; Mieru derives the selected port from the first value in port-range; WireGuard uses its dedicated endpoint parser. Implementation/test commits: ff4b0c75, cb030e9b, 7827a42c, 5e2c4eda.

M14-B7 weak-string divergence: structure.Decoder's WeaklyTypedInput path converts integer, unsigned and floating-point scalars to Go strings. Mihomo's empty dialer-proxy selects the ordinary direct dialer; empty interface-name adds no interface option. The importer intentionally does not reinterpret numeric values as proxy/interface identifiers and requires non-empty, control-free strings for both fields. Explicit null remains ignored by the decoder and preserved source-native by the importer. Regression commit: 7289fe0f; maintainer verification pending. Numeric IP-version scalars would be weakly converted to text and then silently fall back to dual-stack; the importer rejects them and requires an explicit recognized preference.

M14-B8 key lookup: `structure.DefaultKeyReplacer` replaces underscores with hyphens, and the struct decoder uses `strings.EqualFold` when matching map keys. Consequently `interface_name`, `routing_mark`, `ip_version`, `dialer_proxy` and case variants are accepted aliases for the canonical tags. The importer now validates through the same normalization for shared BasicOption and UDP keys, while rejecting multiple source keys that collapse to the same field because upstream map iteration does not define a deterministic winner. Source-native option entries are not rewritten. Commits: c64f105b, 7c66d509.

M14-B9 inheritance inventory: source review of the exact v1.19.34 option structs confirms every outbound currently accepted by this importer embeds BasicOption: VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, WireGuard, Snell, SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku, OpenVPN, Hysteria, Hysteria2, TUIC, AnyTLS, SOCKS5 and HTTP. DialerForAPI, TunnelForAPI and ProviderName remain internal-only fields excluded by the `proxy:"-"` tags; no YAML provider-name override is admitted. Shared validation is centralized in normalized_options, which runs for every accepted node. The importer archives the named dialer-proxy reference but does not resolve group/proxy graphs or create a dialer. This inventory closes the source-struct inheritance question; it does not certify native runtime activation. Source pin: Mihomo v1.19.34 adapter/outbound/*.go and adapter/parser.go.


## Mihomo v1.19.34 cross-protocol and registry evidence — M15–M16

Reviewed against the exact `v1.19.34` source tree on 2026-12-22.

- `adapter/parser.go` dispatches on the exact `mapping["type"].(string)` value and uses a case-sensitive switch. It does not normalize case or accept the importer-only aliases `shadowsocks`, `hy2`, or `socks`. Its complete canonical dispatch list and importer dispositions are recorded in [IMPORTER_COVERAGE_MATRIX.md](IMPORTER_COVERAGE_MATRIX.md).
- The same parser applies the shared strict structure decoder to each registered outbound, then applies the optional top-level `smux` wrapper after constructing the outbound. The importer validates and archives smux separately; it does not instantiate the wrapper.
- Cross-protocol TLS and transport source review is organized around the tagged outbound option structs and constructors, especially `adapter/outbound/base.go`, `vless.go`, `vmess.go`, `trojan.go`, `shadowsocks.go`, and the protocol-specific outbound files. Importer tests cover active/inactive TLS, certificate SHA-256 pin versus uTLS client-fingerprint, client certificate pairing, ECH/REALITY, WebSocket/HTTP/H2/gRPC/XHTTP/MKCP/Mekya, smux, and plugin-specific TLS activation.
- These checks are parser/constructor schema evidence only. They do not execute remote TLS handshakes, verify remote certificates, instantiate runtime plugin transports, or establish Proxyctl runtime compatibility.

Native differential execution is tracked separately in [MIHOMO_NATIVE_VALIDATION.md](MIHOMO_NATIVE_VALIDATION.md); results remain pending until run with the exact v1.19.34 binary.


## sing-box v1.14.11 / v1.15.0-beta.5 route root and action differential — SB-6.1–SB-6.4 (2026-12-24)

Pinned source comparison: [v1.14.11 option/route.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/route.go), [v1.15.0-beta.5 option/route.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/route.go), [v1.14.11 option/rule.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule.go), [v1.15.0-beta.5 option/rule.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule.go), both tagged [option/rule_action.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_action.go) / [beta5](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule_action.go), both tagged [route/rule/rule_action.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_action.go) / [beta5](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_action.go), and [common/tlsspoof/spoof.go stable](https://github.com/SagerNet/sing-box/blob/v1.14.11/common/tlsspoof/spoof.go) / [beta](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/common/tlsspoof/spoof.go).

The route root structs have a material reference-shape change between the pinned tags. Stable v1.14.11 declares RouteOptions.Final, GeoIPOptions.DownloadDetour and GeositeOptions.DownloadDetour as strings. Beta5 changes all three fields to OutboundReference. Therefore string values remain valid on both tracks, while { "tag": ... } object references are beta-only. Beta5 also changes route-rule RouteActionOptions.Outbound and remote RuleSet DownloadDetour to OutboundReference; stable retains strings for those fields.

Both versions call tlsspoof.ParseOptions(TLSSpoof, TLSSpoofMethod) when constructing route action options. ParseOptions returns an error when the method is non-empty and spoof SNI is empty. This is independent of the platform-support check, which occurs only after that dependency check. The importer now mirrors the platform-independent dependency but does not reject a profile merely because the current host platform lacks TLS spoof support.

Route matchers retain a version boundary: stable CIDR fields are listable strings parsed as prefixes or addresses; beta uses listable Prefixable values. Beta adds WireGuard/Tailscale-disco protocol matchers, gateway MAC matching and DNS-server/search-domain map matchers. Regex syntax for domain/process/package matchers is Go RE2 and is deliberately left to exact-binary validation rather than approximated with Rust regex.

Action details audited include stable boolean tls_fragment versus beta TLSFragment (boolean compatibility plus segment, disorder, record enum), deprecated tls_record_fragment merge semantics, fallback-delay numeric/duration compatibility, reject.no_drop conflict with method: drop, beta-only resolve.route_only, and the versioned sniff protocol registry. Importer validation does not execute sniffers, TLS spoofing, DNS resolution or route actions.


## sing-box v1.14.11 / v1.15.0-beta.5 rule-set and experimental differential — SB-6.5–SB-6.8 (2026-12-24)

Exact option and runtime sources reviewed: [stable option/rule_set.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_set.go), [beta5 option/rule_set.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule_set.go), [stable option/experimental.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/experimental.go), [beta5 option/experimental.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/experimental.go), [stable route/rule/rule_set_local.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_set_local.go), [beta5 route/rule/rule_set_remote.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_set_remote.go), [beta5 experimental/cachefile/cache.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/experimental/cachefile/cache.go), [beta5 experimental/clashapi/server.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/experimental/clashapi/server.go), [beta5 experimental/v2rayapi/stats.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/experimental/v2rayapi/stats.go), [stable debug.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/debug.go) and [beta5 debug.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/debug.go).

Rule-set findings:
- RuleSet has inline, local and remote variants. Inline requires a non-empty rules array at LocalRuleSet construction; local/remote formats are explicit or inferred by URL/path parsing followed by filepath.Ext: .json means source and .srs means binary. Dotfile names such as .json have an extension under Go filepath.Ext and must not be rejected by an empty-basename shortcut.
- Router initialization iterates every RuleSet tag and constructs one RuleSet instance per tag, but RuleSet.UnmarshalJSON imposes variant-specific multi-tag constraints: inline RuleSets require exactly one tag; local RuleSets with multiple tags require {tag} in path; remote RuleSets with multiple tags require {tag} in url and, when non-empty, in initial_path. Single-tag local/remote RuleSets do not require placeholders. The runtime substitutes the tag in those path/URL fields after validation.
- Remote update_interval is badoption.Duration, not time.Duration. The pinned sing/common parser supports ns/us/µs/μs/ms/s/m/h and d, including signed and fractional components. It must not be validated by the narrower standard time.ParseDuration grammar.
- HTTPClientOptions version 0 is the default HTTP/2 variant; version 1 is HTTP/1, version 2 HTTP/2 and version 3 HTTP/3. Version 1 accepts a zero connection_rotation_interval on beta but rejects a non-zero value; stable does not define that field. The Apple engine accepts only versions 0/2, rejects disable_version_fallback=true, non-zero connection rotation, non-zero HTTP/2/HTTP/3 options and unsupported TLS options.
- DNSClientOptions.Timeout, OptimisticDNSOptions.Timeout, AbstractDNSRouteActionOptions.Timeout and InboundRealityOptions.MaxTimeDifference are also badoption.Duration, not standard time.Duration. Their d-unit support is included in the importer validators.
- HTTPClientOptions.IsEmpty is based on the fully decoded struct's zero value (with internal flags cleared), not whether the JSON object has keys. Empty string references and zero-valued inline options are empty; non-zero map/slice/pointer fields are not. A non-empty HTTP client and download_detour are mutually exclusive.
- Remote HTTPClientOptions accepts a string tag reference or an inline object. Inline object detour, netns and domain_resolver references are resolved. HTTPClientOptions, DialerOptions, DomainResolveOptions and nested TLS durations use badoption.Duration (including d); HTTP/2 and HTTP/3 receive windows use MemoryBytes. A non-empty HTTP client conflicts with the deprecated download_detour. download_detour accepts strings on both tracks; beta5 additionally accepts OutboundReference objects.
- Headless default/logical rules are constructed through NewHeadlessRule; default rules require conditions, logical rules require a valid mode and non-empty valid child rules. CIDR and regex construction can fail at native runtime. Go RE2 regex compilation is deliberately left to exact-binary validation.

Experimental findings:
- Stable CacheFileOptions has the legacy store/path/cache fields; beta5 adds BufferSize (MemoryBytes) and FlushInterval (badoption.Duration). MemoryBytes accepts numeric values and the exact memory suffix table b, k/kb, m/mb, g/gb, t/tb, p/pb and e/eb. These suffixes use binary powers despite the KB-style spelling; ki/kib-style suffixes are not accepted by MemoryBytes. The importer mirrors the supported non-negative form. Flush and RDRC durations include the custom day unit.
- ClashAPIOptions.ExternalUIDownloadDetour accepts strings on both tracks; beta5 additionally accepts OutboundReference objects. NewServer binds the reference. Its deprecated cache_file/cache_id and store_mode/store_selected/store_fakeip fields cause construction errors when non-empty/true, so they are not silently accepted as active configuration.
- V2Ray API stats filters are string slices (inbounds, outbounds, users); they are names used as filters, not validated registry references. Nil pointer stats and null slices decode as absent.
- DebugOptions.OOMKiller is still present in the option struct but checkDebugOptions rejects any non-nil value as a removed legacy option. MemoryLimit is MemoryBytes; optional pointer fields may be null.

The SB-6 beta.6 overlay compared the relevant option and runtime files with beta5: option/route.go, option/rule.go, option/rule_action.go, option/rule_set.go, option/experimental.go, option/http.go, option/outbound.go, option/dns.go, option/tls.go, option/outbound_reference.go, route/rule/rule_headless.go, route/rule/rule_set.go, route/rule/rule_set_local.go, route/rule/rule_set_remote.go, debug.go, experimental/cachefile/cache.go and experimental/v2rayapi/stats.go are unchanged. The pinned github.com/sagernet/sing dependency is also identical. experimental/clashapi/server.go differs only by adding WebSocket-origin middleware, not in configuration schema or detour binding. Beta5 remains the phase pin; beta6 is recorded as an SB-6 compatibility overlay, not a replacement for earlier phase pins.

The importer only validates and archives these sections. It does not read local rule-set files, fetch remote rule sets, open cache files, start Clash/V2Ray API listeners, or apply process-global runtime debug settings. Profile archival and inactive behavior are verified by the sing-box profile import tests.

## SB-6.8 final closure audit — 2026-12-25

The final implementation review checked the two pinned schema tracks and the beta.6 compatibility overlay against the exact tagged option structs, decoders, runtime constructors and reference graph. The route-only archive regression asserts no proxy nodes are emitted, the original route rule/action remains in `profile.sections["sing-box"].fields["route"]`, and the report carries the explicit route-not-activated reason. The experimental archive regression asserts cache-file, Clash API, V2Ray API and debug values survive in the profile section; the report carries the explicit experimental-not-activated reason. The broader route-root and experimental fixtures also cover strict malformed input and archive retention. Therefore profile import preserves source data without enabling route/DNS/rule-set behavior, opening cache files or API listeners, fetching remote rule sets, or applying process-global debug options.

The maintainer confirmed all SB-6.7 stable, beta, combined-feature, all-feature, workspace, formatting and warning-denied Clippy checks passed after correcting the positive archive fixture to omit non-null `debug.oom_killer` and adding the corresponding negative case. SB-6.1–SB-6.8 are closed for Rust schema/profile validation. Native Go RE2 compilation, native rule-set file parsing, exact route-action constructor checks and service/runtime construction remain separate native-binary checks in `SING_BOX_NATIVE_VALIDATION.md`.


## sing-box SB-7.1–SB-7.4 native differential source audit — 2026-12-25

Pinned tags remain stable `v1.14.11` and prerelease `v1.15.0-beta.5`; beta5 is not stable or LTS. The exact tagged upstream files were fetched and compared before preparing the SB-7.1–SB-7.4 native fixture set.

### SB-7.2 outbound, transport and TLS

- `option/outbound.go`: stable `DialerOptions.Detour` is a string and `AbstractDialerOptions.Inet4BindAddress`/`Inet6BindAddress` are `*badoption.Addr`. Beta5 changes detour to `OutboundReference` and bind addresses to `*BindAddress`; `BindAddress.UnmarshalText` accepts either an IP address or a CIDR prefix, converts a single-IP prefix to an address, and masks non-single prefixes. A `/24` bind prefix must therefore be rejected by stable and accepted by beta5. The existing beta positive fixture and new stable negative fixture assert this boundary.
- The pinned `github.com/sagernet/sing` dependency also confirms the CIDR distinction: stable's dependency commit `7151e5119da6` and beta5's `36ef201ba833` both implement `badoption.Addr.UnmarshalJSON` with `netip.ParseAddr` (single IP only), while `badoption.Prefixable.UnmarshalJSON` tries `netip.ParsePrefix` and then accepts a single address as a host prefix. This is separate from beta5's `option.BindAddress.UnmarshalText` used by outbound dialer bind addresses.
- `option/naive.go`: stable `NaiveOutboundOptions` has no `connection_rotation_interval`; beta5 embeds `ReceiveWindowOptions` and adds `ConnectionRotationInterval badoption.Duration`. The existing stable negative and beta positive fixtures cover this version gate.
- `option/tls.go`: stable `OutboundTLSOptions.Fragment` and `RecordFragment` are independent booleans. Beta5 uses `_OutboundTLSOptions.Fragment TLSFragment`, retains `record_fragment` only through a custom unmarshaller, accepts the legacy boolean `fragment` form (`true` maps to `segment`), and rejects `fragment` plus `record_fragment: true` when both are active. Beta5 adds `certificate_sha256` to the outbound TLS struct; stable has `certificate_public_key_sha256` but not `certificate_sha256`. Native fixtures keep the version-specific acceptance boundary explicit.
- These checks establish JSON decoding and constructor acceptance only. They do not prove a TLS handshake, certificate validity, remote reachability, or transport operation.

### SB-7.3 DNS native semantics

- `option/rule_dns.go` is the authoritative per-tag DNS rule option definition. Stable `SourceIPCIDR` is `badoption.Listable[string]`; beta5 changes it to `badoption.Listable[*badoption.Prefixable]`. Beta5 also adds `wireguard` and `tailscale-disco` to the DNS protocol field's schema `enum` annotation. However, the field is still `badoption.Listable[string]`, and `route/rule/rule_item_protocol.go`'s `NewProtocolItem` simply stores the supplied strings; it does not enforce that enum at native construction time. Do not claim `sing-box check` rejects `wireguard` on stable solely because the stable enum annotation omits it. Both tags retain listable `domain_regex`, `process_path_regex`, `package_name_regex`, `port_range` and `source_port_range` fields.
- `route/rule/rule_dns.go` constructs DNS matchers and delegates domain, CIDR, port-range and regex semantics to shared route/rule matcher constructors. DNS rule construction rejects missing conditions and enforces response-match/action constraints before building the matcher.
- `option/dns_record.go` defines `DNSRecordOptions.UnmarshalJSON`: string input first attempts standard Base64 decoding and DNS wire-record unpacking; otherwise it is parsed as a DNS zone record with `miekg/dns` `NewZoneParser`, a default TTL of 3600, and a required non-empty record. The added positive response-answer fixtures exercise both the zone-text and standard-Base64 wire-record paths; the malformed record fixture exercises rejection.
- The exact `option/dns_record.go` and `route/rule/rule_dns.go` implementations are materially identical between the two pinned tags for the inspected record/matcher behavior. The beta DNS option struct changes the Prefixable source-CIDR representation and adds the beta protocol matcher values.

### SB-7.4 route matcher native validation

- `route/rule/rule_item_domain.go` rejects empty strings in `domain` and `domain_suffix` before constructing the domain matcher in both tags.
- `route/rule/rule_item_domain_regex.go`, `rule_item_process_path_regex.go` and `rule_item_package_name_regex.go` all call Go `regexp.Compile` for each expression. Rust regex compilation is not a valid substitute for Go RE2 acceptance and must not be used to claim native parity.
- The process/package metadata accessors differ across the pins even though the config regex constructor contract is the same: stable process-path matching reads `ProcessPath`, and package matching reads `AndroidPackageNames`; beta5 reads `ProcessPaths` and `PackageNames`. A successful `sing-box check` only constructs these matchers; it does not prove that the current host exposes process or Android package metadata.
- Empty regex slices do not create matcher items, but they are not rejected by the upstream default-rule validity check. `DefaultRule.IsValid` and `DefaultDNSRule.IsValid` compare the decoded struct with a zero value using `reflect.DeepEqual`; route/DNS action/server fields already make these rule structs nonzero, while a non-nil empty slice also differs from the nil zero-value slice for headless rules. The constructor skips adding the matcher because the slice length is zero. A focused Rust regression now pins this accepted-but-no-matcher behavior for route, DNS and headless schemas on both tracks; the native guide records accepted empty-list fixtures separately from malformed-regex negatives.

### Exact tagged source anchors

- [stable option/outbound.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/outbound.go) / [beta5 option/outbound.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/outbound.go)
- [stable pinned sing/common/json/badoption/netip.go](https://github.com/SagerNet/sing/blob/7151e5119da6/common/json/badoption/netip.go) / [beta5 pinned sing/common/json/badoption/netip.go](https://github.com/SagerNet/sing/blob/36ef201ba833/common/json/badoption/netip.go)
- [stable option/naive.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/naive.go) / [beta5 option/naive.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/naive.go)
- [stable option/tls.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/tls.go) / [beta5 option/tls.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/tls.go)
- [stable option/rule_dns.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_dns.go) / [beta5 option/rule_dns.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule_dns.go)
- [stable option/dns_record.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/dns_record.go) / [beta5 option/dns_record.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/dns_record.go)
- [stable route/rule/rule_dns.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_dns.go) / [beta5 route/rule/rule_dns.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_dns.go)
- [stable route/rule/rule_item_domain.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_domain.go) / [beta5 route/rule/rule_item_domain.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_item_domain.go)
- [stable route/rule/rule_item_protocol.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_protocol.go) / [beta5 route/rule/rule_item_protocol.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_item_protocol.go)
- [stable route/rule/rule_item_domain_regex.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_domain_regex.go) / [beta5 route/rule/rule_item_domain_regex.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_item_domain_regex.go)
- [stable route/rule/rule_item_process_path_regex.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_process_path_regex.go) / [beta5 route/rule/rule_item_process_path_regex.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_item_process_path_regex.go)
- [stable route/rule/rule_item_package_name_regex.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_package_name_regex.go) / [beta5 route/rule/rule_item_package_name_regex.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_item_package_name_regex.go)

**SB-7.1–SB-7.4 evidence status:** source audit and fixture preparation are complete for this batch. Neither exact native binary was executed during this work; all expected pass/fail outcomes remain pending maintainer execution and reporting in `SING_BOX_NATIVE_VALIDATION.md`.


## sing-box SB-7.5–SB-7.7 native constructor audit — 2026-12-25

Pinned source refs: stable v1.14.11 and prerelease v1.15.0-beta.5. The native fixtures are intended for sing-box check; no service lifecycle or network operation is part of acceptance.

### SB-7.5 RuleSet construction and file semantics

- option/rule_set.go has materially matching RuleSet decoding in both tags. RuleSet.UnmarshalJSON requires at least one non-empty tag, validates type, infers source/binary format from the URL/path extension (.json / .srs) after extracting url.URL.Path, rejects unknown/missing formats, and enforces {tag} placeholders for multi-tag local paths, remote URLs and non-empty remote initial paths. Inline RuleSets cannot have multiple tags.
- route/rule/rule_set_local.go: NewLocalRuleSet rejects empty inline rule sets and immediately loads local source or binary data. Source mode reads JSON into PlainRuleSetCompat; binary mode opens and parses SRS. Both upgrade the compatibility format and construct each headless rule, so missing files, malformed JSON, invalid headless rules and malformed SRS are native construction failures.
- route/rule/rule_set_remote.go: NewRemoteRuleSet creates a descriptor and prepares URL/hash/cache metadata. Actual HTTP transport registration, cache restoration, initial-path loading and remote fetching happen in StartContext, not in the constructor. The SB-7.5 remote descriptor fixture is not a network test and must never be followed by service startup.
- RemoteRuleSet.DownloadDetour is a string in stable and OutboundReference in beta5. The beta5 NewRemoteRuleSet binds both the RuleSet download detour and nested HTTP-client detour during construction; stable retains its legacy string field. SB-7.6 therefore tests string detours on both and object-form detours as beta-only, without starting the remote transport.
- cmd/sing-box/cmd_rule_set_compile.go in both tags exposes sing-box rule-set compile [source-path] -o <output> and writes the native SRS binary. Generate independent stable and beta SRS files with the corresponding exact executable before testing local binary parsing.

### SB-7.6 Route references and action constructors

- option/route.go: stable RouteOptions.Final, GeoIP/Geosite download detours and nested references are strings; beta5 uses OutboundReference for these fields. The beta-only option/outbound_reference.go accepts either a string tag or an object containing a tag; stable has no OutboundReference type at this path. Object-form tests are prerelease-only positives and stable negatives; do not mark beta string references invalid.
- option/rule_action.go: both tags decode the route action union and reject unknown action names. RouteOptionsActionOptions.UnmarshalJSON rejects an empty route-options object. Stable rejects simultaneous tls_fragment:true and tls_record_fragment:true as mutually exclusive; beta5 merges the legacy record-fragment boolean into the typed TLSFragment value and rejects conflicting active values.
- route/rule/rule_action.go: both tags construct sniff actions by mapping names through a closed switch and return an error for an unknown sniffer. Stable registers tls/http/quic/dns/stun/bittorrent/dtls/ssh/rdp/ntp; beta5 additionally registers wireguard and tailscale-disco. These are native constructor differences, not merely schema enum annotations.
- Route action outbound target resolution also differs: stable NewRuleAction retains the legacy string tag on the action and does not bind that target in the constructor; beta5 calls adapter.BindOutboundReference for route and bypass actions during construction. Therefore an unknown non-empty target string can remain deferred on stable while beta5 rejects it during construction. The native fixture records this expected version difference; it is not permission for the importer to skip its own cross-reference validation.
- newRuleActionRouteOptions calls tlsspoof.ParseOptions; a spoof method without the required spoof configuration is rejected on both tags. The route-action fixtures also check outbound reference resolution, route-options non-empty validation, and the shared TLS spoof/fragment constructor constraints.

### SB-7.7 Experimental option boundaries

- option/experimental.go: stable CacheFileOptions does not define buffer_size or flush_interval; beta5 adds *byteformats.MemoryBytes and badoption.Duration. The beta cache fixture keeps enabled:false; it tests decoding and version gating, not cache creation or writes.
- DebugOptions.OOMKiller is an optional pointer in both tags. The tagged checkDebugOptions rejects any non-nil pointer, including explicit false; absent or JSON null leaves it nil and is accepted. The non-null false negative and null positive deliberately pin this distinction.
- Deprecated Clash API cache fields remain present as deprecated/omitted schema fields; the tagged experimental/clashapi/server.go constructor rejects any of the legacy cache fields before listener startup. This does not start a Clash API listener.
- V2Ray/Clash constructors and cache lifecycle are not part of native check acceptance. Do not start a service, create a listener, open a cache file, fetch a remote UI or mutate OOM-killer/runtime state for SB-7.

### Exact tagged source anchors

- [stable option/rule_set.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_set.go) / [beta5 option/rule_set.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule_set.go)
- [stable route/rule/rule_set_local.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_set_local.go) / [beta5 route/rule/rule_set_local.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_set_local.go)
- [stable route/rule/rule_set_remote.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_set_remote.go) / [beta5 route/rule/rule_set_remote.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_set_remote.go)
- [stable cmd/sing-box/cmd_rule_set_compile.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/cmd/sing-box/cmd_rule_set_compile.go) / [beta5 cmd/sing-box/cmd_rule_set_compile.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/cmd/sing-box/cmd_rule_set_compile.go)
- [stable option/route.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/route.go) / [beta5 option/route.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/route.go)
- [beta5 option/outbound_reference.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/outbound_reference.go)
- [stable root debug.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/debug.go) / [beta5 root debug.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/debug.go)
- [stable experimental/clashapi/server.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/experimental/clashapi/server.go) / [beta5 experimental/clashapi/server.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/experimental/clashapi/server.go)
- [stable option/rule_action.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_action.go) / [beta5 option/rule_action.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule_action.go)
- [stable route/rule/rule_action.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_action.go) / [beta5 route/rule/rule_action.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_action.go)
- [stable route/rule/rule_default.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_default.go) / [beta5 route/rule/rule_default.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_default.go)
- [stable option/experimental.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/experimental.go) / [beta5 option/experimental.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/experimental.go)

**SB-7.5–SB-7.7 source audit:** source comparison and synthetic fixture preparation are complete for this batch. The maintainer must run the fixtures with both exact binaries and report every result before SB-7.8 can close.


## Xray v26.11.9 exact-tag source reconciliation — XR-0 (2026-12-25)

The Xray source pin is tag `v26.11.9`, peeled commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`. Exact-tag files reviewed for the current parser baseline:

- [infra/conf/xray.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go): outbound registry includes block/blackhole, loopback, direct/freedom, HTTP, Shadowsocks, SOCKS, VLESS, VMess, Trojan, Hysteria, MASQUE, DNS and WireGuard. Direct/block/loopback/DNS are not ordinary standalone proxy nodes; WireGuard is a device/tunnel schema.
- [infra/conf/transport_internet.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go): `TransportProtocol.Build` accepts raw/tcp, xhttp/splithttp, kcp/mkcp, grpc, ws/websocket, httpupgrade, hysteria, masque and xdrive; http/h2/h3 and quic are removed. `StreamConfig` has `xhttpSettings`, legacy `splithttpSettings`, `masqueSettings`, `xdriveSettings`, and `sockopt`.
- [infra/conf/transport_method.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go): defines transport setting structs/builders for RAW/TCP, SplitHTTP/XHTTP, mKCP, gRPC, WebSocket, HTTPUpgrade, Hysteria, MASQUE and XDrive. This is the field-by-field source for XR-2 and XR-5.
- [infra/conf/transport_security.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_security.go): TLS includes server name, ALPN, fingerprint, certificates, session resumption, root controls, min/max versions, cipher suites, curve preferences, master key log, SHA-256 pins, certificate-name verification, ECH server keys/config and ECH socket settings. Builder behavior rejects `allowInsecure: true` and enforces ALPN-fromMitm constraints.
- [infra/conf/transport_sockopt.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_sockopt.go): confirms signed int32 socket fields, bool-or-number TFO, domain-strategy enum, nested Happy Eyeballs, customSockopt and trusted X-Forwarded-For.
- [infra/conf/transport_finalmask.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_finalmask.go): confirms direction-specific registered mask types and deeper builder semantics, including Lua compilation, noise expression parsing and byte decoding that the importer currently does not fully reproduce.
- [infra/conf/masque.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/masque.go) and [infra/conf/hysteria.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/hysteria.go): confirm client-side MASQUE address/port/IP-only remoteDNS and Hysteria version-2 outbound requirements.

Current-code differential: the importer already has Hysteria v2 and MASQUE *outbound* branches, and typed `sockopt` validation. XR-1 now applies an Xray-specific outbound registry allowlist, closing the shared `proto` mapper's `hysteria2`/`hy2` leak and rejecting the non-native `socks5` alias. Remaining transport gaps are SplitHTTP, MASQUE transport and XDrive.

This is source-schema evidence only. No Xray executable was run and no native acceptance claim is made.


## Xray v26.11.9 outbound builder differential — XR-1 (2026-12-25)

Exact-tag outbound registry and builder review used:
- [`infra/conf/xray.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go): outbound loader registrations for block/blackhole, loopback, direct/freedom, HTTP, Shadowsocks, SOCKS, VLESS, VMess, Trojan, Hysteria, MASQUE, DNS and WireGuard.
- [`infra/conf/vless.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/vless.go): one vnext and one user; UUID parsing; VLESS Flow only empty, `xtls-rprx-vision`, or `xtls-rprx-vision-udp443`; Encryption required as `none` or the supported ML-KEM encoding.
- [`infra/conf/vmess.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/vmess.go): one vnext and one user; UUID parsing; account fields `id`, `security`, and `experiments`; unknown security strings fall back to AUTO in the builder.
- [`infra/conf/trojan.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/trojan.go): one server, nonempty password, port/address required, and nonempty Flow is a removed feature.
- [`infra/conf/shadowsocks.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/shadowsocks.go): one server, nonempty password, cipher builder validation, and separate Shadowsocks 2022 cipher handling.
- [`infra/conf/socks.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/socks.go) and [`infra/conf/http.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/http.go): one server; at most one optional user; HTTP supports a `map[string]string` headers field.
- [`infra/conf/hysteria.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/hysteria.go): client requires version 2, address and port.
- [`infra/conf/masque.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/masque.go): client requires address/port and validates every `remoteDNS` entry as an IP literal.
- [`infra/conf/xray.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go): the exact-tag `OutboundDetourConfig` has `MuxSettings *MuxConfig` and invokes `MuxSettings.Build()`. The source validates signed-int16 concurrency values and `xudpProxyUDP443` against `reject|allow|skip`; the importer currently checks widths and retains the object, with full default/enum and XDrive mux parity assigned to XR-6. (This entry corrects an earlier mistaken source reading.)

The parser now enforces the registry boundary, per-protocol allowlists, source integer widths, user cardinality, VLESS ID/Flow/Encryption constraints, HTTP headers and the legacy mux shape. Legacy mux is retained as `xrayLegacyMux` rather than represented as active generic mux support. The shared protocol mapper remains unchanged for other source formats; Xray applies its own narrower registry filter.

Remaining XR-1.5 audit items are the final Shadowsocks cipher/key edge cases, any uncovered protocol-builder constraints, skipped-entry diagnostics, and maintainer-local test/format/Clippy verification. VMess `alterId` and VLESS advanced fields now have explicit source-only preservation behavior. This source review is pinned to v26.11.9; it is not native binary validation.


XR-1 follow-up source detail: Xray v26.11.9 `VMessAccount` contains `id`, `security`, and `experiments`; it has no `alterId`. The parser therefore preserves legacy V2RayN `alterId` as `xrayLegacyAlterId` rather than normalizing it to generic `aid`. VLESS builder requires Encryption and accepts only `none` or the supported `mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>...` form; Flow is empty, `xtls-rprx-vision`, or `xtls-rprx-vision-udp443`. VLESS `seed` is not used by the tagged builder; `reverse`, `testpre`, and `testseed` are retained under source-specific options by the importer, without implying runtime adapter support.

XR-1 VLESS advanced-field follow-up: the flattened VLESS config's `seed`, `reverse`, `testpre`, and `testseed` fields are now schema-checked and preserved as source-specific options. The tagged source comments out the Seed-to-account mapping; Reverse is built into the VLESS account; TestPre/TestSeed are account fields. The importer preserves all four without claiming adapter support. Reverse's nested sniffing keys/types follow the exact tagged `SniffingConfig` shape.

XR-1.5 differential follow-up: the outbound root `tag` is a string field; VLESS Reverse's `SniffingConfig.DestOverride` is a StringList whose builder accepts only HTTP, TLS, HTTPS, SSL, QUIC, FakeDNS, and FakeDNS+Others protocol names (case-insensitive). The parser now checks those names in addition to the reverse/sniffing object keys and field types. Legacy VMess `alterId` remains source-only metadata in both flattened and nested forms.

The importer retains VMess `experiments` as `xrayVmessExperiments`, a source-specific archival option rather than a generic runtime option.

## Xray v26.11.9 transport registry and settings differential — XR-2 (2026-12-25)

Pinned source: XTLS/Xray-core tag `v26.11.9`, peeled commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

### Registry and StreamConfig

- `infra/conf/transport_internet.go` `TransportProtocol.Build()` lowercases the method and maps `raw|tcp → tcp`, `xhttp|splithttp → splithttp`, `kcp|mkcp → mkcp`, `ws|websocket → websocket`, and accepts `grpc`, `httpupgrade`, `hysteria`, `masque`, and `xdrive`.
- `http`, `h2`, `h3`, and `quic` are removed methods; `xtls` is removed security. They must not be accepted as active transport/security.
- `StreamConfig` has distinct JSON fields for `rawSettings`, `tcpSettings`, `xhttpSettings`, `splithttpSettings`, `kcpSettings`, `grpcSettings`, `wsSettings`, `httpupgradeSettings`, `hysteriaSettings`, `masqueSettings`, `xdriveSettings`, and `sockopt`. RAW/TCP share `TCPConfig`; XHTTP/SplitHTTP share `SplitHTTPConfig`.
- The source builder gives `method` precedence by assigning it to `network` when both exist. The importer follows that precedence: a differing legacy `network` value does not invalidate an otherwise valid selected `method` and its settings object.
- `StreamConfig.Build()` builds each non-nil settings object into its corresponding transport config. The importer now checks that only the settings object matching the selected method is supplied, with the two documented alias pairs treated as mutually exclusive input spellings.

### Transport/security compatibility

- The tagged source limits REALITY to TCP/RAW, SplitHTTP/XHTTP and gRPC. The importer now applies that transport restriction.
- The official transport compatibility reference requires TLS for Hysteria and MASQUE; the importer now rejects those methods with missing/none/REALITY security.
- MASQUE transport is accepted only with the MASQUE outbound. XDrive is accepted only with VLESS. The importer retains the full transport object under `xrayMasqueSettings` or `xrayXdriveSettings`; this is source-specific preservation, not runtime adapter support.
- `validateXDrive` additionally requires VLESS encryption other than `none`, rejects non-empty Flow and nonzero TestPre, and requires enabled mux unless VLESS Reverse is configured. The importer now checks the VLESS encryption/Flow/TestPre constraints. Mux defaulting, `xudpProxyUDP443` enum validation and XDrive's mux prerequisite remain explicitly assigned to XR-6.
- `infra/conf/masque.go` defines the MASQUE client protocol settings (`address`, nonzero `port`, and IP-only `remoteDNS`) separately from the MASQUE transport's `masqueSettings` object. The parser now parses the outbound's `streamSettings` and retains the transport settings instead of rejecting all MASQUE stream settings.

### Transport setting builders to audit

- `TCPConfig`: `header` discriminator and `acceptProxyProtocol`.
- `WebSocketConfig`: `host`, `path`, string headers, `acceptProxyProtocol`, `heartbeatPeriod`; builder also extracts `ed` from the path query and treats legacy `Host` header specially.
- `GRPCConfig`: `authority`, `serviceName`, `multiMode`, snake-case timeout/window fields, `permit_without_stream`, `user_agent`; builder normalizes nonpositive/negative values.
- `HttpUpgradeConfig`: host/path/headers/proxy-protocol; rejects Host in headers and extracts `ed` from path.
- `KCPConfig`: unsigned 32-bit tuning values, optional string seed and header; builder enforces MTU ≥21, TTI 10–1000, congestion multiplier ≥1, and nonzero sending buffer.
- `SplitHTTPConfig`: host/path/mode, headers, multiple range objects, padding/session/sequence/uplink placement defaults, xmux, downloadSettings, h2Params and extra. Its full nested semantic audit remains XR-5.
- `HysteriaConfig`: version exactly 2, UDP idle timeout 0 or 2–600 (0 defaults to 60), and masquerade settings. Existing importer validation is partial; remaining field-by-field parity is part of XR-2/XR-5.
- `MasqueConfig` and `XDriveConfig`: full field, enum, nested-object and builder validation remains XR-5.

### Source links

- [transport_internet.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go)
- [transport_method.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go)
- [masque.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/masque.go)
- [xray.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go)
- [official transport compatibility reference](https://xtls.github.io/en/config/transport.html)
- [official MASQUE transport reference](https://xtls.github.io/en/config/transports/masque.html)

### XR-1 mux source-audit correction

A prior checkpoint incorrectly stated that the outbound `mux` field was ignored by Xray v26.11.9. The pinned tag's `OutboundDetourConfig` contains `MuxSettings *MuxConfig`; `OutboundDetourConfig.Build()` calls `MuxSettings.Build()`, and `MuxConfig.Build()` applies defaults and validates `xudpProxyUDP443` against `reject|allow|skip`. XR-6.2 now mirrors these builder-facing types and enum behavior in the importer while retaining the source object under `xrayLegacyMux`; it does not activate mux in Proxyctl. XR-6.3 also validates XDrive's enabled-mux prerequisite and the VLESS Reverse exception. Maintainer-local verification remains pending.


## Xray v26.11.9 transport registry — XR-2

Exact source: [`infra/conf/transport_internet.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go).

- `TransportProtocol.Build` lowercases the method and accepts `raw`/`tcp`, `xhttp`/`splithttp`, `kcp`/`mkcp`, `grpc`, `ws`/`websocket`, `httpupgrade`, `hysteria`, `masque`, and `xdrive`.
- It rejects removed `http`, `h2`, `h3`, and `quic`; legacy `xtls` is rejected in the security switch.
- `StreamConfig.Build` explicitly overwrites `Network` with `Method` when `Method` is non-nil. Therefore a parser must not reject differing `method` and `network` values solely because they disagree. The importer now follows this precedence.
- Xray builds each non-nil transport settings object into a transport config; importer policy remains stricter where multiple competing objects cannot be represented safely. It accepts only the settings object associated with the selected effective method and rejects duplicate aliases.
- Source-level security constraints: REALITY only supports RAW/TCP, XHTTP/SplitHTTP and gRPC; TLS is required for Hysteria and MASQUE in the current parser policy. XDrive is VLESS-only at importer boundary pending its deeper protocol/mux constraints audit.
- Current parser preserves full XHTTP, MASQUE and XDrive settings in namespaced entries. Their deeper nested schemas are tracked in XR-5; preservation does not imply runtime support.


### Xray XR-3.1 TLS and certificate source review (`dd900daae7c798f2d321e123709e919b0f7df8cb`, 2026-12-25)

Exact tag `v26.11.9` (`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`):
- [transport_security.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_security.go): `TLSConfig` has 19 fields (no `show`); `TLSCertConfig` has 8 fields with `Certificate`/`Key` typed `[]string`. `TLSCertConfig.Build` uses `readFileOrString` (non-empty `certificateFile` or non-empty `certificate` slice; key optional) and lowercases `usage` with default `ENCIPHERMENT`. `TLSConfig.Build` rejects `allowInsecure: true`, rejects `unknown "fingerprint"` except `"unsafe"` (lowercased), rejects multi-element ALPN containing `fromMitm` (case-insensitive via `tls.IsFromMitm`), parses comma-separated colon-stripped 32-byte hex `pinnedPeerCertSha256` entries, splits comma-separated trimmed `verifyPeerCertByName` names, base64-Std-decodes non-empty `echServerKeys`, and calls `SocketConfig.Build()` on non-nil `echSockopt`.
- [tls.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/tls.go): `GetFingerprint("")` returns `HelloChrome_Auto`; `init()` assigns non-nil `ClientHelloID`s to `PresetFingerprints["random"]`, `["randomized"]`, and `["randomizednoalpn"]`, so all three pass `GetFingerprint` (only `unsafe` maps to nil among the 64 keys and TLS explicitly exempts it).
- [config.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/config.go): `GetTLSConfig` maps `minVersion`/`maxVersion` `1.0`–`1.3`, skips unknown colon-separated `cipherSuites`, lowercases `curvePreferences` names and only warns on unsupported curves, and defaults ALPN to `h2,http/1.1` when empty. Importer does not read certificate/key files or write master key logs.


### Xray XR-3.2 REALITY client source review (`bdf48b8459e0e4768d9d8eb34b173cf818d1d440`, 2026-12-25)

Exact tag `v26.11.9` `infra/conf/transport_security.go` (`REALITYConfig.Build`) and `transport/internet/reality/reality.go` (`UClient`):
- `REALITYConfig.Build` branches on `c.Dest != nil` (after `Target` overrides `Dest` when non-nil). The server branch validates `xver <= 2`, `serverNames`, 32-byte `privateKey`, `minClientVer`/`maxClientVer` dotted uint8 triplets, non-empty `shortIds`, and `mldsa65Seed`. The client branch (`Dest == nil`) rejects `unsafe`/`hellogolang` fingerprints and unknown `GetFingerprint` names (allowing empty -> `HelloChrome_Auto`), rejects non-empty `serverNames`/`shortIds` arrays, requires 32-byte `RawURLEncoding` `password`/`publicKey` (`password` non-empty overrides `publicKey`), checks `shortId` hex length `<= 16`, requires `mldsa65Verify` (if non-empty) to decode to 1952 bytes, defaults empty `spiderX` to `"/"` (must start with `/`), and best-effort parses `p`/`c`/`t`/`i`/`r` query ranges into `SpiderY`.
- `UClient` uses `config.ServerName` (falling back to destination address when empty), `tls.GetFingerprint(config.Fingerprint)`, `ShortId` in session ID bytes 8.., `Show`, `Mldsa65Verify`, and `MasterKeyLog` via `KeyLogWriterFromConfig`. Importer retains client-only admission and never opens key-log paths.


### Xray XR-3.3 ECH Build vs runtime source review (`fc45866cbcefe36d601c678dd5690655cf3981a5`, 2026-12-25)

Exact tag `v26.11.9` [transport_security.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_security.go), [config.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/config.go) and [ech.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/ech.go):
- `TLSConfig.Build` base64-Std-decodes non-empty `echServerKeys` (errors fail `Build`), copies `echConfigList` verbatim without validation, and builds non-nil `echSockopt` via `SocketConfig.Build()`.
- `GetTLSConfig` calls `ApplyECH` only when `len(EchConfigList) > 0 || len(EchServerKeys) > 0` and logs (does not return) `ApplyECH` errors.
- `ApplyECH` parses server keys via `ConvertToGoECHKeys` (`u16be` length-prefixed key + config records); for client `echConfigList`, `"://"` selects DNS resolution (`SplitN("+", 2)` domain/server split, `nameToQuery` must be non-empty, schemes `https://`/`h2c://` via HTTP/2 DoH or `udp://` via UDP/53; other schemes fail response unpack), otherwise standard base64 decode. Any failure results in dummy `{1,1,4,5,1,4}` ECH config so handshakes fail closed. No DNS/DoH query is executed during import.


### Xray XR-3.4 outbound transport security source review (`ed191f594cfddce1ac3f8db723f001ea3e07393e`, 2026-12-25)

Exact tag `v26.11.9` [xray.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go) (`requiresTransportSecurity`, `validateOutboundTransportSecurity`, `OutboundDetourConfig.Build`) and [consts.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/geodata/consts.go) (`privateDomainMatcher`):
- `OutboundDetourConfig.Build` calls `validateOutboundTransportSecurity(rawConfig, senderSettings)` after `rawConfig.Build()` and `validateXDrive`. Any non-empty `StreamSettings.GetSecurityType()` (`tls` or `reality`) satisfies it; omitted `streamSettings` behaves as empty security.
- VLESS is also exempt when `c.Encryption` (copied from `users[0].encryption` for vnext form, or root `settings.encryption` for flattened form) is non-empty and not `"none"`. Trojan has no encryption exemption and checks `Servers[0].Address`.
- `requiresTransportSecurity` uses Go `net.IP.IsPrivate`/`IsLoopback`/`IsLinkLocalUnicast` for IP addresses (not `GetPrivateIPMatcher` CIDR lists), and `GetPrivateDomainMatcher` for lowercased domains with one trailing dot stripped. `Domain_Domain` rules match exact domain or dot-boundary subdomains; the dotless regex is `^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`.


## Xray v26.11.9 FinalMask builder differential — XR-4 (2026-12-25)

Pinned source: [`infra/conf/transport_finalmask.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_finalmask.go), [`infra/conf/common.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/common.go), [`common/geodata/rule_parser.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/geodata/rule_parser.go), [`common/geodata/geodat_loader.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/common/geodata/geodat_loader.go), and the FinalMask packages under [`transport/internet/finalmask`](https://github.com/XTLS/Xray-core/tree/v26.11.9/transport/internet/finalmask).

### Registries, envelope and QUIC parameters

- `tcpmaskLoader` registers `filter`, `header-custom`, `fragment`, `sudoku`, and `xmc`; `udpmaskLoader` registers `filter`, `header-custom`, `mkcp-legacy`, `noise`, `salamander`, `sudoku`, `xdns`, `xicmp`, `realm`, and `udphop`. `JSONConfigLoader.LoadWithID` lowercases the type ID before lookup.
- `QuicParamsConfig.Build` lowercases congestion and BBR profile values before enum checks. `Bandwidth.Bps` uses binary units (1024-based), parses the numeric prefix as float64, converts `uint64(value * multiplier)`, then divides by 8. The importer now mirrors these conversions and the nonzero Brutal minimum with bounded overflow handling.
- The parser retains the complete FinalMask JSON object under the source-specific `finalmask` option. It does not activate a mask or transport behavior.

### Nested builder semantics and bounded checks

- **Byte payloads:** `PraseByteSlice` maps default/`array` to Go JSON `[]byte` decoding (JSON byte arrays or standard-base64 JSON strings), `str` to UTF-8 bytes, `hex` to hex decoding, and `base64` to standard-base64 decoding. Go's JSON decoder treats null as a no-op for these non-pointer destinations; standard base64 decoding ignores CR/LF. The importer validates these shapes and encodings, including recursive custom-transform `bytes` arguments.
- **Header-custom transforms:** upstream requires a non-empty transform op and at least one argument; each argument sets exactly one of bytes/u64/reuse/metadata/nested transform. Variable names follow `^[A-Za-z_][A-Za-z0-9_]*$`. The importer checks those shapes recursively with a depth cap as an importer safety limit.
- **Noise:** `NoiseMask.Build` rejects simultaneous non-empty `script` and noise items, compiles scripts with `xlua.Compile`, decodes packet bytes, and parses `type: exp` segments (`b`, `r`, `rc`, `rd`, `t`, `c`, `n`). The importer now validates the bounded expression grammar and packet encodings. It does not embed/execute a Lua VM or compile `script`; script compile acceptance remains for XR-7 native validation.
- **Filter:** `geodata.ParseIPRules` parses IP/CIDR rules, reverse prefixes, and `geoip:`/`ext:`/`ext-ip:` references. For external references, `checkFile` opens the configured GeoIP asset and searches for the requested code. The importer validates literal IP/CIDR and external-reference syntax, but deliberately does not open local assets or claim external file/code existence.
- **XDNS:** `XDNS.Build` calls `xdns.NewDomain`, which runs the permissive Xray Punycode IDNA profile, rejects only consecutive dots explicitly, calls `dnsmessage.NewName(domain + ".")`, checks the raw name-string length against `lenLimit`, and calculates encoded capacity (minimum 17 decoded bytes). `dnsmessage.NewName` itself does not encode/validate individual DNS labels at this Build stage. The importer validates the IDNA conversion, explicit consecutive-dot rule, raw `domain + "."` length, source capacity formula, and uint16 EDNS0 semantics; it does not add label-length or trailing-dot rejection. Resolver addresses are parsed by Go `url.Parse`; absent schemes default to UDP, and supported schemes are `udp`, `tcp`, and `https`. The importer performs structural URL parsing with the Rust `url` crate; unusual Go/Rust URL edge cases remain differential items for XR-7.
- **Realm:** `Realm.Build` parses `realm://` and `realm+http://`, requires host, non-empty unescaped user token and path ID, and validates each STUN server with `net.SplitHostPort`. The importer now parses Realm URLs structurally and retains its explicit STUN host/port checks.
- **XMC:** `XMCProfile.Build` validates the Minecraft username pattern and UUID and requires non-empty `texturesValue` and `texturesSignature`. `XMC.Build` requires profiles and a non-empty password, then derives an RSA key. The pinned Build code does **not** cryptographically verify `texturesSignature`; no such importer check is missing. The importer does not derive/store an RSA key.
- **Environment boundary:** filter external data lookup and Lua compilation are not performed during import. Source-object preservation is not runtime support.

### Current implementation commits

- `f53661fbed4f7f1d547a39b66e1c4264a6f5ee12`: case-insensitive FinalMask type IDs/QUIC enums and binary Brutal bandwidth conversion.
- `5c03175f2a86b8090786e640972fd4fb77202c55`, `00675294e32650b3a0822949b8b3a72ef0c6cd94`, `6f2a452f271053353adad5f6b2564c85bc189431`, `e98d76f3acbd2991b4bf8afe3d49ad290e66e579`: packet byte decoding, noise-expression parsing and regression coverage.
- `1bc094a31941115955e6ef6827ce626cb0b845ea`, `5aa9668e0df4db17f399cadf9ae4eb3a1a87119e`, `b4c3004fcb458d53d00d93e75965b95acc57968e`, `4824973ae22fda584680d0a591feae26d45220cc`, `7d4d092f5fab849c89b87b49b6d6988e8db05248`, `63c36a61d23d5d7b601b573d9916820caeacd7aa`: filter rule syntax, XDNS/Realm parsing and tests.

Maintainer-local formatting, Xray-only/all-features/workspace tests and warning-denied Clippy are pending before XR-4 closure. Native Xray validation remains XR-7.


### XR-4.5 source-parity corrections (2026-12-25)

The final builder audit produced these additional corrections after the first XR-4.4 checkpoint:

- **Noise script-only configs:** `NoiseMask.Build` accepts a non-empty `script` with the `noise` array omitted; it rejects only a non-empty noise slice alongside the script. The importer now admits the omitted-array case and preserves script text without compiling Lua. A present JSON `null` array remains rejected under the importer's strict-null policy.
- **Omitted packet defaults:** `PraseByteSlice` returns immediately for an omitted/zero-length raw packet only for default/`array` types. Therefore `type: "array"` may omit `packet`; `str`, `hex`, and `base64` still fail when their required raw JSON value is absent. The importer now distinguishes these cases for both HeaderCustom and Noise.
- **Custom kind counting:** `validateCustomItemSpec` and `buildCustomTransform` count non-empty `reuse` and `metadata`, not mere JSON key presence. Empty values no longer conflict with a packet/`u64`/nested transform or falsely satisfy the exactly-one-kind requirement.
- **PortList:** `PortList.UnmarshalJSON` parses both endpoints of a range but does not reject a reversed range at Build time; `PortList.Ports()` later yields no values for it. Importer admission now mirrors this rather than adding an ordering rule.
- **Realm STUN:** `net.SplitHostPort` checks host/port separator syntax and does not parse the port as a numeric 1–65535 value. Importer validation now checks that separator shape, including bracketed IPv6 and empty/nonnumeric port strings.
- **Scoped IPv6:** `Xicmp.Build` and `UDPHop.Build` use `netip.ParseAddr`/`ParsePrefix`, which accepts scoped IPv6 address literals where the bare-address form is used. The importer now accepts scoped IPv6 for those fields while keeping Filter's `net.ParseIP`-based CIDR parser separate (Filter does not accept zones).
- **Filter address normalization:** `common/net.ParseAddress` strips surrounding brackets and trims surrounding whitespace before `net.ParseIP`; Filter CIDR validation now mirrors those address forms.
- **Realm userinfo:** `url.PathUnescape(u.User.String())` treats explicit empty-password userinfo (for example `:`) as a non-empty token. The importer accounts for a present empty password rather than rejecting it.

These are Build/schema acceptance corrections only. Environment-dependent geodata asset lookup, Lua compilation, Xray native config acceptance and actual FinalMask runtime behavior remain outside importer execution and are classified separately for XR-7/XR-8.


The final standard-library cross-check used Go `net.SplitHostPort` and `net/netip` directly: `SplitHostPort` validates bracket placement and the last-colon separator but does not parse a numeric port or require a non-empty host; `netip.ParseAddr` splits at the first `%` and accepts any non-empty zone text, while `netip.ParsePrefix` rejects zones and rejects signed or multi-digit leading-zero prefix lengths. The importer mirrors these distinct rules for Realm STUN, Xicmp and UDPHop; Filter remains separate because its upstream `common/net.ParseAddress` uses `net.ParseIP`, strips brackets and trims surrounding whitespace.


The XDNS domain check uses the direct Rust `idna::domain_to_ascii` API rather than `url::Host::parse`: WHATWG URL host parsing applies special IPv4 normalization to numeric-looking names (for example abbreviated IPv4 forms), while Xray calls Go `idna.ToASCII` and then separately passes the original string to `dnsmessage.NewName`. This keeps domain IDNA validation separate from URL authority parsing; residual IDNA profile differences remain for XR-7 differential classification.


**XDNS Build-vs-runtime correction:** the pinned `dnsmessage.NewName` stores the raw `domain + "."` string and sets `Name.Length` from its byte length; it does not encode individual labels or reject a label longer than 63 bytes at this stage. Xray's `NewDomain` explicitly rejects `strings.Contains(domain, "..")`, but does not reject one leading/trailing dot before `NewName`. The importer therefore accepts a trailing dot and long individual labels when IDNA conversion and the total `lenLimit`/capacity checks pass. The previous description of per-label DNS wire validation was too strong; any later DNS message packing failure belongs to runtime behavior, not this Build admission boundary.


One additional XDNS Build detail: `XDNS.Build` calls `NewDomain` only inside the loop over each domain's `Names` slice. Thus `lenLimit`, `labelLimit`, and `edns0` receive their semantic range/capacity checks only when that slice contains at least one name; when it is absent or empty, only JSON destination-type widths are enforced. The importer mirrors this conditional validation while still checking `int32` representability for the fields during schema validation.


XDNS `edns0` is first decoded as a Go `int32`; only then does `NewDomain` cast it to `uint16` and accept zero or 512–4096. The importer enforces signed-32-bit representability even when `names` is empty, but applies the uint16/range rule only when at least one name causes `NewDomain` to run.

## Xray v26.11.9 XR-5.1–XR-5.3 source audit — SplitHTTP/XHTTP (2026-12-25)

Pinned source: XTLS/Xray-core v26.11.9 (676eaf66f8f05d4d558ee7a74b4736623d3feeb9), principally infra/conf/transport_method.go, infra/conf/transport_internet.go, and infra/conf/common.go.

### SplitHTTPConfig schema and merge behavior

- SplitHTTPConfig fields are: host, path, mode, headers, xPaddingBytes, xPaddingObfsMode, xPaddingKey, xPaddingHeader, xPaddingPlacement, xPaddingMethod, uplinkHTTPMethod, sessionIDPlacement, sessionIDKey, sessionIDTable, sessionIDLength, seqPlacement, seqKey, uplinkDataPlacement, uplinkDataKey, uplinkChunkSize, noGRPCHeader, noSSEHeader, scMaxEachPostBytes, scMinPostsIntervalMs, scMaxBufferedPosts, scStreamUpServerSecs, serverMaxHeaderBytes, xmux, downloadSettings, h2Params, and extra.
- Int32Range is a custom JSON decoder, not a {from,to} object: XR-2.5 established its accepted integer/string/range-string forms and empty-string zero form. XR-5 extends semantic checks without replacing this existing parser.
- headers is map[string]string. Build rejects a case-insensitive Host key; do not apply unrelated transport header rules unless the source builder does so.
- extra is json.RawMessage. When non-nil, Build unmarshals it into a fresh SplitHTTPConfig, then overwrites only Host, Path and Mode from the outer object and uses that merged config. Thus extra supplies the remaining fields; outer host/path/mode win. Invalid JSON/type/schema in extra fails the builder. Model effective merged validation while retaining the complete original input.

### SplitHTTP Build defaults and constraints

- Empty mode defaults to auto; accepted modes are auto, packet-up, stream-up and stream-one.
- xPaddingBytes cannot be disabled by a nonzero range with either endpoint nonpositive. Empty range is the zero/default case.
- Empty xPaddingKey defaults to x_padding; empty xPaddingHeader defaults to X-Padding.
- xPaddingPlacement defaults to queryInHeader; accepted values: cookie, header, query, queryInHeader.
- xPaddingMethod defaults to repeat-x; accepted values: repeat-x, tokenish.
- uplinkDataPlacement defaults to auto; accepted values are auto, body, cookie, header. Cookie/header are allowed only in packet-up mode. Default key is x_data for cookie, X-Data for auto/header; body does not need a key.
- uplinkHTTPMethod defaults to POST and is uppercased. GET is allowed only in packet-up; this source code does not impose a narrow HTTP method enum here.
- sessionIDPlacement and seqPlacement default to path; accepted values are path, cookie, header, query. Non-path placement gets default keys (x_session/X-Session, x_seq/X-Seq) based on cookie/query vs header.
- A nonempty sessionIDTable may be a predefined table name; it is expanded through splithttp.PredefinedTable. The table must be ASCII and the calculated room across sessionIDLength must be at least 2<<30; a supplied table also requires sessionIDLength.From > 0. Mirror roomSize safely.
- serverMaxHeaderBytes rejects negative values. xmux.maxConnections.To > 0 and xmux.maxConcurrency.To > 0 cannot both be set. If the entire xmux object is zero, SplitHTTP defaults max connections to 3, max request times to 600–900 and max reusable seconds to 1800–3000; partial xmux objects do not receive those whole-struct defaults.
- scMaxBufferedPosts and xmux.hKeepAlivePeriod are signed int64 fields and Build does not reject negative values. Avoid unsigned-only or positivity rules.
- h2Params is copied as json.RawMessage into the SplitHTTP runtime config; trace its consumer before adding inner validation. Do not infer an HTTP/2 field schema from its name.
- downloadSettings is *StreamConfig. A non-nil value is recursively built; it is rejected when mode is stream-one. This is XR-5.3.

### Nested StreamConfig and recursion boundary

- StreamConfig owns the same method/network/security and transport settings registry as top-level stream settings, including nested SplitHTTP, MASQUE and XDrive pointers. Validate nested selected settings using the same schema validators but bound recursion to avoid adversarial deeply nested downloadSettings JSON.
- Upstream invokes DownloadSettings.Build() recursively and does not flatten or inherit its fields from the parent in this method. stream-one rejection is based on non-nil pointer presence, including an otherwise empty object.
- The importer is archival/preservation-only: nested settings must not create active ProxyNode transports or trigger file/network/runtime behavior.

### XR-5.1–XR-5.3 implementation checklist

1. Implement full XHTTP field/type/enum/default and extra merge validation with regression tests.
2. Implement all remaining source builder constraints, xmux defaults and h2Params raw-value handling; retain XR-2.5 range grammar.
3. Implement recursive nested downloadSettings StreamConfig validation with a hard recursion bound, selected transport settings and stream-one rejection.
4. Audit all call sites (standalone outbound and profile/archive paths), diagnostics and complete source-object preservation. Record strict importer-policy differences from Go JSON decoding explicitly.

These are Build/schema acceptance rules only. The importer does not instantiate Xray transports, execute nested streams, contact endpoints, resolve runtime DNS, or activate XHTTP.

### XR-5.1–XR-5.3 implementation audit details

- The exact v26.11.9 StreamConfig struct also contains address (*Address) and port (uint16). These fields were added to the parser's StreamConfig allowlist and type checks: address must be a JSON string and port an integer in 0..65535. Top-level values are preserved as xrayStreamAddress/xrayStreamPort; nested values remain in the full preserved xrayXhttpSettings.downloadSettings object. Xray's Address.UnmarshalJSON may resolve env: values through the process environment; the importer does not read environment variables and preserves the literal string.
- StreamConfig.Build makes address optional, defaults port to zero, defaults the transport method to TCP/raw, and builds each non-nil settings pointer. The importer retains its stricter selected-settings-object policy (unselected settings and duplicate aliases are rejected rather than all being built), and explicit-null rejection remains an importer policy except downloadSettings null, which maps to the nil pointer and is accepted.
- The nested downloadSettings StreamConfig has its own method/network/security, TLS/REALITY, FinalMask, socket options and transport settings. It is recursively validated with an eight-level safety cap. StreamConfig-level XDrive H3/FinalMask constraints still apply to nested streams. OutboundDetourConfig-only validateXDrive checks (protocol binding and mux prerequisite) are not applied to nested StreamConfig objects.
- HysteriaSettings is an optional pointer on StreamConfig. Nested Hysteria transport is accepted without a Hysteria settings object; if present, HysteriaConfig.Build still requires version 2 and validates udpIdleTimeout. The top-level importer retains its existing stricter Hysteria settings requirement.
- The tagged SplitHTTP proto declares h2Params as bytes. SplitHTTPConfig.Build copies the json.RawMessage bytes directly into that field; there is no inner JSON schema validation in this Build path. The importer therefore accepts any syntactically valid JSON value for h2Params and preserves it without interpreting it.
- Runtime normalization in transport/internet/splithttp/config.go supplies defaults after Build for scMaxEachPostBytes (1,000,000), scMinPostsIntervalMs (30), scMaxBufferedPosts (30), scStreamUpServerSecs (20–80), serverMaxHeaderBytes (8192), and uplinkChunkSize (placement-dependent; minimum normalized chunk size 64). These are runtime getters, not Build-time rejection rules. The importer preserves source values and does not claim to activate these runtime defaults.

Exact-tag sources: [transport_method.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go), [transport_internet.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go), [common.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/common.go), [SplitHTTP config.proto](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/splithttp/config.proto), [SplitHTTP config.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/splithttp/config.go), and [SplitHTTP dialer.go](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/splithttp/dialer.go).

- SplitHTTPConfig.Extra is decoded only once. If that decoded struct itself contains an Extra json.RawMessage field, the inner raw payload is copied through and is not recursively unmarshaled by SplitHTTPConfig.Build. The importer validates the outer Extra as object/null, applies the first merge, and preserves an inner Extra raw value without inventing another decode step.

- Runtime-only h2Params consumer traced in exact-tag transport/internet/splithttp/hub.go: listener setup checks len(H2Params) and unmarshals the raw bytes into net/http HTTP2Config; malformed shape/content can therefore fail listener initialization. The tagged SplitHTTPConfig.Build still only copies the bytes and does not perform that unmarshal. The client dialer path does not consume H2Params. The importer mirrors the Build boundary and does not perform listener setup or runtime HTTP/2 config activation.

- The outer SplitHTTPConfig JSON decode also materializes its typed downloadSettings pointer before Build processes Extra. The importer therefore validates the original outer nested StreamConfig object even if the later Extra merge replaces that pointer; this is deliberately fail-closed for nested unsupported methods/unknown fields. The stream-one prohibition itself is checked only against the effective post-merge pointer, matching Build.

- SplitHTTP `Extra` is a `json.RawMessage`: absent (`nil`) means Build uses the original SplitHTTPConfig unchanged; present raw JSON `null` is non-nil, unmarshals successfully into a zero-value SplitHTTPConfig, then outer Host/Path/Mode are copied to it. An object replaces the full config and receives only those three outer fields. Go `encoding/json` ignores unknown struct fields in the Extra object; the importer mirrors that for Extra's top-level keys while retaining strict unknown-key handling on the ordinary outer importer object.


## Xray v26.11.9 XR-5.4–XR-5.5 source audit — MASQUE and XDrive (2026-12-25)

Pinned source: XTLS/Xray-core v26.11.9, peeled commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

### MASQUE transport: `MasqueConfig.Build`

Exact source: [`infra/conf/transport_method.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go), [`transport/internet/masque/config.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/masque/config.go), and [`infra/conf/transport_internet.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go).

- `MasqueConfig` fields are `host`, `path`, `user`, `pass`, `headers map[string]string`, optional `warp`, and `xmux`. The WARP object contains `privateKey`, `publicKey` and `address []string`.
- WARP is mutually exclusive with nonempty Basic-auth user/pass. Its private key accepts PEM or standard Base64 DER, first as PKCS#8 and then SEC1 ECDSA P-256; the public key is parsed as PKIX SubjectPublicKeyInfo. WARP addresses accept IP literals or prefixes, with at most one IPv4 and one IPv6 address.
- With WARP, an empty host/path selects the MASQUE WARP host/path. Otherwise empty path selects the normal MASQUE default path. Supported path variables are exactly `{target}`, `{ipproto}`, `{?target,ipproto}`, `{?ipproto,target}`, `{&target,ipproto}`, and `{&ipproto,target}`; they are expanded before requiring a leading slash and rejecting any remaining braces.
- A nonempty host must parse as the authority of `https://<host>` without additional path/query/fragment/userinfo. Headers use Go HTTP token/value validation. `Host` and `Capsule-Protocol` are prohibited; `Authorization` is prohibited when Basic auth is configured. A user containing `:` is rejected when Basic auth is enabled.
- `xmux` uses the same Int32Range fields and int64 keepalive field as SplitHTTP. `Int32Range` accepts an integer or range string; empty strings and JSON null decode to zero. A null `hKeepAlivePeriod` likewise becomes zero. Positive `maxConnections.To` and `maxConcurrency.To` conflict. A completely zero-valued xmux defaults to one max connection and reusable seconds 1800–3000; a partially configured object does not receive whole-object defaults.
- The importer validates the source structure and preserves the complete original `xrayMasqueSettings`. It does not instantiate MASQUE, establish CONNECT-IP, or perform WARP operations. Strict unknown-field and explicit-null policies are importer policy where they differ from Go's struct decoder. The current key validator checks DER structure, P-256 OID and private-scalar bounds; it does not establish a private/public key pair relationship or execute cryptographic operations.

### XDrive transport: `XDriveConfig.Build` and S3 validation

Exact sources: [`infra/conf/transport_method.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go), [`transport/internet/xdrive/s3.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/xdrive/s3.go), [`transport/internet/xdrive/params.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/xdrive/params.go), [`infra/conf/transport_internet.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go), and [`infra/conf/xray.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go).

- `XDriveConfig` fields are `remoteFolder`, `service`, `secrets`, `segmentBytes`, `flushIntervalMs`, `pollIntervalMs`, `maxPollIntervalMs`, `sessionTtlSeconds`, `concurrency`, `eagerWindowMs`, `holeTimeoutMs`, `template`, `s3`, and `xmux`. Numeric tuning fields are uint32; `s3` has `endpoint`, `region`, `bucket`, and nullable `pathStyle`.
- Service names are case-sensitive: `local`, `google-drive`, deprecated `Google Drive`, `template`, and `s3`. Google Drive requires exactly three secrets (ClientID, ClientSecret, RefreshToken); the Build path checks cardinality, not nonempty values. Template requires a present `json.RawMessage`; JSON null is present raw data and passes this Build check. The template's operational schema is parsed later during dialing, not in `XDriveConfig.Build`: `transport/internet/xdrive/template.go` requires nonempty put/get/list/delete URLs, a nonempty `list.namesRegex`, a compilable regexp with at least one capture group, then creates HTTP clients. The local service's `newLocalStorage` creates `remoteFolder` with `os.MkdirAll` only when the storage is initialized. Neither template parsing nor local filesystem creation is importer behavior. S3 requires an S3 object and calls `ValidateS3Config`.
- `ValidateS3Config` requires an HTTP(S) endpoint with a host and no userinfo, query (including a bare `?`), nonempty fragment or opaque URL. Region is an HTTP header value without slash, comma, space or tab; empty region defaults to `us-east-1`. Bucket names must be nonempty, contain no path separator, empty/dot/dot-dot path components or backslash. Virtual-hosted addressing (`pathStyle: false`) additionally requires a DNS endpoint and a lowercase DNS-compatible bucket (no consecutive dots or leading/trailing dot). `remoteFolder` is a nonempty relative key prefix with no empty, dot or dot-dot components; one trailing slash is allowed. Secrets contain two or three header-safe strings, the first two nonempty; AccessKeyID additionally excludes slash, comma, space and tab.
- The tuning fields use zero as default. Segment size defaults to 512 KiB and is capped at 16 MiB; flush interval 20 ms; poll interval 50 ms; max poll interval 500 ms and is raised to at least the poll interval; eager window 2 s; hole timeout 30 s; session TTL 300 s; concurrency defaults to 8 and is capped at 256. Storage-specific Drive slot defaults may override concurrency/flush/max-poll defaults later. The importer validates uint32 decoding widths but does not apply or materialize runtime tuning defaults.
- XDrive xmux uses the same range/int64 schema and mutual exclusion as SplitHTTP/MASQUE. If the whole object is zero, max connections defaults to one, or four for Google Drive over non-H3; reusable seconds defaults to 1800–3000. Google Drive over H3 uses one connection. These are Build defaults, not generic ProxyNode normalization.
- `StreamConfig.Build` sets the internal XDrive H3 flag only for TLS ALPN exactly `["h3"]`. For Google Drive over H3, every configured UDP FinalMask must be `noise`; any XDrive over H3 rejects QUIC congestion `brutal` and `force-brutal`. Existing XR-2 stream-level validation covers these rules and XR-5.6 audits their interactions with nested downloadSettings.
- `validateXDrive` requires VLESS, non-`none` encryption, empty Flow and zero TestPre. The outbound mux-enabled prerequisite, mux concurrency restrictions and `xudpProxyUDP443` rule are intentionally XR-6, not XR-5. No provider, S3 bucket, Google Drive API, local folder or template endpoint is accessed during import.

### XR-5.4–XR-5.5 implementation disposition

The importer now validates the above MASQUE and XDrive Build-facing schema and preserves the complete source objects under `xrayMasqueSettings` and `xrayXdriveSettings`. It does not instantiate transports, contact providers/storage, parse/execute XDrive templates, create local directories, activate xmux, or perform cryptographic operations. Strict unknown-field handling and some null-value behavior are deliberately fail-closed importer policy; source-native acceptance remains reserved for XR-7. The code and synthetic regression fixtures are committed, and maintainer-local Rust verification passed (2026-12-25).


## Xray v26.11.9 XR-5 final verification and closure (2026-12-25)

The complete XR-5.1–XR-5.7 implementation and source/call-site audit is maintainer-verified. The maintainer reports the Xray-only structured suite passed (111 tests), the structured all-features suite passed (239 tests), the full workspace all-target/all-feature suite passed, `cargo fmt --all -- --check` passed, and workspace Clippy with `-D warnings` passed. The final Clippy follow-ups are `190fcd7e8153b8a53e9472d47c48fa31c13654bf` (MASQUE/XDrive validator style) and `bc26cc534b9fbf4a7b853c2a3563adc3873a7d29` (remaining URL character split). XR-5 is closed for Rust importer validation only. It does not imply runtime adapter support, provider access, transport activation or native Xray executable acceptance; outbound mux/socket/dialer graph work remains XR-6 and native validation remains XR-7.

## Xray v26.11.9 XR-6.1–XR-6.4 source differential (2026-12-25; maintainer-verified)

Pinned tag/commit: XTLS/Xray-core `v26.11.9`, `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

### Socket options — `infra/conf/transport_sockopt.go`

- The JSON `SocketConfig` struct includes mark (int32), TCP Fast Open (interface{}), tproxy, acceptProxyProtocol, domainStrategy, dialerProxy, TCP keepalive/congestion/window/MSS/user-timeout fields (int32/string), penetrate, v6only, interface, tcpMptcp, customSockopt entries, addressPortStrategy, happyEyeballs and trustedXForwardedFor.
- TCP Fast Open accepts bool or JSON number (Go decodes the latter as float64); true maps to 256, false to -1, numeric values are upper-clamped at MaxInt32 before int32 conversion. The importer accepts finite numbers whose truncation toward zero is at least MinInt32 (the source clamps the upper side to MaxInt32) and preserves the original number rather than materializing the converted value.
- Unknown tproxy strings map to Off; therefore importer validation intentionally checks string type but does not impose an enum that the upstream builder does not enforce.
- Domain strategy and address/port strategy are case-insensitive exact enum switches. HappyEyeballs defaults are prioritizeIPv6=false, interleave=1, tryDelayMs=0 and maxConcurrentTry=4; fields are bool, uint32 and uint64. customSockopt fields are all strings; Build copies them without parsing level/opt/value into numbers.
- `acceptProxyProtocol` is part of the JSON struct and Build copies it, so it remains accepted by the importer even though its practical semantics are listener-side. `receive_original_dest_address` exists in the protobuf but is not a field of this JSON config struct and is not accepted.
- The same JSON `SocketConfig` is also embedded as TLS `echSockopt`; `TLSConfig.Build()` invokes `ECHSocketSettings.Build()`, so the importer applies the same closed schema there. The importer adds a closed top-level allowlist and stricter explicit-null/unknown-field policy; it preserves the complete source object and never applies socket operations. The existing recursive StreamConfig path validates sockopt in XHTTP downloadSettings too.

### Outbound mux and XDrive — `infra/conf/xray.go`, `app/proxyman/outbound/handler.go`

- `MuxConfig.Build()` defaults empty `xudpProxyUDP443` to `reject`, accepts only the case-sensitive values `reject`, `allow`, and `skip`, and copies signed int16 concurrency fields into the runtime int32 config. `OutboundDetourConfig.Build()` invokes this builder whenever the mux pointer is non-nil, including when `enabled` is false.
- Runtime handler behavior is separate from importer admission: with mux enabled, TCP concurrency below/equal 128 is normalized to 128; negative TCP concurrency disables mux. Negative XUDP concurrency disables XUDP, zero leaves XUDP absent, and positive values create an XUDP manager. UDP/443 policy is then used by dispatch. The importer preserves source input and does not materialize these runtime changes.
- `validateXDrive()` requires outbound VLESS with non-`none` encryption, empty Flow and zero TestPre. For ordinary accounts it also requires mux enabled, nonnegative TCP/XUDP concurrency and a policy other than `skip`. A VLESS Reverse account bypasses the mux prerequisite because Reverse opens its own mux. The importer checks flattened and vnext-user TestPre locations and preserves this Reverse exception.
- Nested XHTTP downloadSettings are only recursively passed through `StreamConfig.Build()`; the outbound-only `validateXDrive()` call occurs in `OutboundDetourConfig.Build()`, not for nested downloadSettings. Therefore nested XDrive does not inherit the top-level outbound mux prerequisite.

### dialerProxy graph — `transport/internet/dialer.go`, `transport/internet/tls/ech.go`, `app/proxyman/outbound/outbound.go`

- A nonempty `SocketConfig.DialerProxy` is resolved at dial time by `outbound.Manager.GetHandler(tag)`. Missing manager/handler returns a dial error. The `redirect()` helper appends an outbound context entry tagged with the selected target and dispatches that handler, so valid chains can contain multiple hops.
- `Manager.AddHandler()` rejects duplicate nonempty tags with an existing-tag error. Empty tags are stored in the untagged-handler slice and are not duplicate map keys.
- The pinned dialer path does not statically reject recursive dialerProxy cycles; recursive chains can dispatch repeatedly. The importer therefore rejects cycles as an explicit fail-closed safety policy, not as a claim about a native Xray schema error.
- DNS-backed TLS ECH (`security: tls` and `echConfigList` containing `://`) uses `echSockopt` through `transport/internet/tls/ech.go` and `internet.DialSystem`, so that `dialerProxy` participates in the same graph. Static/base64 ECH config does not use `echSockopt` for dialing and is not treated as an active graph edge. The importer resolves only outbound tags in the current Xray profile, including forward references and effective recursively nested XHTTP downloadSettings after SplitHTTP Extra replacement. It does not start handlers, dial, or execute the graph. `sendThrough`, `targetStrategy` and removed `proxySettings` remain XR-6.5.

Implementation is committed through `8ddbea9`, `865bdfc`, `b49c720`, `dca2fd0`, `2d3f7a7`, `7b21251`, `1f1950f`, `516b0e8`, `b047ff1`, `67b48ef`, `5582719`, `053be4c`, `3ab0944`, `2d0c7ac`, `b859c04`, `d37fa2c`, `5ceeb71`, `ed866d4`, `7dfbdda`, `39ac5e9`, `66bb90b`, `903c626`, `107e607`, and `647f136`. Maintainer confirmed the latest Xray-only, structured all-features, full workspace, formatting and warning-denied Clippy checks passed after the final regression corrections. This closes XR-6.1–XR-6.4 importer verification. XR-6.5–XR-6.7 implementation and source audits are complete, pending maintainer-local verification; native XR-7 acceptance remains open.


## Xray v26.11.9 XR-6.5 source differential and implementation checkpoint (2026-12-25; local verification pending)

Pinned source: XTLS/Xray-core commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

### `OutboundDetourConfig` envelope — `infra/conf/xray.go`

- `protocol` and `tag` are strings; `sendThrough` is `*string`; `settings` is `*json.RawMessage`; `streamSettings` is `*StreamConfig`; `proxySettings` is `*json.RawMessage`; `mux` is `*MuxConfig`; and `targetStrategy` is a string.
- `OutboundDetourConfig.Build()` rejects non-nil `proxySettings` as removed, naming `streamSettings.sockopt.dialerProxy` as the replacement.
- Top-level `targetStrategy` is case-insensitive and uses the same values as `SocketConfig.domainStrategy`: empty/`asis`, `useip`, `useipv4`, `useipv6`, `useipv4v6`, `useipv6v4`, `forceip`, `forceipv4`, `forceipv6`, `forceipv4v6`, `forceipv6v4`.
- `sendThrough` is parsed by `ParseSendThough`: the first slash-delimited component becomes the address and the second component becomes `ViaCidr`; the CIDR suffix itself is not validated in this builder. Without a slash, IP addresses and the exact domain tokens `origin` and `srcip` are accepted; other domain names are rejected.
- `mux` is built at the outbound envelope level; its schema and enum parity are already covered by XR-6.2. Null pointer values for `streamSettings` and `mux` decode as absent; importer strict-null policy is applied only where documented.

### Freedom strategy migration — `infra/conf/xray.go` and `infra/conf/freedom.go`

- The top-level outbound `targetStrategy` is converted into `SenderConfig.TargetStrategy` before protocol settings are built.
- For a Freedom config, a non-AS_IS top-level outbound target strategy is migrated into `streamSettings.sockopt.domainStrategy` and the sender target strategy is reset to AS_IS.
- If the top-level strategy is AS_IS, the builder falls back to the built `freedom.Config.DomainStrategy`. `FreedomConfig.Build()` computes that value from `settings.targetStrategy` when nonempty, otherwise `settings.domainStrategy`; an explicit settings-level `targetStrategy: "asis"` therefore suppresses a non-AS_IS `domainStrategy`. A selected non-AS_IS fallback is migrated to the same socket field.
- The selected migration value overwrites an existing `streamSettings.sockopt.domainStrategy`; the top-level outbound strategy wins when both it and `FreedomConfig.domainStrategy` are non-AS_IS.
- `FreedomConfig.targetStrategy` is consumed by `FreedomConfig.Build()` to populate the built Freedom config's domain strategy, which is exactly the fallback consulted by `OutboundDetourConfig.Build()` when the top-level outbound strategy is AS_IS.
- The importer validates these strategy values and tests the source precedence, but direct/freedom remain unsupported special-purpose outbounds and are not materialized as ProxyNodes.

### Importer checkpoint

The per-outbound parser validates the common outbound envelope and skips malformed entries individually; the separate profile graph pass validates outbound tag types and namespace behavior before flattening. The parser rejects removed `proxySettings` and preserves `sendThrough` and `targetStrategy` as inert source-specific node options. It does not resolve interfaces, execute CIDR routing, apply domain strategies, create sockets, instantiate handlers, or archive the complete source profile. Unsupported special-purpose outbounds remain skipped.

Implementation/test commits: `9ef2411a059e0f6530e1aa0f7b266a05e79d593b`, `97ba2ae4c241478fd0af8cd15f8be87e1d050761`, `19c14f42ebbacda684efffb80448a68ebce7e63f`, `c32cfad3440dbdc25afd227a683ce02f2ba295ba`, `c7b212326734970980180fce40c40f58dc9d2527`, `855239e0e3e3c124d859a4e0efb341b9867e7d82`, `d1e0a16dc804e2704112e4537059555ce227b6f7`, `aeca22d0a55f028221e4976b371c79b25e548999`, `d7438d795e4a4d6b8b31d1f03d2b16df15531680`, `0a86b3788874b8d6ebf85f4966534c579b343d8b`, `7a0b310bec30e812ec4ae0f0648a54f48206cc59`, `278cacf37c2d1f18ba17f2f28c5452a767c0e49a`, `8e08990344ad6de73190653f868fc71eb29c98f1`, `0d7df150ba4752f83a64e15a2ccae6813a381c59`, `02fd36ba9be65feeaa3f732a64063a9f8e86f04f`, `211ea8d3bd2c82ae0adc913abd1060b78fd8db1a`, `7d4e26eccc12cdd71c35004d030ea3c860953897`, `88dd402f12664026f6dd7cf0725f3e49c1c19c81`, `0cd7e8fe3785f10080133016dbab204b463345eb`, `44520238799de5709186c0f25b76689d2ad815bf`, `474d1397306af2327844d00e83a4f57cded757dd`, `74e071a737a891dbc95a3b50acf91e9c1a8b8444`, `4ca48ea5aa9c47adbff35779d2d9fb24e3b0f890`, `dd0b82498a507697e58cfcfaa0711f79083e87b7`, `b3ce9107af91c919fca445b688cfa8274081a9f5`, `3d464c8a45b7c951c35f2ec67a477c2e2ddd956a`, `44534f203c58b3ac37d3a5fc561b2a059f05d6d1`, `2be6f5e691c37f0fb42710670461763e18654495`, `4b626b9814c84b020ee9b80a48ff238b5cd42712`, `a4200c029173175635c0c23e75bf4cd360421267`, `b666c69627dd2aaa4569505936431d3f43dd5dd1`. Source-specific skip diagnostics distinguish removed `proxySettings`, Freedom/direct, Xray WireGuard, Xray MASQUE and Xray DNS from similarly named sing-box types. Maintainer-local focused Xray tests, formatting, full workspace tests and warning-denied Clippy are pending.


## Xray v26.11.9 XR-6.6 call-site and recursion audit (2026-12-25; local verification pending)

### Validator call sites

- `parse_xray` validates the common outbound envelope before protocol projection. The same envelope validator is reached for standalone objects and each profile outbound during the existing projection loop.
- `parse_xray_stream_settings_inner` validates top-level `streamSettings.sockopt` and recursively selected XHTTP/SplitHTTP `downloadSettings` sockopt values. TLS validation routes `echSockopt` through the same `valid_xray_sockopt` schema; graph edges are collected only when stream security is `tls` and the ECH config is DNS-backed.
- `valid_xray_mux` is called once through the common outbound envelope validator. XDrive VLESS prerequisite checks consume its already-validated values; they do not repeat mux schema validation.
- `valid_xray_domain_strategy` is shared by top-level outbound `targetStrategy`, Freedom settings and `sockopt.domainStrategy`.

### Profile graph extraction

The profile graph pass runs before outbound flattening but only extracts dependency edges. It shares the parser's stream-settings envelope/transport normalization, active TLS-config validator and socket schema before reading `dialerProxy`; malformed socket objects and malformed stream/TLS containers are ignored by graph extraction and remain per-outbound parser failures. A well-typed nonempty reference still must resolve against a nonempty outbound tag, and duplicate tags/cycles remain graph-level failures.

XHTTP/SplitHTTP `method`/`network` precedence and `xhttpSettings`/`splithttpSettings` selection follow the parser's effective source path. An object-valued `extra` replaces outer settings for graph purposes; `extra: null` behaves as absent and leaves outer `downloadSettings` effective. Nested recursion is bounded; over-depth structures are left for the nested StreamConfig parser to reject locally.

### Preservation and diagnostics

`xraySockopt`, `xrayLegacyMux`, `xraySendThrough`, `xrayTargetStrategy`, `xrayXhttpSettings` and `xrayTlsSettings` remain source-specific data. This importer does not bind interfaces, create sockets, apply target/domain strategies, instantiate handlers, activate mux or execute dialer chains. Skip diagnostics use static descriptions and do not interpolate credentials or source values. No complete source-profile archival is claimed.

Additional XR-6.6/XR-6.7 implementation/test commits: `0a86b3788874b8d6ebf85f4966534c579b343d8b`, `7a0b310bec30e812ec4ae0f0648a54f48206cc59`, `278cacf37c2d1f18ba17f2f28c5452a767c0e49a`, `8e08990344ad6de73190653f868fc71eb29c98f1`, `0d7df150ba4752f83a64e15a2ccae6813a381c59`, `02fd36ba9be65feeaa3f732a64063a9f8e86f04f`, `211ea8d3bd2c82ae0adc913abd1060b78fd8db1a`, `7d4e26eccc12cdd71c35004d030ea3c860953897`, `88dd402f12664026f6dd7cf0725f3e49c1c19c81`. Maintainer-local verification is pending.


## Xray v26.11.9 XR-6.7 final source differential (2026-12-25; maintainer verification pending)

Pinned revision: `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

- `infra/conf/loader.go`: `JSONConfigLoader.LoadWithID` lowercases the protocol ID before registry lookup.
- `infra/conf/xray.go`: `OutboundDetourConfig.Build()` processes top-level `targetStrategy`, parses `sendThrough`, builds stream settings and mux, defaults absent settings to `{}`, builds the protocol config, then applies XDrive and transport-security validation. Non-nil `proxySettings` is rejected with a migration message to `streamSettings.sockopt.dialerProxy`.
- `infra/conf/freedom.go`: `FreedomConfig.Build()` selects `TargetStrategy` when nonempty and otherwise `DomainStrategy`, then applies the same case-insensitive strategy enum. `OutboundDetourConfig.Build()` prefers the top-level sender target strategy; if AS_IS, it falls back to the built Freedom config strategy. A selected non-AS_IS value is written into `sockopt.domainStrategy`, replacing any existing value.
- `infra/conf/transport_sockopt.go`: `SocketConfig.Build()` uses the same strategy enum and builds the typed socket config.
- `app/proxyman/outbound/outbound.go`: `AddHandler` rejects duplicate nonempty tags and stores empty tags separately as untagged handlers. `GetHandler` is an exact map lookup.
- `transport/internet/dialer.go`: `DialSystem` uses `GetHandler` for nonempty `dialerProxy` and errors if the manager or handler is absent.
- `app/proxyman/outbound/handler.go`: `SetOutboundGateway` applies `sendThrough` only when `sockopt.dialerProxy` is empty. CIDR values use `ViaCidr`; `origin` and `srcip` derive gateway addresses from inbound context.

The importer preserves `sendThrough`, `targetStrategy`, mux and sockopt source data but does not instantiate handlers or apply these runtime effects. The tag graph is validation-only, not a linked dependency model; each `dialerProxy` string remains inside the preserved `xraySockopt` source option. Its profile graph pass resolves outbound-only exact tags, rejects duplicate nonempty tags, missing references and cycles; cycle rejection is stricter than native Xray's lack of a static cycle check. Missing-handler rejection is also earlier than Xray's dial-time failure.

Intentional compatibility boundaries: unknown fields and explicit nulls are stricter than Xray's default Go JSON decoding; `proxySettings` is rejected even when null; malformed entries are skipped individually; unsupported special-purpose outbounds are not turned into ProxyNodes; complete profile archival is not implemented. Maintainer-local verification remains pending.




Importer null handling: null `streamSettings` is treated as absent for generic and MASQUE parsing; Hysteria projection still requires a transport object for its auth/transport mapping. Null `mux` is treated as absent. Explicit null for `tag`, `sendThrough`, `targetStrategy` and `proxySettings` remains rejected under the stricter importer policy.

## Xray v26.11.9 XR-7 native validation findings (2026-12-27)

Pinned source checked: XTLS/Xray-core `v26.11.9`, commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`. Exact binary provenance, commands, SHA-256, and the complete 39-fixture ledger are in [`XRAY_NATIVE_VALIDATION.md`](XRAY_NATIVE_VALIDATION.md).

### VLESS encryption parsing and panic

Sources: [`infra/conf/vless.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/vless.go) lines 339–373 and [`proxy/vless/encryption/common.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vless/encryption/common.go) `ParsePadding` lines 223–256.

- The builder splits `account.Encryption` on `.`, requires at least four segments, checks mode `native`/`xorpub`/`random`, checks `1rtt`/`0rtt`, and loops over suffix segments from index 3. Segments shorter than 20 characters are counted as padding; other segments are base64 raw-URL decoded and must produce 32 or 1184 bytes.
- After that loop it slices `account.Encryption[27+len(s[2]):]`. If padding was counted, it slices `account.Padding = suffix[:padding-1]` and remainder `account.Encryption = suffix[padding:]`. A padding-only/short suffix leaves `padding` greater than the remaining suffix length and panics with a Go slice-bounds error (`slice bounds out of range [10:9]` at `infra/conf/vless.go:370` in the native fixture `negative-vless-short-padding-panics`, exit 2).
- Valid padded-then-key forms such as `mlkem768x25519plus.native.1rtt.100-111-1111.<key>` and `...100-111-1111.75-0-111.<key>`, key-only forms, and two-key forms were accepted by the native validator (`exit 0`). Malformed padding or invalid key material was rejected (`exit 23`).
- The importer now mirrors this suffix slicing using `valid_xray_vless_encryption_padding`/`valid_xray_vless_encryption_key`, validates padding syntax and bounds against `ParsePadding`, checks keys as 32/1184 bytes while tolerating CR/LF per Go base64, and rejects padding-only/short/malformed shapes safely instead of admitting them. Regression test: `xr7_vless_encryption_native_parity_tests::vless_encryption_padding_and_key_order_match_pinned_native_parser`. Code commit `3e7d32e2`.

### Native differential classifications

- Native `xray run -test` ignores unknown Go struct fields, accepts explicit nulls for string/pointer fields (including `proxySettings: null`), accepts unselected TLS settings objects, accepts differing REALITY `password`/`publicKey` with password precedence, and defers missing `dialerProxy` resolution to dial time with no static cycle check. The importer's corresponding stricter rejections are documented policies/safety rules rather than native schema claims.
- Native build compiles Lua noise scripts with `xlua.Compile`; `negative-finalmask-invalid-lua` exits 23 while the schema-admitted importer preserves the script path/text and accepts the node because it does not embed a Lua VM. This is an explicit native-only validation boundary.
- Native `positive-core` printed non-fatal deprecation warnings for gRPC, WebSocket, VMess, Trojan without Flow, and Shadowsocks without FS, then `Configuration OK.`; acceptance is not a recommendation of those deprecated features.
- In all-features Rust builds, singleton sing-box root validation must not convert malformed Xray outbound entries into profile-wide errors; entries dispatching to Xray (string `protocol`, no string `type`) now receive per-outbound Xray envelope validation/diagnostics while sing-box typed root validation remains intact. Code commit `3e7d32e2`.

## Xray v26.11.9 XR-8 final source-to-parser coverage audit (2026-12-27)

Pinned upstream: XTLS/Xray-core `v26.11.9`, peeled commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`. The consolidated importer coverage disposition is in [`XRAY_COVERAGE_AUDIT.md`](XRAY_COVERAGE_AUDIT.md).

### Registry reconciliation

- `infra/conf/xray.go` `outboundConfigLoader` registers `block`, `blackhole`, `loopback`, `direct`, `freedom`, `http`, `shadowsocks`, `socks`, `vless`, `vmess`, `trojan`, `hysteria`, `masque`, `dns`, and `wireguard`. The importer projects exactly VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, Hysteria v2 and MASQUE; it skips the seven special-purpose IDs. `hysteria2` is not a pinned outbound ID.
- `infra/conf/transport_internet.go` `StreamConfig` declares the exact stream JSON envelope and `TransportProtocol.Build` aliases: RAW/TCP, XHTTP/SplitHTTP, mKCP, gRPC, WebSocket, HTTPUpgrade, Hysteria, MASQUE and XDrive. HTTP/H2/H3/QUIC are removed; unknown names reject. There is no `httpSettings` member in the pinned `StreamConfig`.
- `infra/conf/transport_method.go` nested transport structs/builders, `infra/conf/transport_security.go` TLS/REALITY, `infra/conf/transport_sockopt.go` `SocketConfig`, and `infra/conf/transport_finalmask.go` TCP/UDP mask registries were compared with the current Rust validators and call sites.
- FinalMask registration is TCP: `filter`, `header-custom`, `fragment`, `sudoku`, `xmc`; UDP: `filter`, `header-custom`, `mkcp-legacy`, `noise`, `salamander`, `sudoku`, `xdns`, `xicmp`, `realm`, `udphop`. All 12 unique types are present in the direction-aware validator, with `quicParams` validated separately.

### Scope and acceptance boundary

No missing declared field was identified within the constrained accepted outbound/stream/TLS/REALITY/FinalMask/socket/envelope schemas. Explicit rejections, source-specific retained objects, native-only checks, and environment-dependent checks are classified in `XRAY_COVERAGE_AUDIT.md`. This is not a claim that all native Xray-valid profiles are accepted: unknown-field/null policies are intentionally stricter, invalid Lua compilation remains native-only, and the node model does not represent inbounds, full profile sections, multi-server/user graphs or WireGuard tunnel/peer semantics.

The exact binary provenance and 39-fixture native matrix are in [`XRAY_NATIVE_VALIDATION.md`](XRAY_NATIVE_VALIDATION.md). Agent-run Rust verification is recorded for code commit `3e7d32e2`; maintainer-local confirmation of XR-6.5–XR-6.7 and the latest batch remains pending.