# Importer protocol and field coverage matrix

**Status:** Preliminary evidence matrix — review required  
**Evidence date:** 2026-12-27  
**Companion plan:** [IMPORTER_COVERAGE_PLAN.md](IMPORTER_COVERAGE_PLAN.md)  
**Purpose:** Separate source-runtime capabilities, importer parser behavior, normalized-model preservation, and destination-core compatibility. This is not a blanket compatibility promise.

**Three-core gate (reconciled 2026-12-27):** Xray v26.11.9 importer/native acceptance and maintainer Rust verification are closed. Mihomo v1.19.34 is under a fresh batch-by-batch source/code/documentation audit; prior M1–M16 status claims are provisional until checked against the actual validators, call sites, fixtures and pinned upstream. M17 native validation remains pending. sing-box stable v1.14.11 native SB-7 is closed; prerelease beta.5 SB-7.1–SB-7.4 passes are reported while SB-7.5–SB-7.8 remain pending. Detailed sing-box records also leave SB-5.5–SB-5.7 maintainer Rust verification open. See the per-core audit/validation documents linked below.

## Current three-core acceptance snapshot (2026-12-27)

| Core | Importer coverage state | Native validation state | Outstanding items |
|---|---|---|---|
| Xray v26.11.9 | XR-0–XR-8 source/field audit complete within the constrained outbound-to-`ProxyNode` projection; maintainer Rust checks passed. | 39-fixture native differential recorded; XR-8 reconciliation complete. | No remaining Xray importer acceptance gate. Runtime adapter activation remains outside this repository. |
| Mihomo v1.19.34 | Current source and coverage docs are being audited batch by batch; prior M1–M16 completion claims are not accepted without rechecking implementation and upstream. | M17 exact-binary positive/negative run remains pending in `MIHOMO_NATIVE_VALIDATION.md`. | Reconcile each batch, then maintainer Rust verification and expanded exact v1.19.34 native matrix. |
| sing-box v1.14.11 stable | SB-1–SB-4 and SB-6 verified; SB-5.1–SB-5.4 verified. SB-5.5–SB-5.7 implementation exists but local verification remains pending in detailed records. | Stable SB-7.1–SB-7.8 closed; see `SING_BOX_STABLE_1_14_11_CLOSURE.md`. | SB-5.5–SB-5.7 maintainer Rust verification. |
| sing-box v1.15.0-beta.5 prerelease | Separate beta schema track; keep prerelease-only fields gated. Same SB-5.5–SB-5.7 verification gap applies. | Beta.5 SB-7.1–SB-7.4 passes are reported; SB-7.5–SB-7.8 are not recorded as complete. | Exact beta binary provenance and full SB-7 fixture matrix before claiming beta native parity. |

The overall matrix remains preliminary: this snapshot closes no mobile/VPN importer work and does not establish Proxyctl runtime adapter compatibility. Historical phase notes below may retain their original dated state; use this snapshot and the linked acceptance ledgers for current gate status.

## 1. Version and evidence baseline

| Source/runtime | Version baseline | Evidence and scope | Confidence / caveat |
|---|---|---|---|
| sing-box | **1.14.11 stable** (2026-12-23) | [Official changelog](https://sing-box.sagernet.org/changelog/), [outbound types](https://sing-box.sagernet.org/configuration/outbound/), [endpoint types](https://sing-box.sagernet.org/configuration/endpoint/) | Official stable docs. No official LTS designation established; call it latest stable, not LTS. |
| sing-box prerelease | 1.15.0-beta.5 observed 2026-12-23 | [GitHub releases](https://github.com/SagerNet/sing-box/releases) | Keep beta/alpha capabilities in a separate prerelease column; never count them as 1.14.11 stable. |
| Xray-core | **v26.11.9** (2026-11-09) | [Official releases](https://github.com/XTLS/Xray-core/releases), [outbound protocols](https://xtls.github.io/en/config/outbounds/), [transport matrix](https://xtls.github.io/en/config/transport.html) | Official docs list protocols and transport combinations; verify exact version behavior with its native validator. |
| Mihomo | **v1.19.34** Proxyctl-managed; **v1.19.29** v2rayN-bundled comparison | [Official docs](https://wiki.metacubex.one/en/config/proxies/); local differential validation already recorded in [FORMAT_STATUS.md](FORMAT_STATUS.md) | Two locally checked versions; not proof for every release or every field. |
| Concord | **v0.1.0+3** | [Upstream repository](https://github.com/concord-net/concord); see Proxyctl [CORE_EXPANSION_PLAN.md](https://github.com/hosmaznazfar/proxyctl/blob/main/docs/CORE_EXPANSION_PLAN.md) | Upstream type inventory is candidate-only; field support and native validation are separate. |
| v2rayN | **8.0.2 local application binary** | Local URL-scheme inventory recorded in [FORMAT_STATUS.md](FORMAT_STATUS.md) | Scheme presence is not proof of GUI import behavior or Xray schema support. |
| Throne | **1.4.5 local application binary** | Local URL-scheme inventory recorded in [FORMAT_STATUS.md](FORMAT_STATUS.md) | Same limitation: scheme inventory only. |
| Mobile exporters | Version/generation-specific | [FORMAT_STATUS.md](FORMAT_STATUS.md) and [MOBILE_FORMAT_RESEARCH.md](MOBILE_FORMAT_RESEARCH.md) | Every proprietary format must be tracked by exact generation, lock state, licensing, and authorized fixture. |

### Important sing-box distinctions

- sing-box 1.14.11 is the latest official stable 1.14 release observed on 2026-12-23. Its release notes are maintenance/fix focused; broad features such as OpenVPN client/server, OpenConnect client, and Snell arrived in 1.14.0.
- OpenVPN and OpenConnect are **endpoints**, not ordinary proxy outbounds. WireGuard is represented as an endpoint in current configuration docs (and also appears in the outbound type list). The current importer parses outbound objects, not arbitrary endpoint graphs.
- OpenConnect and OpenVPN endpoints can involve authentication, DNS pushed by the server, tunnel addresses, routing, and lifecycle state. They must not be flattened into a normal server/port proxy node without a model and consumer capable of representing those semantics.
- MASQUE endpoint support and Tailcat belong to newer prerelease documentation/versions in the audited history; do not mark them as sing-box 1.14.11 stable coverage.
- sing-box's outbound list includes service/selection/internal types such as direct, block, DNS, selector, and urltest. They are not all standalone remote proxy nodes.

## 2. Status vocabulary

| Code | Meaning |
|---|---|
| **D** | Dedicated source parser/schema exists for the listed shape; field-level completeness still needs evidence. |
| **P** | Partial or constrained schema; explicit fields/variants are not all covered. |
| **G** | Generic URL/envelope preservation only; not a dedicated protocol schema. |
| **E** | Recognized source concept but endpoint/profile/chain/overlay semantics are not representable as a standalone `ProxyNode`. |
| **—** | No dedicated parser path currently identified. |
| **?** | Requires further source inspection or native validation before classification. |

A D or P entry does not imply destination-core compatibility. A G entry does not imply protocol-specific settings were understood. A source schema may be supported by its upstream runtime but not by our importer.

## 3. Protocol-level importer matrix — preliminary

The matrix reflects repository source inspection as of 2026-12-27. Xray v26.11.9 has a dedicated exact-tag source-to-parser audit; the other format rows remain preliminary where their own evidence is still open.

| Normalized protocol | Share-link importer | sing-box JSON importer | Xray JSON importer | Mihomo YAML importer | Notes / follow-up |
|---|---:|---:|---:|---:|---|
| VLESS | P | D | D | D | Share-link parsing remains partial. Xray v26.11.9 has dedicated flattened/nested VLESS validation, TLS/REALITY and transport cross-field checks, VLESS encryption/Flow/Reverse/TestPre handling, and source-specific preservation. FinalMask covers every pinned TCP/UDP registration and QUIC parameter schema. See [XRAY_COVERAGE_AUDIT.md](XRAY_COVERAGE_AUDIT.md); importer parsing does not imply Xray adapter support. |
| VMess | D | D | D | D | Dedicated VMess JSON and URI paths; mux, alterId/security, transports and TLS/REALITY need field-level comparison. |
| Trojan | P | D | D | D | Xray v26.11.9 non-empty Trojan `flow` is rejected because its client builder removed Flow; the importer now enforces this. Mihomo v1.19.34 Trojan `ss-opts` fallback schema/cipher registry validation is implemented and maintainer-verified in M8; native Mihomo validation remains unverified. Other TLS/transport/mux extensions remain separately scoped. |
| Shadowsocks | D | D | D | D | Xray now validates the v26.11.9 AEAD cipher aliases and three Shadowsocks 2022 methods before normalization; plugins and downstream adapter semantics remain separate. |
| ShadowsocksR | D | — | — | D | Dedicated SSR URI parser. Mihomo v1.19.34 constructor registry validation is implemented in M11 (stream-only cipher set, exact protocol/obfs names, empty-password semantics, parameter fallback and typed UDP/null preservation); maintainer verification pending. Generic protocol support in another runtime is not inferred. |
| Hysteria v1 / Xray Hysteria v2 transport | P | D | D | D | Xray uses the `hysteria` outbound ID with `version: 2`, address/port, and a separate `network: hysteria` transport. `hysteriaSettings` version/auth/UDP idle timeout/masquerade and TLS requirements are checked; auth becomes the node secret. Xray v1 and a separate `hysteria2` outbound ID are not supported. |
| Hysteria2 | P | D | — | D | Share-link common URI path. sing-box validates obfuscation/BBR, Realm/STUN/port-mapping, QUIC and port-hopping schemas; Realm/hopping remain profile-level where no single concrete server port exists. Xray registers `hysteria` (version 2), not a separate `hysteria2` ID, and the Xray-specific allowlist rejects that alias. |
| TUIC | P | D | — | D | Share-link common URI path; Xray parser explicitly rejects TUIC. |
| AnyTLS | P | D | — | D | Share-link common URI path; Xray parser explicitly rejects AnyTLS. Mihomo v1.19.34 M7 field/constructor audit passed maintainer-reported focused, workspace, formatting and warning-denied Clippy checks; native Mihomo validation remains unverified. |
| SOCKS | P | D | D | D | Share-link common URI path with SOCKS4/4a/5h aliases; authentication modes need source-specific checks. |
| HTTP / HTTPS proxy | P | D | D | D | Share-link common URI path preserves HTTPS/TLS distinction; URL default-port semantics need tests. |
| NaiveProxy | P | D | — | — | Share-link common URI path distinguishes HTTPS vs QUIC; Mihomo 1.19.29/1.19.34 differential checks reject Naive; Xray importer explicitly rejects it. |
| WireGuard | P | E | — | D | Share-link maps selected key/address aliases. sing-box WireGuard is endpoint-oriented in both audited versions; the old outbound name is a removed/error stub, so it must not be converted to a standalone node. Endpoint peer arrays remain profile data. Beta5 adds peer tags/on_demand and parameterized peer references; peer selection requires the non-legacy no-AllowedIPs mode and is not part of stable 1.14.11. Xray's device/peer configuration is explicitly rejected because it cannot be faithfully represented by one `ProxyNode`. |
| Juicity | G | — | — | — | Share-link generic path only. Juicity is not registered as a sing-box outbound in either pinned tag; the structured importer now rejects the importer-only alias rather than treating it as native sing-box JSON. Mihomo checked versions reject it. |
| Snell | G | P | — | D | sing-box 1.14.11 outbound schema is v4/v6; parser now validates version-specific fields, v6 PSK length, network, reuse, v4 HTTP obfs and v6 traffic-shaping mode, and preserves `userkey` as both normalized identity and adapter-consumed option. Maintainer verification pending. |
| ShadowTLS | G | D | — | — | Dedicated sing-box outbound parser now preserves the standalone endpoint, version, password, and nested TLS settings; dial-field/outer-proxy combinations remain outside this parser and require separate evidence. |
| SSH | G | D | — | D | Dedicated sing-box parser preserves user/password or private-key authentication, private-key path/passphrase, host-key pins/algorithms, client version and SSH cipher/MAC/KEX arrays; only documented SSH root fields are accepted. TLS field validation now covers engine, TLS version enums/order, curve preferences, spoof-method, nested ECH, and canonical certificate-public-key SHA256 pins; focused positive/negative regressions committed, maintainer verification pending. |
| Mieru | G | — | — | D | Mihomo requires transport; verify every transport, multiplexing, handshake, and traffic-pattern field. |
| TrustTunnel | G | — | — | D | Mihomo-specific schema exists; do not assume other runtimes support it. |
| MASQUE | G | — | D | D | Xray v26.11.9 has a dedicated `masque` client outbound (`address`, `port`, optional IP-literal `remoteDNS`) and a separately validated MASQUE transport (`host`, `path`, auth/headers, WARP and xmux) with TLS/pairing constraints. Source data is retained; Proxyctl adapter support is not implied. sing-box MASQUE remains endpoint-oriented. |
| ShadowQUIC | G | — | — | D | Mihomo-only in current importer path; field/version-specific native validation required. |
| Sudoku | G | — | — | D | Mihomo-only in current importer path; exact required fields and runtime version must remain explicit. |
| OpenVPN | G | E | — | D | sing-box OpenVPN client is an endpoint, not a normal outbound. Dedicated `.ovpn` importer exists separately. |
| OpenConnect | G | E | — | — | sing-box OpenConnect is an endpoint; Xray importer has no dedicated OpenConnect schema. |
| DNSTT | G | — | — | — | Generic URI preservation only; Mihomo checked versions reject it. |
| VayDNS | G | — | — | — | Generic URI preservation only; Mihomo checked versions reject it. |
| MasterDNS | G | — | — | — | Generic URI preservation only; Mihomo checked versions reject it. |
| PingTunnel | G | — | — | — | Generic URI preservation only; Mihomo checked versions reject it. |
| Chain | G | — | — | — | Requires graph/detour/profile semantics; do not flatten into one proxy node. |

**Interpretation warnings:**

1. The structured sing-box parser's protocol-name mapping is broader than its complete schema support. For example, the common protocol mapper recognizes only a defined subset; nested TLS/transport parsers use strict allowlists; and credentials validation currently rejects several protocols that the mapper or model enum can name.
2. The Xray structured parser admits only the pinned outbound IDs `vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http`, `hysteria`, and `masque`. It rejects `hysteria2`/`hy2`, `socks5`, TUIC, AnyTLS, Naive, WireGuard-as-a-node, Juicity and SSR (not registered). Hysteria v2 is supported under the `hysteria` ID plus its separate Hysteria stream transport. Xray WireGuard remains skipped because it is a device/tunnel/peer configuration, not one proxy node.
3. Mihomo's type-level parser coverage is comparatively broad, but it is not field-complete. The existing `FORMAT_STATUS.md` records native validator checks and version-specific rejections; the next audit must compare every mapped field with the corresponding official schema.
4. Share-link D entries mean the scheme has a protocol-aware parser path; the G entries are explicitly warned by the importer as generic URL-field preservation. Neither establishes that every client's private URI extension is understood.
5. The model's `Protocol` enum being able to name a type is not evidence that any importer parses it.

### Sing-box SB-3 outbound/reference findings (2026-12-24)

- Stable 1.14.11 uses string outbound references at the audited sites; prerelease 1.15.0-beta.5 changes selected fields to OutboundReference values. The importer now keeps these forms version-gated, including dialer detours, selector members/defaults, route final/action targets, DNS transport detours and remote rule-set/GeoIP/Geosite download detours.
- Beta5 parameter objects are accepted only for upstream ParameterizedOutbound endpoints: WireGuard peer selection and Tailscale exit-node selection. WireGuard peer tags and on_demand are beta-only. Peer selection requires all WireGuard peers to use the non-legacy peer mode (no AllowedIPs); the first peer resolves to the endpoint tag and later peers use upstream-derived tags. Missing peers, duplicate peer tags, unsupported parameter targets and derived-tag collisions are rejected.
- The outbound/endpoint dependency graph includes direct outbound detours, group references and endpoint detours, and rejects missing/self/cyclic references. Group duplicate detection and selector defaults use resolved derived tags rather than only the base endpoint tag.
- Hysteria preserves upstream precedence: positive byte-rate fields override Mbps fallbacks; deprecated recv_window_conn/recv_window and disable_mtu_discovery retain their upstream fallback types; QUIC max_concurrent_streams is treated as uint64. Hysteria/Hysteria2 port hopping and Hysteria2 Realm remain profile-level where they do not produce one concrete ProxyNode server port.
- These are importer schema/reference claims only. Maintainer cargo verification is pending for SB-3, and native binary validation remains in SB-7.

### Source-code findings confirmed in this audit (2026-12-27)

The following details are based on the current importer implementation, not inferred from upstream protocol lists:

- **Shared protocol mapper:** the structured importer mapper recognizes VLESS, VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, TUIC, AnyTLS, Naive, WireGuard, Juicity, Snell, SOCKS and HTTP. Naming a protocol in the shared enum or another parser does not make it available in this mapper.
- **sing-box root fields:** the current outbound parser copies non-credential fields into ordered `OptionEntry` values, then explicitly normalizes selected fields such as TLS, transport, Snell, WireGuard, Hysteria and plugin settings. Nested TLS and transport objects use strict key allowlists. This means some unknown root fields may be retained generically, while unknown nested fields can reject the node; neither behavior proves the destination adapter understands the retained value.
- **sing-box TLS:** the parser handles selected TLS fields, uTLS fingerprint, REALITY public key/short ID/server name, and ECH-related keys. The documented client `certificate_sha256` pin list is now accepted as a string or string array and retained opaquely as `tls_certificate_sha256`; focused positive/negative regression is maintainer-verified; focused sing-box tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. This does not establish complete parity with the full 1.14.11 TLS schema. Exact nested keys and value types still require comparison with the versioned schema and fixtures.
- **sing-box transport:** the structured parser has dedicated conversion for selected transport types. It must not be described as a complete transport implementation; unsupported transport kinds and unknown nested fields fail closed. XHTTP extra is a structured value in the shared transport model, but every source-to-model path and consumer must be checked before claiming end-to-end preservation.
- **sing-box protocol admission:** ShadowTLS has a dedicated, deliberately narrow parser path (standalone endpoint, versions 1–3, optional v2/v3 password, and nested TLS); SSH now has a dedicated parser for documented authentication and host-key/algorithm fields; Snell now has a version-gated v4/v6 parser. These parser paths do not imply destination-core support. The maintainer has verified the Snell targeted test, full workspace tests and Clippy after the test assertion correction. Juicity is recognized by the mapper, but its status remains version-sensitive and should not be equated with stable 1.14.11 support.
- **Xray Hysteria distinction:** Xray v26.11.9's `hysteria` outbound is supported only with `version: 2`, address/port, and the separate `network: hysteria` stream transport. `hysteriaSettings` version, optional auth, UDP idle timeout and masquerade fields are validated; auth is stored as the node secret. The separate `hysteria2` protocol spelling is rejected because it is not in the pinned registry.
- **Xray settings shape:** the importer has dedicated allowlists for all eight projected outbound IDs and intentionally constrains conventional `vnext`/`servers` forms to one endpoint (VLESS/VMess exactly one nested user; SOCKS/HTTP at most one). The exact v26.11.9 `StreamConfig` JSON envelope and transport registry are audited: RAW/TCP, WS, mKCP, gRPC, HTTPUpgrade, XHTTP/SplitHTTP, Hysteria, MASQUE and XDrive; removed HTTP/H2/H3/QUIC/XTLS names reject. `method` takes precedence over `network`. `httpSettings` is not a `StreamConfig` field and rejects. XHTTP `Extra`/nested `downloadSettings`, MASQUE/XDrive settings and FinalMask are schema-validated and source-preserved. See `XRAY_COVERAGE_AUDIT.md`.
- **Xray REALITY/TLS:** TLS, REALITY and ECH are checked against the pinned v26.11.9 field types, fingerprint behavior, ALPN constraints, certificate metadata, pin/name-verification strings, ECH inputs, client REALITY keys and transport compatibility. Common fields are normalized; advanced source objects remain namespaced. Certificate/key file IO, X.509 validation, ECH DNS and connections are outside import. XR-7 exact-binary evidence is recorded; XR-8 documents stricter importer policies separately from native rejection.
- **Shared model preservation:** `OptionEntry.value` is a `serde_json::Value`, so it can retain structured objects/arrays and repeated entries in order. The legacy `options` map is only a last-value string index and is lossy by design. `ProxyNode::with_option_entries` preserves the full entries separately; consumers must use `option_entries`, not assume the map is authoritative.
- **Transport model boundary:** the shared `Transport` type has dedicated fields for common transports and an opaque structured `xhttp_extra`, but it is a separate model type. The existence of those fields does not prove that every importer populates them or that Proxyctl persists them.
- **Endpoint/profile boundary:** the normalized `ProxyNode` has one server, one port, one identity and one secret. It cannot faithfully represent arbitrary endpoint graphs, multiple peer sets, tunnel-assigned addresses, pushed DNS/routes, or full profile dependency graphs. Those require a separate profile/endpoint model rather than overloading a proxy node.

These findings refine the wider matrix. The Xray v26.11.9 outbound/stream/TLS/REALITY/FinalMask/socket/envelope source audit is recorded in [XRAY_COVERAGE_AUDIT.md](XRAY_COVERAGE_AUDIT.md); the overall cross-format matrix remains preliminary because other importers and adapter-compatibility tracks are still open.

## 4. Field-level audit — structured formats (rolling; Xray v26.11.9 reconciled 2026-12-27)

This table separates three outcomes:
- **Normalized**: converted into a known shared option/model field.
- **Opaque retained**: source JSON/YAML value survives in `OptionEntry`, but no semantic conversion is guaranteed.
- **Rejected / not represented**: current parser rejects the shape or the shared node model cannot represent its semantics.

| Source / feature | Current importer behavior | Evidence-based assessment | Follow-up |
|---|---|---|---|
| sing-box TLS common fields | Versioned parser validates the supported common TLS envelope and normalizes selected security/SNI/ALPN/insecure values; source-specific fields are retained in namespaced options. | Importer schema coverage is broader than normalized adapter fields; retained values are not automatically runtime-applied. | Continue adapter-consumer preservation/capability checks and keep 1.14.11 vs beta.5 field gates explicit. |
| sing-box TLS advanced fields | Versioned validation covers engine, TLS version/order, cipher-suite and curve enums, certificate/client-certificate/key/path types, fragment/record-fragment semantics, kernel flags, handshake timeout, spoof fields and version-specific certificate pins. Advanced values are retained in namespaced source options rather than universally normalized. | Strict source-schema validation; not proof that Proxyctl applies every advanced setting. | SB-5.5–SB-5.7 maintainer Rust verification remains open; downstream adapter preservation/capability checks remain separate. |
| sing-box uTLS | Only `enabled` and `fingerprint` are accepted; enabled fingerprint is normalized to `fp`. | Partial; unknown uTLS keys reject the TLS object. | Versioned fixture coverage. |
| sing-box REALITY | Only `enabled`, `public_key`, `short_id`, and `server_name` are accepted; enabled values normalize to security/pbk/sid/sni/fp. | Partial; future/new REALITY keys are rejected. | Compare exact 1.14.11 schema and add explicit fixtures for accepted/rejected keys. |
| sing-box ECH | Nested ECH option shape is validated and source data is retained under namespaced TLS options. | Importer validation only; no ECH DNS lookup, handshake or runtime activation. | Keep native/runtime behavior separate and verify downstream retention. |
| sing-box transport | Dedicated parser accepts only WS, gRPC, HTTP/H2 and HTTPUpgrade with narrow allowlists. | Partial normalized support. TCP is implicit; unsupported transport types including XHTTP are rejected. | Add XHTTP only after model/adapter semantics are agreed; fixture each transport and nested option. |
| sing-box Hysteria v1 | Dedicated versioned schema validates protocol credentials, bandwidth precedence/units, port hopping, QUIC windows and relevant constructor constraints; profile-only hopping semantics are kept distinct from a single endpoint. | Dedicated constrained schema; profile-level port-hop behavior is not flattened into one server/port node. | Maintain native differential evidence and keep runtime activation outside the importer. |
| sing-box Hysteria2 | Dedicated versioned schema validates auth, obfuscation/Gecko packet-size bounds, BBR and QUIC/window options, port hopping and Realm-related fields; settings that describe multiple ports/Realm remain profile-level when they cannot form one endpoint. | Strict importer validation with explicit node-versus-profile boundary. | Keep native binary checks version-specific; do not claim runtime support from parser acceptance. |
| sing-box WireGuard outbound | The current 1.14.11/1.15.0-beta.5 configuration model is endpoint-oriented; the old outbound form is removed/error-stubbed. Endpoint objects and peer sets are archived as profile-level data and are not flattened into a `ProxyNode`. | Correctly classified as endpoint/profile data, not a standalone proxy outbound. | A future tunnel/endpoint consumer requires a dedicated model and runtime lifecycle; do not revive the removed outbound projection. |
| sing-box Shadowsocks plugin | Plugin and plugin_opts are combined into one string option; non-string plugin options reject. | Partial opaque string representation; runtime plugin support itself is restricted (upstream documents obfs-local and v2ray-plugin). | Parse plugin option grammar only if needed; retain unknown plugin strings but report unsupported runtime plugins at adapter layer. |
| Xray stream transport | Exact v26.11.9 `StreamConfig` JSON envelope and transport registry are implemented: RAW/TCP, WS, mKCP, gRPC, HTTPUpgrade, XHTTP/SplitHTTP, Hysteria, MASQUE and XDrive; removed HTTP/H2/H3/QUIC/XTLS names reject. Selected settings, aliases, method precedence, security/pairing constraints, recursive downloadSettings and nested source schemas are validated. `httpSettings` is not a pinned StreamConfig field and rejects. | Parser validation and source-specific preservation; no transport is instantiated and adapter support is separate. | XR-0–XR-8 source/call-site audit, maintainer Rust verification and native 39-fixture matrix are complete; see `XRAY_COVERAGE_AUDIT.md` and `XRAY_NATIVE_VALIDATION.md`. |
| Xray `streamSettings.sockopt` | The complete declared v26.11.9 `SocketConfig` JSON field allowlist is type/range/enum checked and preserved as `xraySockopt`, including top-level, TLS ECH and nested XHTTP downloadSettings call sites. `tproxy` intentionally follows the builder's unknown-string-to-Off behavior. | Source-specific retention; values are inert. No socket, interface, mark, route or custom option is applied. | Source differential and call-site audit recorded; native environment/kernel effects and adapter support remain separate. |
| Xray Hysteria v2 | Requires outbound `version: 2`, address/port and selected `network: hysteria`; validates separate Hysteria transport version, auth, UDP idle timeout, masquerade and TLS requirements. Auth becomes the node secret; mux/envelope metadata is source-specific. | Dedicated constrained schema; Xray v1 and a separate `hysteria2` protocol ID are rejected. | XR-7 native positive/negative fixtures are recorded; no runtime transport activation or adapter support is implied. |
| Xray XHTTP | Validates the pinned SplitHTTP/XHTTP settings allowlist, exact scalar/range types, `Extra` replacement/precedence, builder constraints, xmux/h2Params, and recursively nested `downloadSettings` StreamConfig. Full source object is retained as `xrayXhttpSettings`; normalized host/path/mode remain separate. | Schema-validated, source-specific preservation; no XHTTP runtime behavior is activated by importer parsing. | XR-5.1–XR-5.7 maintainer-verified; XR-7 native evidence and XR-8 reconciliation are recorded. |
| Xray FinalMask | Validates all pinned TCP (5) and UDP (10) registry entries, all 12 unique direction-aware mask settings schemas, envelope and `quicParams` fields/enums/ranges/bandwidth semantics; preserves the complete `finalmask` object. | Structural/selected Build validation only. Lua compilation and external GeoIP/GeoSite asset lookup remain native/environment-dependent; no mask is executed. | XR-4 maintainer-verified; 39-fixture XR-7 matrix includes positive FinalMask and Lua cases. |
| Xray TLS / REALITY | Validates the pinned TLS/REALITY Build-facing field/type surface, fingerprint registry/defaults, ALPN/fromMitm, certificate source metadata, pins/name verification, ECH inputs/socket schema, client REALITY password/publicKey aliases, key/short-ID/SpiderX/ML-DSA checks and transport constraints. Common fields normalize; advanced fields remain source-specific. | Partial normalized adapter-facing subset; source-specific advanced TLS/REALITY retention is not runtime support. File IO, X.509/key correspondence, ECH DNS and connections are not performed. | XR-3 maintainer-verified; XR-7 exact-binary evidence recorded. Multi-pin and advanced adapter support remain separate. |
| Xray outbound shape | Eight of 15 pinned outbound IDs are projected (`vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http`, `hysteria`, `masque`); seven special-purpose IDs are skipped. One endpoint and bounded user cardinality are enforced; malformed entries remain outbound-local in all-features parsing. | Deliberately constrained single-node projection, not full Xray profile import/archive. | Full inbounds/routing/DNS/policy/services/observatory/reverse/API/geodata and multi-server/peer graphs remain excluded by design. |
| Mihomo common TLS / REALITY / ECH | VLESS/VMess TLS selectors and supported skip-cert-verify/UDP fields use the pinned weak-bool decoder; native servername vs sni fields are protocol-scoped; ALPN is a string sequence; REALITY validates Raw URL-safe Base64 keys (including Go CR/LF behavior), short IDs and weak support booleans; ECH enable/config/query handling is source-gated. | Partial normalized support; unknown nested REALITY keys are deliberately rejected by the importer even though Mihomo ignores them; TLS/ECH runtime resolution and advanced adapter activation remain separate. | Re-audit remaining protocol-specific TLS options and complete the M17 native differential matrix. |
| Mihomo transport | WS, gRPC, HTTP/H2, HTTPUpgrade and XHTTP have explicit conversion paths; XHTTP accepts host/path/mode/extra. | Partial normalized support. | Compare XHTTP extra schema and transport-specific options against Mihomo v1.19.34. |
| Mihomo Shadowsocks plugins | Dedicated conversion exists for supported plugin names and selected plugin option keys; unsupported names/options reject. | Partial by design. | Keep the supported plugin matrix versioned and test malformed/unknown options. |
| Mihomo Hysteria v1 | Validates the effective protocol after `obfs-protocol` precedence, empty/null port-hop defaults, Base64 `auth` precedence over `auth-str`, speed and receive-window bounds, weak bool/int flags, null optional fields, ALPN sequence shape and client-certificate pairing. Required `up`/`down` remain nonempty; unsupported CA/CA-string fields reject. | Constrained single-endpoint projection; multi-port hopping is not flattened into multiple nodes. New source-audit regressions are committed but await maintainer Rust verification; native v1.19.34 validation remains pending. | Complete the remaining batch-by-batch source audit, then run Rust and exact-binary M17 differential tests. |
| Mihomo Hysteria2 | Validates obfuscation/BBR enums, Gecko packet-size bounds, port-hop interval shape and QUIC receive-window types/order; preserves `up`, `down` and `obfs`. | Focused regression, workspace Clippy and full workspace tests reported passed by maintainer. | Continue native-validator and advanced TLS/Realm/dial-field audit; keep Hysteria v1 semantics separate. |
| Mihomo TUIC | Validates exclusive token vs UUID/password auth, UDP relay/congestion enums, UDP-over-stream version, typed source options and constructor defaults. Negative request/packet/stream/congestion/receive-window limits are now rejected; zero remains valid where the constructor selects defaults. | New negative-limit fixtures added; focused M13-A constructor-contract test reported passing by maintainer. | Complete field-by-field decoder/default/preservation audit, then run full workspace verification and native Mihomo validation at M17. |
| Mihomo AmneziaWG | Nested `amnezia-wg-option` validates version gates, weakly typed bool/int/string fields, H1–H4 ranges, v3 header-protection key shape/string ranges, and the M2 legacy/v3 I/J generator grammars plus JC/JMin/JMax/S1–S4 bounds. Strict parser/resource ceilings intentionally reject malformed syntax and oversized generated packets; full device activation remains outside importer scope. | Schema-only import; it does not instantiate the AmneziaWG device or guarantee destination-core/version support. New weak-scalar regressions await maintainer Rust verification. | Complete the AmneziaWG generator/semantic batch and versioned native differential fixtures. |
| Mihomo WireGuard | Validates simple and multi-peer layouts, peer `allowed-ips` string sequences, empty/null or three-byte reserved values in Base64/list forms (null list elements decode to zero), top-level endpoint reserved bytes in multi-peer profiles, null optional scalar defaults, weak bools and weak integer port/MTU/workers/keepalive/refresh fields; retains peer arrays as structured options. | A single `ProxyNode` still projects one endpoint (the first peer for multi-peer profiles); it does not activate the full interface/tunnel/peer graph. New source-audit regressions await maintainer Rust verification. | Finish remaining M1/M2 source audit and later define a dedicated multi-peer endpoint/profile model. |

### Xray v26.11.9 protocol/transport structure verified against upstream source

- **Hysteria:** Xray v26.11.9 has a dedicated `hysteria` outbound protocol whose supported client settings require `version: 2`, `address`, and `port`. Authentication is in the separate `hysteriaSettings` transport object together with its version, UDP idle timeout and masquerade. The importer implements this combined protocol/transport path; Hysteria v1 and a separate `hysteria2` outbound ID are not admitted.
- **WireGuard:** Xray's client config remains a device/tunnel object (`secretKey`, interface addresses, peer list, MTU, reserved bytes and remote DNS). The importer deliberately skips it because a multi-peer interface/tunnel cannot be represented faithfully by one `ProxyNode`.
- **MASQUE:** Xray has a dedicated client outbound with required address/port and optional IP-literal `remoteDNS`. The importer validates this outbound plus the separate MASQUE transport schema (host/path/auth/headers/WARP/xmux), protocol pairing and TLS requirement. Source settings are preserved, but Proxyctl adapter support is not implied.
- **Hysteria v2 transport fields:** the separate `hysteriaSettings` object is validated for version 2, optional auth, UDP idle timeout and masquerade shape; auth is carried as the imported node secret. The importer requires TLS and does not treat `hysteria2` as a separate Xray protocol ID.

### Model boundary findings

- `OptionEntry.value` is arbitrary JSON and entries preserve order/repetition. This is a preservation mechanism, not a typed semantic contract.
- The legacy `ProxyNode.options` map contains only string values and one value per key; it is a compatibility/display index, not the canonical source of truth.
- The shared `Transport` type currently has common transport fields plus `xhttp_extra: Option<Value>`, but the structured sing-box parser does not currently populate that type; the current Xray/Mihomo paths also primarily emit `OptionEntry` values. A type existing in the model does not prove a parser uses it.
- `ImportedProfile.sections` can hold arbitrary structured profile fields. Proxyctl currently archives non-empty imported profile sections and provenance separately from nodes, but does not apply those archived settings to active proxy runtime behavior. Archive persistence is not full-profile execution.
- Do not use opaque retention as a substitute for source validation, adapter mapping, or a user-visible unsupported/loss warning.

## 5. Shared normalized-model audit

The model is deliberately core-neutral, but its current types have several important boundaries. This audit describes representation and serialization, not whether a destination adapter supports a field.

| Model element | Current capability | Gap / consequence | Audit disposition |
|---|---|---|---|
| `Protocol` | Closed enum covering the current known protocol names; `from_scheme` recognizes many URI aliases. | Recognition is not a dedicated parser guarantee. There is no generic `Unknown(String)` protocol variant; adding a new protocol name requires a model enum change. | Keep protocol enum changes explicit and separate from URI scheme recognition. |
| `ProxyNode` endpoint identity | One protocol, server, port, name, identity, secret and original URL. | Cannot directly represent multiple endpoints, peers, endpoint graphs, tunnel interface configuration, DNS/routes or interactive auth state. | Keep node for standalone proxy entries; use profile/endpoint types for multi-object semantics. |
| `OptionEntry` | Ordered key/value entries where values are arbitrary JSON; duplicate keys survive. | No namespace/type contract beyond string key + JSON value. Consumers can disagree about key meaning, units, defaults and precedence. | Require documented namespaced keys and per-adapter handling; unknown values must generate explicit compatibility diagnostics. |
| Legacy `options` map | Backward-compatible string-only last-value index. | Arrays/objects/null are omitted; duplicate keys collapse; only stringifiable scalar values appear. | Never use as canonical source for generation or round-trip fidelity. |
| `Transport` | Separate type with common transport fields, XHTTP extra, and an `Unknown(String)` transport kind. | It is not a field of `ProxyNode`, does not derive serde serialization/deserialization, and current structured importers primarily emit `OptionEntry` values instead of populating it. | Do not claim transport model round-trip/persistence. Decide whether to integrate it into a future versioned node model or keep OptionEntry as the canonical representation. |
| `ImportedProfile` / `ProfileSection` | Arbitrary structured section map with format and format-version metadata; serializable. | Generic sections preserve source data but do not define executable semantics or graph references. | Keep source sections namespaced and untrusted; add typed normalized profile structures only where multiple importers need them. |
| `ImportDocument` | Carries source provenance, nodes, optional profile archive and report. | Importer contract can return both nodes and profile sections, but consumers must persist/use both deliberately. | Preserve both outputs in all integration paths. |
| `SecretString` | Redacts values from Rust `Debug` output. | Uses transparent serde representation; serialization still contains the underlying string. Debug redaction is not encryption or at-rest protection. | Ensure storage/exports/logging boundaries are separately reviewed; never imply the type encrypts secrets. |
| Fingerprint | Hashes protocol/server/port/identity/secret/options; ignores display name and original URL spelling. | Option-entry order is sorted by key for fingerprinting, preserving repeated entries but not treating order as identity; semantically ordered option arrays remain inside each JSON value. | Add format-specific identity tests if new multi-peer or profile fields affect connection identity. |

### Proxyctl integration correction

Proxyctl does **not** discard every profile-level section. Its current import service stores non-empty `ImportedProfile.sections` and `ImportSource` provenance in a separate import-profile archive. It then imports each `ProxyNode` into the normal node database. It emits an informational warning that archived profile-level settings are retained but are not yet applied to active proxy runtime behavior.

Therefore:
- profile archive persistence exists;
- normalized node persistence exists;
- profile-aware execution of groups, rules, DNS, endpoint graphs, routing and tunnel semantics is still a separate capability;
- the import archive must not be presented as if those settings are active.

## 6. Source-format coverage matrix

| Source format | Current implementation | Confirmed limits / next audit |
|---|---|---|
| Share-link list / subscriptions | Dedicated URL parsing for common schemes, VMess JSON, Shadowsocks, SSR; generic URI path for several less common types; partial success and line diagnostics | Build per-scheme field matrix against current v2rayN/Throne and documented formats; separate URI envelope from protocol schema. |
| sing-box JSON | Structured profile import with version-pinned outbound schemas, endpoint archives and reference-graph validation | Endpoint objects remain archived profile data; their detours, DNS resolvers, namespaces, certificate providers, route references and dependency cycles are checked, but endpoints are not flattened into standalone proxy nodes. Native sing-box validation remains a separate gate. |
| Xray JSON | Structured outbound extraction | One remote server/user shape only; strict protocol allowlist; audit all supported outbound and streamSettings fields, including Hysteria/MASQUE and XHTTP/FinalMask. |
| Mihomo / Clash YAML | `proxies[]` conversion | Does not import full groups/rules/DNS/providers/TUN/listener profile; field-level audit remains open for all proxy types. |
| SIP008 JSON | Dedicated Shadowsocks list importer; combines `plugin` + `plugin_opts` and archives per-server `id` in SIP008 profile metadata (not as a runtime node option) | When present, `version` must be integer 1; usage counters must be unsigned integers; supplied IDs must be UUID-shaped and unique; remarks, endpoint, credential and plugin fields have bounded type/content validation. Legacy omission of version/id/remarks remains accepted for compatibility. Custom-field round-trip and downstream plugin support remain open. Synthetic regressions are maintainer-verified by focused SIP008 tests, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy. |
| OpenVPN `.ovpn` | Dedicated bounded parser; transport aliases normalize to TCP/UDP; global directives and per-connection overrides are validated; profile-level CA/cert/key/credentials are applied to each connection; each remote becomes one node | Connection blocks honor ordered defaults and per-block remote/port/proto/TLS settings. Non-secret normalized connection settings and ignored directive names are archived under `sections["openvpn"]` with `runtime_applied=false`; nonrepresentable settings warn, with `remote-cert-tls server` high severity. Synthetic regression coverage committed; maintainer verification pending. No raw-profile round-trip or native Mihomo acceptance is implied. |
| WireGuard `.conf` / WGTunnel plain config | Dedicated parser; multiple peers and profile sections represented | Consumer persistence and per-core conversion of all peer/profile data need verification. |
| AmneziaWG `.conf` | Dedicated AWG field recognition/preservation | Runtime-specific compatibility/version handling; never assume ordinary WireGuard equivalence. |
| Mobile proprietary formats | Multiple generation-specific decoders and generic cleartext fallbacks | See the carried-forward backlog in `IMPORTER_COVERAGE_PLAN.md` and `FORMAT_STATUS.md`; no lock bypass or undocumented decoder. |

### SIP008 implementation findings

- The SIP008 v1 specification lists `id` and `remarks` among the server fields, while the importer retains compatibility with legacy documents that omit them. When present, IDs must be UUID-shaped and unique; remarks must be strings without control characters and are bounded. The importer archives per-server IDs, root `version`, `bytes_used`, and `bytes_remaining` in the SIP008 profile section instead of adding source-only metadata to ProxyNode options.
- Empty or omitted plugin fields are accepted; non-empty `plugin_opts` without a plugin, non-string values, control characters, and oversized combined values reject the affected entry.
- Root `version`, when present, must be integer `1`; usage counters, when present, must be unsigned integers. Plugin names/options must be strings, correctly paired, bounded and control-free; the original plugin option string is preserved rather than parsed as a universal grammar.
- Custom fields are not a round-trip guarantee and downstream plugin support remains core-specific. The implementation deliberately retains legacy omission tolerance, so this is not a claim of strict full SIP008 conformance. See the [official SIP008 v1 specification](https://shadowsocks.org/doc/sip008.html).

### Share-link and client URI audit

| URI family | Current parser path | Confirmed preservation/normalization | Limitations |
|---|---|---|---|
| VLESS / Trojan / TUIC / AnyTLS / SOCKS / HTTP / Naive / Hysteria / Hysteria2 / Juicity and less-common recognized schemes | Generic URI parser | Endpoint, credentials, query entries (including repeated entries), fragment/name and original URL are retained. Query parsing preserves literal `+` and percent-decodes values. | Generic parsing does not validate protocol-specific schemas or aliases beyond explicit mappings. Successful parsing is not proof of runnable core settings. |
| VLESS FinalMask | Generic URI parser plus `fm` alias normalization | `fm` becomes structured `finalmask` JSON when valid; malformed content is retained as a string for adapter validation. | Schema validation and adapter support are separate. |
| Hysteria URI aliases | Generic URI parser | `peer` becomes SNI; `upmbps`/`downmbps` normalize to bandwidth keys; `obfsParam` becomes `obfs_param`. | Does not establish full Hysteria v1/v2 transport, port hopping, TLS, or Realm semantics. |
| Hysteria2 Realm schemes | Generic URI parser | `hysteria2+realm` and `hysteria2+realm+http` retain a `url_variant` marker. | Realm requires additional rendezvous/HTTP client/STUN/port-mapping semantics; marker alone is not full Realm import. |
| NaiveProxy schemes | Generic URI parser | `naive+https` and `naive+quic` retain explicit transport metadata. | Does not prove credential mode, TLS, QUIC or transport compatibility. |
| SOCKS aliases | Generic URI parser | SOCKS4, SOCKS4a, SOCKS5h and standard SOCKS schemes map to SOCKS; variant metadata retained for 4/4a/remote DNS. | More authentication modes and DNS behavior require tests. |
| WireGuard URI | Generic URI parser | Maps public/private key, local address, preshared key and keepalive aliases; public/private keys are moved into identity/secret fields and removed from plain option map. | A single URI still cannot represent full multi-peer, allowed-IP, DNS, interface and routing profile semantics. |
| Shadowsocks SIP002 URI | Dedicated Shadowsocks parser | Supports base64 or plain userinfo credentials, IPv6/host:port, name fragment and repeated query entries. | Query uses form-url-encoded decoding; audit literal plus semantics and plugin-specific escaping. |
| ShadowsocksR URI | Dedicated SSR parser | Decodes protocol/obfs parameters and common remarks/group query values; stores protocol and obfs as options. | Query decoding also uses form-url-encoded semantics; exact client exporter variants and malformed encodings need fixtures. |
| VMess URI | Dedicated Base64 JSON parser | Parses JSON fields into structured/repeated `OptionEntry` values; supports arrays/objects; fragment fallback and warning for malformed display name. | Must compare every exporter-specific VMess field and preserve absent-vs-default semantics. |
| Generic uncommon schemes | Generic URI parser plus explicit warning for selected protocol families | Preserves URL envelope and common query parameters. | It does not mean a dedicated schema exists; warning coverage should be exhaustive and explicit for every generic-only protocol. |

**Share-link audit notes:**

- `Protocol::from_scheme` recognizes many aliases, but only VMess, Shadowsocks, SSR and common URI parsing have dedicated parser paths. The generic URI path is an envelope/credential/query parser, not a per-protocol schema.
- Generic URI parsing stores query values as strings (except parsed VLESS FinalMask JSON); booleans, numbers, arrays and structured objects remain source-native only where the parser explicitly decodes them.
- Query parameter ordering and duplicates are retained in `option_entries`; the compatibility `options` map collapses repeated keys to the last value.
- Shadowsocks and SSR use `form_urlencoded::parse` for their query strings, unlike the generic URI parser's percent-only decoding. This creates a potential literal-plus discrepancy and needs explicit regression fixtures before changing behavior.
- Generic URL parsing keeps the full original URL in `SecretString`; this is useful for source fidelity but remains a credential-bearing value and must stay redacted in diagnostics.
- The parser's generic warning currently targets selected uncommon protocol families. Review warning coverage against every generic-only protocol so no scheme silently appears fully supported.

### Mobile and VPN format evidence matrix

| Format / family | Current state | Fixture/evidence status | Next safe action |
|---|---|---|---|
| NapsternetV NPVO1 | Documented open JSON-style export; strict marker and URI mapping. | Synthetic/reference-converter fixtures; real device fixture not yet established. | Validate with authorized sanitized export and retain source generation marker. |
| NapsternetV NPVT1 | Three-chunk legacy container decoder with a bounded unauthenticated transform; lock metadata is parsed and fail-closed. | Deterministic reference-converter fixture; genuine device-produced fixture not independently validated. | Keep integrity warning and obtain a real unlocked fixture before promoting confidence. |
| NapsternetV NPVS Gen-1 v0/1 and Gen-2 v5 | Creator-passphrase decoding paths only. Gen-2 method byte 0 (recipient-private-key) and 2 (AppKey) are separately diagnosed and unsupported; method 1 is creator passphrase. A 2,000,000-iteration PBKDF2 importer work ceiling is enforced separately from source-format validity. | Synthetic authenticated fixtures; wrong-password, metadata/field AEAD tampering, duplicate field IDs, nonzero flags, truncation and 0/32-byte trailer boundaries are covered. The outer 64-byte creator signature and 32-byte trailer semantics remain unverified; no genuine device-produced fixture. | Keep AppKey/recipient unlock and signature verification unsupported; retain the explicit KDF work limit and seek authorized real-device fixtures. |
| NapsternetV NPVTSUB1 | Marker detection only; framing unknown. | No dedicated compatibility fixture or complete public format guide. | Keep fail-closed; do not assume NPVT1 equivalence. |
| NapsternetV NPV4 / INPV | Detection only. | Reference implementation licensing/algorithm boundary and genuine fixture unresolved. | Keep detection-only until licensed, versioned evidence exists. |
| HA Tunnel Plus | Passphrase-based decoder for embedded Xray/V2Ray JSON and share links; active lock metadata rejected. | Public app description + synthetic tests; no genuine device-produced fixture. | Require an authorized real export before claiming broad version support; SSH/payload remains unmapped. |
| HTTP Injector | MIT reference-based unlocked/non-device-bound path; embedded Xray/V2Ray JSON and share links. | Synthetic/reference fixtures; no genuine device-produced fixture. | Keep locked/HWID/provider/expiry cases fail-closed; do not claim SSH/custom payload support. |
| HTTP Custom | Modern and legacy container paths plus user-key legacy SSH case; lock restrictions fail-closed. | Synthetic round-trip fixtures and user-reported real-world sample success; no complete generation-by-generation device fixture set. | Track exact app builds and fixture provenance; audit remaining uncommon slots/payloads. |
| TLS Tunnel | Cleartext URI/JSON only; opaque encrypted exports get a specific diagnostic. | Current encryption key path is not established; no authorized current-version fixture. | Keep encrypted generation deferred. |
| DARK TUNNEL VPN | Cleartext URI/JSON only; encrypted envelope diagnostic. | Available decoder references have incompatible/unestablished licensing; no authorized unlocked fixture. | Keep encrypted generation deferred; distinguish the separate DarkTunnel app. |
| ZIVPN | Cleartext URI/JSON only; encrypted envelope diagnostic. | One official sample confirms an envelope shape only; no stable key/format semantics or authorized decoder path. | Do not infer AES/key derivation from one sample; keep encrypted import deferred. |
| OpenVPN `.ovpn` | Bounded client-profile parser; one node per remote; TCP/UDP alias normalization; typed cipher/auth/compression/key-direction/device/timer/MTU/port checks; per-connection overrides and ordered defaults; profile-level credential blocks are applied across connection blocks; non-secret profile archive and loss/security warnings. | Synthetic positive/negative fixtures for aliases, malformed options, multi-block defaults, per-block settings, late profile material, archive redaction and diagnostics; maintainer verification pending for the latest groups. | Continue field audit, verify with authorized sanitized real profiles, and test generated configs against the exact supported Mihomo release. |
| WireGuard `.conf` / WGTunnel plain config | One node per peer; interface and peer settings preserved in namespaced options; interface metadata archived separately. | Synthetic fixtures; multi-peer parsing and hook/duplicate/unknown-section checks exist. | Verify Proxyctl persistence and adapter handling for every peer/address/allowed-IP/DNS/MTU/reserved field. |
| AmneziaWG `.conf` | AWG-specific interface parameters retained; consumer/version compatibility is separate. | Synthetic fixtures; real app-generated version fixtures still required. | Keep explicit AWG-specific warning and test exact destination-core version support. |

**Cross-cutting mobile/VPN safeguards:**

- File extensions are hints, not generation identifiers. Use bounded content markers and schema checks.
- Password-based decryption is permitted only for documented user-provided creator-passphrase flows. No AppKey recovery, lock bypass, device-binding bypass, signature bypass, or recipient-private-key recovery.
- Do not copy unlicensed, AGPL/GPL or proprietary-key implementations into this MIT workspace without a licensing decision.
- For each claimed generation, require synthetic tests plus authorized sanitized real fixtures for normal, password-protected, locked, malformed/truncated and unsupported-version cases where applicable.
- A detected envelope or decoded payload is not complete format support. Keep exact generation, lock behavior, fields preserved, and fixture provenance visible.

## 7. Field-level matrix — cross-format audit backlog (Xray v26.11.9 scoped audit complete)

The following field families must be marked individually for each applicable source importer. "Protocol supported" is not sufficient.

| Field family | sing-box JSON | Xray JSON | Mihomo YAML | Share links | Cross-model questions |
|---|---|---|---|---|---|
| Server, port, identity, password | Partial audit | Dedicated required-field/type/credential checks for all eight projected outbound IDs; one endpoint and bounded user cardinality; auth/password values remain secret fields. | Partial audit | Partial audit | Credential role and requiredness per protocol; secret-safe validation. |
| TLS enablement, SNI, ALPN, fingerprint | Parser maps common subset | Common fields normalize; exact TLS/REALITY allowlists, fingerprint defaults/registry, ALPN/fromMitm, pins and advanced source-specific fields are checked/preserved. | Parser maps common subset | Query aliases vary | Preserve booleans, arrays and absent-vs-default semantics; no runtime TLS activation is implied. |
| REALITY | Structured nested object subset | Client-only v26.11.9 fields: password/current and publicKey/legacy alias, SNI, fingerprint defaults/registry, shortId hex, spiderX and ML-DSA-65 verification; conflicting nonempty aliases are an explicit stricter importer policy. | `reality-opts` subset | URI query aliases | Native differential and Rust regressions recorded; keep server-only fields out of client nodes and do not infer runtime support from preservation. |
| ECH / certificate controls | Several advanced TLS fields retained namespaced | Typed/allowlisted TLS certificate metadata, comma-separated pin/name strings, ECH server-key Base64, ECH config-list string and `echSockopt` schema; files/X.509/ECH DNS are not accessed. | Not yet fully inventoried | Usually client-specific query values | Retain typed objects; separate parser admission from cryptographic/file/runtime validation. |
| Transports | WS, gRPC, HTTP/H2, HTTPUpgrade subset | RAW/TCP, WS, mKCP, gRPC, HTTPUpgrade, XHTTP/SplitHTTP, Hysteria, MASQUE and XDrive; removed HTTP/H2/H3/QUIC/XTLS names reject. `method` overrides `network`; selected settings and nested XHTTP streams are validated. | WS, gRPC, H2, HTTPUpgrade, XHTTP subset | Common URI aliases | XHTTP `Extra`, mode, FinalMask, headers and defaults; source transport schema is covered but adapter/runtime support remains separate. |
| Mux / XUDP | Not yet fully inventoried | Outbound `mux` fields/enum and XHTTP/MASQUE/XDrive `xmux` schemas are checked separately and retained source-specifically; XDrive mux prerequisites are validated. | Not yet fully inventoried | Client-specific | Distinguish outbound mux from transport xmux and UDP behavior; neither is activated by importer. |
| Shadowsocks plugins | Plugin string + plugin_opts combined; plugin_opts type checked | Not mapped by current Xray parser | Obfs plugin subset | SIP008/plugin URL variants | Plugin name/options syntax, nested values, unsupported plugin warnings. |
| Hysteria/Hysteria2 | Some Hysteria speed/window and obfs fields; needs validation | Xray `hysteria` ID is version 2 with separate Hysteria transport/auth; no `hysteria2` ID and no Xray v1 support. | Hysteria2 validates/preserves `up`, `down`, `obfs`, Gecko packet sizes, port hopping, BBR profile and QUIC receive windows; focused + workspace tests/Clippy reported passing. Hysteria v1 and remaining TLS/Realm fields still need audit | Query aliases | Numeric units, bandwidth values, obfs type/password, ports/hop interval, UDP. |
| WireGuard | Legacy/outbound-shaped fields; current endpoint model differs | Official outbound exists but importer rejects | Required address, key, peer and routing fields | Generic URI path | Multiple peers, addresses, allowed IPs, reserved bytes, DNS, MTU, keepalive, routes and profile semantics. |
| Snell | Dedicated v4/v6 schema validation; preserves PSK, userkey, reuse, network, v4 HTTP obfs and v6 shaping mode | Not supported by Xray schema | Dedicated parser | Generic URL | sing-box 1.14.11 docs specify v4/v6; legacy v1-v3/v5 schemas are not accepted by this stable-version path. Native adapter capability and advanced nonstandard obfuscation remain separate. |
| SSH | Dedicated structured parser | Not supported by Xray outbound schema | Dedicated parser | Generic URL | sing-box parser validates optional string credentials and string arrays, applies documented root defaults (root user/port 22), and rejects unmodeled dial fields; never log secrets. |
| OpenVPN/OpenConnect | Endpoint/profile model, not flat proxy node | No OpenConnect/OpenVPN outbound in current docs | OpenVPN proxy schema; OpenConnect unsupported in checked Mihomo | Generic URL only | Separate endpoint/profile representation, interactive auth, tunnel addresses/DNS/routes and lifecycle. |
| UDP / UDP-over-stream | Partial per protocol | Hysteria v2 and MASQUE transport semantics are validated/preserved within their source schemas; no UDP transport is activated. | Partial per protocol | URI flags vary | Preserve UDP capability vs UDP-over-TCP/stream semantics distinctly. |
| Profile sections / groups / rules / DNS | Not currently fully imported | Outbound-only extraction plus outbound-tag/dialerProxy validation; inbounds, routing, DNS, policy, services and full profile graph are not imported. | Not imported from full profile | Not applicable | Preserve source profile graph and report Proxyctl persistence limitations. |
| Source-native extension objects | Namespaced TLS options | FinalMask, XHTTP `Extra`, TLS/REALITY, MASQUE/XDrive settings, sockopt, mux and envelope values are structured source-specific data; they are not generic runtime options. | ShadowTLS/Restls/JLS and extension maps | Repeated query entries | Provenance, version, structured JSON values and forward compatibility. |

## 8. Upstream reference links

### sing-box version coverage policy (reviewed 2026-12-21)

The importer must support both schema generations in the same Cargo workspace, but must validate them independently:

| Track | Upstream pin | Status | Policy |
|---|---|---|---|
| sing-box 1.14 | v1.14.11 | Established stable baseline | Existing compatibility target; 1.14-only allowlists and fixtures |
| sing-box 1.15 | v1.15.0-beta.5 (2026-12-23) | Prerelease audit target; not stable/LTS | Separate forward schema, fixtures and negative version-gate tests |

The upstream release page identifies 1.15.0-beta.5 as a prerelease. No official LTS designation for 1.15 was found in the checked release/changelog material. Do not label it LTS until upstream explicitly does so. Sources: [sing-box releases](https://github.com/SagerNet/sing-box/releases), [official changelog](https://sing-box.sagernet.org/en/docs/changelog/).

Cargo design requirement: expose version-specific features (proposed names: sing-box-1-14, sing-box-1-15) and keep sing-box as a backwards-compatible facade. Provide version-aware parsing/validation selection. The crate must not depend on either runtime binary/library; these are source-schema profiles. The facade may compile both validators, but the caller must identify the target schema. Test each feature alone, both together, facade defaults, and no-default-feature combinations. Never accept a 1.15-only field under 1.14.11 validation.
### Exact-source gaps to close before core completion

- **Mihomo v1.19.34:** a fresh batch-by-batch source/code/documentation audit is active. Previous M1–M16 implementation and verification records must be revalidated against current code and pinned upstream before being treated as complete. The M1 pass has now corrected REALITY/VLESS encryption/ALPN, common weak-bool TLS/UDP options, Hysteria v1 defaults/precedence, WireGuard slice/Base64/reserved/weak-integer semantics, and AmneziaWG weak scalar decoding; new Rust regressions are not yet maintainer-verified. M17 remains pending; its native procedure now uses a wrong-typed declared field rather than an unknown-field negative, and includes the M1 differential matrix. Expand M17 across the full admitted outbound registry and important TLS/transport/plugin variants. Remaining profile-level WireGuard execution and AmneziaWG I/J generator semantics are separate model/feature work. Generic `OptionEntry` preservation is not typed validation.
- **sing-box v1.14.11 / v1.15.0-beta.5:** versioned Cargo features and the public version-aware parser API are implemented; the old statement that these are missing is obsolete. SB-1–SB-4 and SB-6 are maintainer-verified, and SB-5.1–SB-5.4 are verified. SB-5.5–SB-5.7 remain implemented/source-audited but await maintainer-local Rust verification. Native stable 1.14.11 SB-7 is closed; prerelease beta.5 SB-7.5–SB-7.8 and complete beta binary provenance remain pending. The field-level matrix still classifies outbound transport as partial (WS/gRPC/HTTP/H2/HTTPUpgrade subset), TLS/REALITY as a constrained normalized subset plus namespaced retention, and endpoint/profile graphs as archived rather than activated. Do not equate archive preservation with runtime support.
- **Xray v26.11.9:** XR-0–XR-8 importer acceptance is complete within the documented constrained outbound-to-`ProxyNode` projection. There are no remaining Xray importer-field or maintainer-verification gates. The six deferred capabilities in `FEATURES.md` (full profile model, WireGuard tunnel model, one-to-many server/user expansion, certificate file/crypto validation, Lua/geodata asset handling, and runtime activation in Proxyctl) are deliberate future work, not defects in the current importer contract.
- **Cross-core:** equivalent-profile normalization/preservation regression across Mihomo, sing-box and Xray is not yet closed. The matrix remains preliminary until shared-model behavior, version gates, diagnostics and per-core adapter outcomes are compared with representative fixtures.

## sing-box
- [1.14 changelog](https://sing-box.sagernet.org/changelog/)
- [Outbound type list](https://sing-box.sagernet.org/configuration/outbound/)
- [Endpoint type list](https://sing-box.sagernet.org/configuration/endpoint/)
- [Snell outbound](https://sing-box.sagernet.org/configuration/outbound/snell/)
- [SSH outbound](https://sing-box.sagernet.org/configuration/outbound/ssh/)
- [ShadowTLS outbound](https://sing-box.sagernet.org/configuration/outbound/shadowtls/)
- [OpenVPN client endpoint](https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/)
- [OpenConnect client endpoint](https://sing-box.sagernet.org/configuration/endpoint/openconnect/)
- [WireGuard endpoint](https://sing-box.sagernet.org/configuration/endpoint/wireguard/)

### Xray
- [Outbound protocol list](https://xtls.github.io/en/config/outbounds/)
- [Transport configuration matrix](https://xtls.github.io/en/config/transport.html)
- [Hysteria outbound](https://xtls.github.io/en/config/outbounds/hysteria.html)
- [Hysteria transport](https://xtls.github.io/en/config/transports/hysteria.html)
- [WireGuard outbound](https://xtls.github.io/en/config/outbounds/wireguard.html)
- [MASQUE outbound](https://xtls.github.io/en/config/outbounds/masque.html)
- [VLESS outbound](https://xtls.github.io/en/config/outbounds/vless.html)

### Mihomo
- [Proxy configuration index](https://wiki.metacubex.one/en/config/proxies/)
- [Hysteria2 proxy](https://wiki.metacubex.one/en/config/proxies/hysteria2/)
- [VLESS proxy](https://wiki.metacubex.one/en/config/proxies/vless/)

### Concord and client source formats
- [Concord upstream](https://github.com/concord-net/concord)
- [v2rayN upstream](https://github.com/2dust/v2rayN)
- [Throne upstream](https://github.com/throneproj/Throne)

## 9. Cross-format regression readiness

### Current repository fixture inventory

The current repository tree contains one committed standalone binary fixture:
- `crates/proxy-import-mobile-cleartext/tests/fixtures/npvt1-three-chunk.npvt`

Most other parser coverage is currently expressed as inline synthetic strings in unit-test modules. That is useful for focused parser edge cases, but it does not yet provide a shared, versioned corpus or cross-importer equivalence suite.

| Regression area | Current evidence | Remaining work |
|---|---|---|
| Structured sing-box/Xray/SIP008 | Inline synthetic JSON tests for selected protocols, credentials, TLS/transport types, SIP008 plugin behavior and malformed entries. | Add version-tagged sanitized fixtures from upstream examples and authorized client exports; native-validator results should accompany fixture metadata. |
| Mihomo | Inline YAML/parser tests for selected protocol fields, plugins, TLS, transports and malformed shapes. | Expand by protocol and exact Mihomo version; add golden normalized output and cross-core compatibility expectations. |
| Share links | Inline URI tests for VMess, Shadowsocks, SSR, generic schemes, repeated query values, percent encoding, plus behavior and FinalMask. | Add per-client exported fixture corpus with exporter/version provenance and round-trip expectations. |
| OpenVPN | Inline .ovpn strings for remotes, auth/cert blocks, ciphers, repeated blocks and prohibited external credential paths. | Add authorized sanitized real profiles, plus fixture metadata for client/server version and directive provenance. |
| WireGuard / AmneziaWG | Inline synthetic multi-peer/interface configurations, duplicate/unknown/hook rejection. | Add real authorized standard and AWG fixtures with versioned AWG fields and destination compatibility notes. |
| Mobile proprietary formats | Synthetic/reference-derived tests; one standalone NPVT1 fixture. | Add authorized real-device fixtures for every claimed generation and lock/password state; never commit live credentials or proprietary keys. |
| Cross-format equivalence | No shared golden corpus or systematic equivalence harness identified in the repository tree. | Compare semantically equivalent share-link, sing-box, Xray and Mihomo profiles after normalization; explicitly mark intentional source-native differences. |
| Property/fuzz/resource testing | Bounded input/count checks and many malformed-input unit tests exist. | Inventory existing fuzz targets (none identified in the current repository tree); add fuzzing only for high-risk decoders and nested parsers where it adds material safety. |

### Required fixture metadata

Every non-inline fixture should have a sidecar or manifest entry recording:
- importer format and exact source runtime/client version;
- fixture origin (official example, reference converter, or user-authorized export);
- whether the fixture is synthetic, sanitized, or real-device-derived;
- expected parsed protocol/node count and profile-level sections;
- expected normalized fields and explicitly unsupported/lossy fields;
- native validator and version, if validation was performed;
- secret redaction method and a check that no live credentials or subscription tokens remain.

A parser unit test passing is not native runtime validation. A native config validator accepting a generated configuration is not a successful network connection. Keep those evidence classes separate.

## 10. Proxyctl integration and per-core adapter audit

The current Proxyctl integration has several positive safeguards, but the importer model and runtime adapters must remain distinct:

- The shared adapter option reader prefers ProxyNode.option_entries and uses the legacy options map only for older records with no entries. Unknown option keys are rejected by each adapter's allowlist rather than silently ignored.
- Proxyctl runs per-core compatibility analysis for every imported node. It distinguishes supported, unsupported, and invalid; unsupported settings produce warnings and invalid settings produce higher-severity diagnostics.
- The import service stores non-empty ImportedProfile.sections plus ImportSource provenance in a separate archive. It then persists each normalized node. The archive is not applied to runtime behavior.
- Proxyctl adapters normalize transport/TLS from option entries; they do not consume the importer's separate Transport type as a serialized node field.
- Xray-specific FinalMask is retained by the importer and mapped by the Xray adapter. Mihomo can run supported XHTTP settings but intentionally omits FinalMask and emits an explicit warning. sing-box and Concord report XHTTP incompatibility in the current adapter batch. The importer now validates the v26.11.9 FinalMask envelope and QUIC parameters, every registered TCP/UDP nested settings schema, selected byte/range/enum/IP/port semantics, noise-expression grammar, XDNS/Realm structures, and preserves the complete source object. Lua compilation and external GeoIP asset/code lookup remain intentionally outside importer execution; see the Xray FinalMask row for the current boundaries and maintainer-verification status.
- Hysteria2 Gecko packet-size options are now normalized by the importer into the string-option shape expected by Proxyctl. Proxyctl's sing-box and Mihomo adapters validate and emit those sizes; Xray and Concord do not advertise Hysteria2 support in their current capability sets.
- WireGuard .conf importer output uses one normalized node per peer plus interface/peer namespaced options and an archived interface section. This is different from the sing-box 1.14.11 endpoint model and Xray device-level configuration; do not infer direct cross-core equivalence.

Integration acceptance gaps: trace every newly preserved importer field through the relevant adapter allowlist, native config generation and per-core compatibility tests. A field being present in OptionEntry is insufficient if an adapter rejects it or never emits it.

### Current Proxyctl adapter capability snapshot (high-priority families)

This is the current adapter declaration snapshot, not an upstream-runtime feature comparison.

| Capability | sing-box | Xray | Mihomo | Concord |
|---|---:|---:|---:|---:|
| Hysteria v1 | Yes | No | Yes | No |
| Hysteria2 | Yes | No | Yes | No |
| WireGuard | Yes (legacy outbound-shaped adapter) | No | Yes | No |
| XHTTP transport | No | Yes | Yes | No |
| Xray FinalMask | No | Yes | No | No |
| VLESS REALITY | Yes (limited optional fields) | Yes | Yes (limited optional fields) | No |
| VMess REALITY | No | Yes | No | No |
| VLESS Encryption | No | Yes | Yes | No |
| Shadowsocks SIP003 plugins | Yes (limited plugin set) | No | Yes (limited plugin set) | No |
| ShadowsocksR | No | No | Yes | No |
| OpenVPN | No | No | Yes | No |
| NaiveProxy | Yes | No | No | No |
| MASQUE | No | No | Yes | No |

Important consequences:
- A source profile may be imported successfully while some cores are correctly reported unsupported.
- Xray FinalMask must not be silently emitted to Mihomo; Proxyctl emits an explicit warning when the XHTTP connection is otherwise supported.
- WireGuard adapter capability does not mean every source WireGuard representation is equivalent. The importer may produce per-peer nodes from .conf files, while sing-box current configuration is endpoint-oriented and Xray uses a device-level schema not supported by its current adapter.
- The Concord capability snapshot remains deliberately narrow; do not broaden it based solely on a protocol enum or upstream candidate list.

## 11. Matrix change control

- Update a cell only after inspecting the exact importer implementation and its tests.
- Attach the exact upstream documentation/version and, where applicable, a native-validator fixture.
- Record parser acceptance, normalization preservation, and runtime validation as separate evidence columns in future revisions.
- Do not turn a generic URI preservation cell into D without dedicated schema tests.
- Do not mark a protocol D solely because it appears in an enum, protocol-name mapper, upstream runtime list, or GUI URL-scheme inventory.
- Keep unresolved and deferred rows visible until the maintainer explicitly accepts their limitation.


### OpenVPN parser boundaries and preservation

- Transport aliases such as `udp4`, `udp6-client`, `tcp4`, and `tcp6-client` normalize to Mihomo's `udp`/`tcp` values. IPv4/IPv6 family pinning is not represented by the current node schema, so it emits a conversion warning rather than being claimed as preserved.
- Only OpenVPN connection-scoped options use forward-only defaults, snapshotted in file order for following `<connection>` blocks. Profile-wide directives apply to every block regardless of their position. Each block keeps its own remote list and connection-local `port`, `proto`, `connect-timeout`, and inline TLS control-key settings. A remote outside the blocks is not inherited into them.
- Profile-level CA/certificate/key and inline username/password blocks apply to every connection, including when those blocks occur after the connection profiles. Connection-local CA/cert/key/auth blocks are rejected; TLS control-key blocks are allowed at profile or connection scope. Connection-block directives outside the OpenVPN connection-option allowlist are rejected.
- Cipher/digest/compression/key-direction/device/timer/MTU/port values and directive arity are validated against the supported Mihomo OpenVPN field subset. OpenVPN `connect-timeout` is not equated with Mihomo `handshake-timeout`; it is preserved as a safe diagnostic value and reported as not mapped.
- `ImportedProfile.sections["openvpn"]` stores a normalized non-secret connection view, ignored directive diagnostics (including each remote's numeric `connect-timeout` value), and `runtime_applied=false`. Credentials and certificate/private-key contents are not copied into that archive; they remain only in the node's credential-bearing options. Profile material and connection TLS-key material have aggregate size limits. This is not a byte-for-byte source archive.
- Settings that cannot be represented (including routes, redirect-gateway, client-local socket controls and `remote-cert-tls server`) are reported. The latter is high severity because certificate-role verification is not represented by the current adapter.
- Evidence: [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/); [Mihomo OpenVPN proxy schema](https://wiki.metacubex.one/en/config/proxies/openvpn/). Latest synthetic tests are committed; maintainer verification pending.

### sing-box TLS follow-up field batch

The parser now checks the official TLS cipher-suite enum, certificate/client-certificate/client-key and path types, boolean `fragment` flag and fallback-delay type, `record_fragment`, `kernel_tx`/`kernel_rx`, handshake-timeout type, and spoof string type. Focused positive/negative regression coverage is committed; maintainer reports focused tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Values are retained as source-specific TLS options, not runtime activation. [Official sing-box TLS schema](https://sing-box.sagernet.org/configuration/shared/tls/).


### sing-box endpoint/profile boundary

| Source section | Parser behavior | Evidence / limitation |
|---|---|---|
| `endpoints` | Bounded archive under `ImportedProfile.sections["sing-box"].fields["endpoints"]`; endpoint-only JSON is accepted; known v1.14.11 schemas receive strict nested validation for OpenVPN client/server, WireGuard, Tailscale and OpenConnect | Each supported endpoint has focused synthetic positive/negative regression coverage; OpenConnect and preceding endpoint batches are maintainer-verified, while the OpenVPN server batch is awaiting local verification. Complete endpoint objects are preserved; no endpoint is converted to a standalone node or activated. |


| `inbounds` | Root section retained; strict schemas now cover the full pinned registry disposition: direct/redirect/tproxy/SOCKS, HTTP/mixed with versioned TLS/ACME/ECH/Reality, Shadowsocks/Snell, VMess/Trojan, VLESS/AnyTLS/ShadowTLS/Naive, Hysteria/TUIC/Hysteria2, TUN, Cloudflared and beta-only Tailcat. Removed ShadowsocksR is explicitly rejected; endpoint/inbound-only documents may produce zero nodes. | Positive/negative synthetic schemas and cross-reference tests are committed for both version tracks. SB-2.1–SB-2.3 are maintainer-verified; SB-2.4–SB-2.8 implementation/source audits are complete and awaiting consolidated maintainer Rust verification. Build-tagged QUIC/Cloudflared/Tailcat runtime availability and native checks remain separate. No listener or host networking activation. |


| `route` | Root object preserved opaquely; rule-set definitions, inline headless rules, format inference, multi-tag constraints (inline single-tag; local/remote multi-tag require {tag} in path/URL and non-empty remote initial_path), remote HTTP-client/detour references, and default resolver/client references validated; route-only documents accepted | Focused rule-set tests committed; maintainer verification pending. Route rule/action discriminated schemas and routing activation remain pending. |


| `dns` | Root object preserved opaquely; common DNS transport schemas, DNS rule/action discriminated forms, server/rule references, preferred-by capability checks and evaluate/respond ordering validated | Focused schema tests committed; maintainer verification pending. Remaining build-profile-specific transport schemas and semantic CIDR/regex/port/DNS-record validation plus native runtime checks remain pending. |


| `experimental` | Root object preserved opaquely in the sing-box profile section; experimental-only documents detected; non-object root rejected | Synthetic tests committed; maintainer reports focused tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Nested experimental schemas and runtime activation are not implemented. |





### Share-link URI path preservation update (2026-12-20)

Generic URI parser now retains non-root path segments in a source-native `uri_path` option entry. This closes silent loss of path data at the generic URI envelope layer; it does not upgrade generic protocol rows from G to D and does not imply the destination runtime interprets the path.


### SOCKS share-link alias update (2026-12-20)

The generic URI parser now records explicit `socks_version=5` for `socks5://` and `socks5h://`, plus `remote_dns=true` for SOCKS5h. SOCKS4 and SOCKS4a remain distinct. This is source URI semantic preservation, not a destination-core support claim.


### Hysteria2 URI update (2026-12-20)

Share-link parsing now applies the documented port-443 default for `hysteria2://` and `hy2://`, and preserves Realm token/auth/path semantics for `hysteria2+realm` and `hysteria2+realm+http`. Realm userinfo is no longer misclassified as the Hysteria password. Multi-port authority syntax remains an explicit gap.


### Hysteria2 port-hopping URI update (2026-12-20)

Hysteria2 share links now parse comma-separated ports and ranges, retaining the complete value in `uri_server_ports` and using the first port as the model's numeric port. An explicit compatibility warning states that destination adapters must consume this source-native value to provide port hopping. Realm multi-port remains unsupported as specified upstream.


### Base64 subscription update (2026-12-20)

Share-link importer accepts downloaded Base64-encoded newline-delimited proxy lists (standard/URL-safe, padded/unpadded) and distinguishes their source format from plain lists. It does not fetch remote subscriptions, decompress HTTP responses, parse response metadata, or refresh/merge subscriptions.


### v2rayN internal share-link update (2026-12-20)

Added v2rayN URL-safe Base64 JSON internal links for ConfigVersion 4 and supported standalone proxy types. Opaque protocol/transport extra objects are preserved. Policy groups, proxy chains, custom profiles and file-backed outbound configs remain unsupported because the normalized node model cannot safely represent graph/file semantics.


### AnyTLS peer query compatibility (2026-12-20)

The generic AnyTLS URI parser maps `peer` to `sni` when explicit SNI is absent, retaining both source query values and giving explicit SNI precedence. This alias is based on v2rayN compatibility evidence, not an official AnyTLS URI standard.


### WireGuard URI alias update (2026-12-20)

WireGuard URI query aliases now normalize case-insensitively, including publickey/privatekey, presharedkey, address/localAddress, keepalive and fm. Keys are moved to secret-safe identity/secret fields; non-secret settings remain ordered options. No cryptographic validation or interface activation is implied.


### ShadowsocksR URI update (2026-12-20)

SSR URI parsing now honors origin/plain defaults for empty fields, preserves Base64 passwords ending in slash, decodes standard query values once, and handles Over-TLS domain/path extensions. It retains UDP/UOT/Over-TLS options as data only; no SSR runtime or Over-TLS behavior is activated.


### Shadowsocks SIP003 plugin parsing update (2026-12-20)

SS share links now preserve raw plugin query values and additionally parse plugin name and ordered key/value/bare-flag options using SIP003 escaping. Literal plus is preserved and query components are percent-decoded once. This does not imply the destination core has the plugin installed or can execute it.


### SIP008 extension preservation update (2026-12-20)

The SIP008 importer archives the complete root object, including custom fields and SIP008ext metadata. It converts standard Shadowsocks `servers`; non-empty additional `*_servers` arrays are preserved and reported as skipped until their registered protocol schemas are implemented. The importer does not fetch remote subscriptions.


### Standard VMess URI update (2026-12-20)

The share-link importer now accepts both Base64 JSON VMess links and standard userinfo URI links, preserving query and fragment fields. It distinguishes VMess cipher `encryption` from transport `security`, and applies v2rayN's `auto` fallback for unknown encryption values.


### VLESS URI normalization update (2026-12-20)

VLESS share links now normalize encryption/network defaults and common transport aliases, while retaining original query entries. Unknown transport values fall back to raw with the original retained. Adapter support for each transport remains separately tracked.


### Trojan URI normalization update (2026-12-20)

Trojan URI parsing now normalizes v2rayN transport defaults and aliases and recognizes both allowInsecure=1 and insecure=1 as normalized insecure=true. Original query entries remain preserved; no TLS runtime behavior is activated.


### TUIC URI normalization update (2026-12-20)

TUIC URI parsing now retains UUID/password separately and normalizes TLS/REALITY options plus `allow_insecure=1` to `insecure=true`. Congestion-control and original query values remain preserved; no TUIC runtime connection is activated.


### Hysteria2 URI option update (2026-12-20)

Hysteria2 share links now normalize insecure/pinSHA256/pcs precedence, obfs-password, mport and Gecko packet sizes. v2rayN's 512/1200 Gecko defaults and pinSHA256 insecure behavior are preserved; source query entries remain available.


### Hysteria v1 URI update (2026-12-20)

Hysteria v1 links now normalize protocol default, auth, bandwidth, peer/SNI, insecure and obfs aliases. The importer warns when required bandwidth or documented protocol/obfs values are missing/unsupported. This is separate from Hysteria2.


### SOCKS share-link update (2026-12-20)

The share-link importer now defaults generic socks:// to SOCKS5 and supports v2rayN's legacy Base64 user:password@host:port form. Explicit SOCKS4/4a/5/5h variants remain distinct. Legacy v2rayN links do not encode a SOCKS4 variant.


### HTTP/HTTPS proxy URI update (2026-12-20)

HTTP proxy URLs now default to port 80/tls=false; HTTPS proxy URLs default to port 443/tls=true. Explicit tls query values override the scheme default.


### Shadowsocks URI robustness update (2026-12-20)

SS URI parsing now validates non-empty bounded method/password credentials, accepts case-insensitive schemes, and covers IPv6 and colon-containing passwords while retaining the SIP002 Base64 and SIP003 plugin formats.


### ShadowsocksR validation update (2026-12-20)

SSR links now accept case-insensitive scheme spelling and reject empty, overlong or control-bearing method/password values while preserving prior format defaults and query decoding.


### URI userinfo compatibility update (2026-12-20)

Trojan/Hysteria2/AnyTLS auth now preserves complete userinfo, including raw colon separators. AnyTLS defaults to port 443 and supports insecure=1 normalization. TUIC and HTTP/SOCKS retain separate username/password fields.


### NaiveProxy URI update (2026-12-20)

Naive HTTPS/QUIC links now default to port 443, preserve transport type and QUIC marker, and follow v2rayN's userinfo split-before-decode behavior. Single-component userinfo is treated as password-only.


### Juicity URI update (2026-12-20)

Juicity links now validate UUID/password and port, default congestion to bbr, normalize insecure and peer/SNI aliases, and validate 32-byte Base64/hex certificate-chain pins. No QUIC connection or certificate verification is attempted.


### Share-link subscription robustness update (2026-12-20)

Share-link lists now handle BOM markers on individual lines and in decoded Base64 subscriptions, CRLF/LF, comments and blank lines. Base64 subscription support remains local decoding only; no subscription URL is fetched.


### NPVS Gen-2 audit progress (2026-12-21)

The maintained MIT reference pins Gen-2 method byte values as 0=recipient-private-key, 1=creator passphrase, 2=AppKey. The importer supports only method 1 and now reports methods 0/2 distinctly. It also distinguishes its 2,000,000-iteration PBKDF2 work ceiling from the source-format structural ceiling. Synthetic tests cover AEAD tampering, field-table flags/duplicates and 0/32-byte trailer boundaries. See [MOBILE_FORMAT_RESEARCH.md](MOBILE_FORMAT_RESEARCH.md); local verification remains pending.
## Mihomo v1.19.34 field-level completion batch 1

The active batch is Mihomo-only; sing-box, Xray, VPN-format expansion and mobile formats remain deferred. The v1.19.34 audit and implementation now cover:

- REALITY Raw URL-safe Base64 32-byte keys, empty/inert behavior, VLESS/VMess/Trojan admission, optional-TLS requirements, security-mode exclusivity, and nested XHTTP download-settings.
- ECH enable-gated standard Base64 decoding (including CR/LF tolerance), query-server-name validation for enabled DNS discovery, and the source behavior that parsing is independent of whether TLS is enabled.
- VLESS encryption selector grammar, Raw URL-safe Base64 key lengths (X25519/ML-KEM), required key presence and padding syntax/bounds. This is structural validation, not cryptographic ML-KEM public-key validation.
- Hysteria v1 Base64 auth and raw auth-str fallback/precedence; Stash obfs-protocol override; typed up-speed/down-speed overrides; exact StringToBps units and nonzero rates; comma-separated port/range syntax; zero/default hop interval; signed receive-window bounds; fast-open/MTU booleans; explicit empty ALPN; and client certificate/private-key pairing. CA and CA-string are rejected because they are not fields in the tagged HysteriaOption struct.
- WireGuard standard Base64 32-byte private/public/preshared keys; CIDR AllowedIPs string-sequence form; endpoint host/port; three reserved bytes; MTU default/limits; nonnegative workers; keepalive/refresh interval bounds; and IP-stack mode/congestion-controller allowlists. Empty/null peers fall back to the simplified top-level endpoint, while nonempty peer arrays remain structured profile data. In multi-peer mode, top-level embedded pre-shared-key/reserved values are ignored by Mihomo and are not validated as active peer settings. The gVisor mode additionally requires Mihomo's with_gvisor build tag.
- AmneziaWG nested key allowlist, legacy-default/version 1/2 versus v3 field gates, H1-H4 decimal/range syntax with default-header substitution and overlap rejection, v3 header-key length, v3 range fields and booleans, null-disabled semantics, and structured source preservation.

Regression tests have been committed for these increments, but all batch-1 local verification remains pending: focused tests, formatting, full workspace tests, warning-denied Clippy and native Mihomo validation. M1-30 is a schema baseline only. Semantic parsing of AmneziaWG I1-I5/J1-J3 generator strings and the complete JC/JMin/JMax/S1-S4 protocol-specific bounds remain open for the next Mihomo batch. A generic OptionEntry retaining a value is not evidence that Mihomo validates or executes that field.


## Mihomo v1.19.34 AmneziaWG generator audit — batch 2

| Field group | Source behavior audited | Importer disposition | Verification |
|---|---|---|---|
| I1-I5, legacy (versions other than 3) | Legacy `device_v1/awg.ParseTagJunkGenerator`; supported tags `b`, `c`, `t`, `r`, `rc`, `rd`, `wt`; each nonempty I field is parsed independently and appended in fixed field order | Version-aware strict parser; sparse legacy fields accepted | Local tests pending |
| I1-I5, v3 | `device.newObfChain`; supported tags `b`, `t`, `r`, `rc`, `rd`, `d`, `ds`, `dz`; indexed packet slots may be sparse | Separate v3 grammar; v3 sparse slots preserved | Local tests pending |
| J1-J3, legacy | Uses the legacy tag parser; each nonempty J field is parsed independently and appended in fixed field order; v3 does not expose these fields | Strict legacy parser; sparse legacy fields accepted; version gate retained | Local tests pending |
| Static bytes | Legacy accepts `0x`/`0X` and pads odd hex digit counts; v3 accepts lowercase `0x`, nonempty even-length hex only | Version-specific decoding grammar | Local tests pending |
| Counter/timestamp | Legacy counter and timestamp tags are unique; legacy timestamp/counter output is 8 bytes; v3 timestamp is 4 bytes | Duplicate and version-width checks | Local tests pending |
| Random and dynamic tags | Legacy `r`/`rc`/`rd`/ `wt`; v3 `r`/`rc`/`rd`/`d`/`ds`/`dz`; v3 has no legacy counter/wait tag | Unknown/unsupported tags and malformed specs rejected; bounded resource policy | Local tests pending |
| Jc/Jmin/Jmax and S1-S4 | Legacy nonnegative Jc, Jmin/Jmax order and equal-range increment; v3 uint32 junk values; v3 uint16 S1-S4 and 12-byte minimum with header protection; effective message-size ceilings and legacy size-collision rejection. MaxSegmentSize is 65,535 default/Android, 2,016 Windows, 1,700 iOS. | Target-specific segment bound plus explicit 4,096 junk-count/size resource ceilings; reversed ranges and unsafe effective packet sizes rejected | Implemented; local verification pending |

The parser changes and regression matrix are committed in `be4bcdd1`, `878680ab`, `1dda899f`, `da637fd8` and `f4e12042`. The pinned Mihomo branch selects v3 only for `version == 3`; every other integer selects legacy. No batch-2 verification is claimed until local test results are supplied.


Numeric follow-up commits: `f5773431`, `2d5f4aea`, `89794c30`, `5b46e128`, `6f9027e1`. The 4,096 junk count/packet-size limits are importer resource policy, not upstream protocol maxima. All batch-2 verification remains pending.


Additional M2 safeguards: total generated default junk is capped at 1 MiB per configured generation (`Jc × effective Jmax`); the legacy equal-Jmin/Jmax increment is included in that calculation. V3's 12-byte S1-S4 minimum applies only when the decoded HeaderProtectionKey is nonzero; an all-zero key disables header protection in the pinned device implementation. Target-boundary tests are compile-target aware. Commits: `af304ded`, `3d7216ba`, `a7621a19`, `f2bfe5d2`, `e8f77d75`, `7791f283`. Verification pending.


## Mihomo v1.19.34 TLSMirror embedded traffic generator — batch 3

| Area | Pinned runtime contract | Importer behavior | Verification |
|---|---|---|---|
| Key/time | Standard Base64 key decode ignores CR/LF; primary key is 32 bytes. TimeSpec uses uint64 nanoseconds and converts to signed time.Duration. | CR/LF-tolerant decode; exact key length; checked maximum delay for top-level and per-step time specs | Local tests pending |
| Generator lifecycle | Build returns nil when steps is absent/empty. | Empty steps accepted and do not restrict ALPN; nonempty steps validated | Local tests pending |
| HTTP request | Host may include a port; runtime uses URL.Host but sets HTTP Host to URL.Hostname(). Method/path are written as HTTP request fields. | Valid domain/IP with optional valid port; HTTP token method; origin-form path, plus OPTIONS `*` | Local tests pending |
| Headers | Ordered list of name/value/values; both value and values are appended by runtime. | Strict mapping, token header names, typed value(s), control-character rejection; preserve order and both forms | Local tests pending |
| Flow control | Next-step candidates carry int32 weights and zero-based target indices; runtime total is int32 and out-of-range targets terminate the generator. | Positive weights, bounded sum, target index within steps | Local tests pending |
| Wait/flags | WaitTime shares top-level TimeSpec; three step flags are booleans. | Checked uint64 arithmetic/duration conversion; bool fields use the source weak-bool decoder (booleans or integer zero/nonzero) | Local tests pending |
| ALPN/security modes | Carrier transport accepts only `h2`, `http/1.1` or empty ALPN; VMess security modes are mutually exclusive. | Validate effective ALPN from top-level or nested TLS config; reject TLSMirror combined with ShadowTLS, Restls, JLS or REALITY | Local tests pending |

Batch-3 implementation commits are recorded in the format status log. The 256-entry collection limits and per-string bounds are importer safety policy, not Mihomo protocol maxima.


Batch-3 follow-up: the entire validated `tlsmirror-opts` mapping is now preserved under the node option key `tlsmirror_opts`; a regression inspects nested steps and confirms a header can carry both `value` and `values`. VMess security-mode exclusivity is enforced across ShadowTLS, Restls, JLS, REALITY and TLSMirror even when REALITY/TLSMirror are not present together. Additional resource limits cover ALPN lists (32 entries), primary-key text (256 bytes), HTTP token/header names (256 bytes), and nested traffic strings. Local verification remains pending.


## Mihomo v1.19.34 common transports — batch 4

| Transport | Upstream contract | Importer disposition | Verification |
|---|---|---|---|
| HTTP | Method defaults to GET; `HTTPOptions.Path` is `[]string` (scalar strings fail decoding); empty path list defaults to /; path and header value slices are selected at runtime; Host header can override endpoint host | Require sequence path form, validate method/path/header values and Host/IDN, preserve full object and arrays; null/empty values follow zero/default semantics | Local tests pending |
| HTTP/2 | `HTTP2Options.Host` is a string list (scalar strings fail decoding); an empty list is replaced with www.example.com; runtime selects a host from the list | Require network h2; preserve raw h2_opts and ordered h2_hosts; keep normalized compatibility host projection | Local tests pending |
| WebSocket | Requires the WS network; path query ed overrides configured max early data and selects Sec-WebSocket-Protocol; Host header can override host/SNI | Preserve raw ws_opts; normalize successful ed overrides and remove all ed query pairs using Go-compatible query encoding; validate headers/host/path | Local tests pending |
| gRPC | Service name maps to a path; ping interval is seconds; max-connections/min-streams take precedence when max-connections is positive, otherwise max-streams is used; all-zero pool settings default to one connection | Remove unsupported grpc-mode; validate strings/numbers; allow all three pool fields together and preserve raw grpc_opts | Local tests pending |
| Unsupported fields | v1.19.34 VMess option structs contain no http-upgrade-opts or grpc-mode field | Keep unknown http-upgrade-opts opaque without setting a fake transport; reject grpc-mode as an unknown nested gRPC field | Local tests pending |

Explicit null option objects and struct fields are treated as zero/default values where the upstream Go decoder does so. M4 implementation commits are recorded in the coverage plan.


## Mihomo v1.19.34 TLS identity and client certificates — batch 5

| Field/context | Upstream contract | Importer disposition | Verification |
|---|---|---|---|
| fingerprint | SHA-256 certificate pin: remove colon separators, trim outer whitespace, hex-decode exactly 32 bytes | Validate active pins; allow YAML null or an empty string as no pin; reject the literal string "null", malformed length/hex and browser-profile labels | Local tests pending |
| client-fingerprint | Separate uTLS ClientHello profile; empty/none disables; random is special; remaining names are exact, case-sensitive registry keys | Match the v1.19.34 registry including modern and deprecated map entries; normalize weakly typed 360/360.0 to string 360 | Local tests pending |
| VLESS/VMess TLS | Certificate/client fingerprints are only used when the TLS option is enabled | Dormant fields remain preserved but are not validated or projected as active TLS settings | Local tests pending |
| Always-TLS protocols | Trojan, Hysteria, Hysteria2, TUIC, AnyTLS and TrustTunnel construct TLS | Validate their active certificate pins; validate client-fingerprint only where the source struct supports and consumes it | Local tests pending |
| Snell / Shadowsocks | ClientFingerprint is consumed by Snell shadow-tls/restls/jls obfs modes and Shadowsocks shadow-tls/restls/jls plugins | Project fp only for active modes; preserve inactive source values without activating a TLS profile | Local tests pending |
| Hysteria2 realm | Realm TLS is gated by RealmOpts.Enable | Validate pin and client-certificate pair only when enabled; preserve disabled options | Local tests pending |
| XHTTP download settings | Download TLS fields inherit the parent TLS setting unless DownloadSettings.TLS explicitly overrides it | Validate fingerprint, client-fingerprint and certificate pair only when the effective download TLS setting is enabled; a one-sided override is invalid after parent-value fallback | Local tests pending |
| Client certificate | Empty/null certificate and key mean no client certificate; one-sided material is invalid when the TLS context is active | Accept null/empty pairs, reject one-sided active pairs, do not read local paths or parse PEM | Local tests pending |
| Hysteria2 CA fields | Hysteria2Option has no per-proxy ca or ca-str fields | Reject these unsupported fields, consistent with the Hysteria v1 source schema | Local tests pending |


## Mihomo v1.19.34 Shadowsocks websocket plugins — batch 6

| Plugin/context | Upstream contract | Importer disposition | Verification |
|---|---|---|---|
| v2ray-plugin | Mode must be websocket; Host defaults to bing.com; Mux defaults true; TLS defaults false | Require explicit websocket mode; project host/path/mux/tls into plugin string with source defaults | Local tests pending |
| gost-plugin | Same websocket mode, Host and Mux defaults as v2ray-plugin | Add gost-plugin support using its own field allowlist; reject v2ray-only upgrade flags | Local tests pending |
| TLS fields | Fingerprint, client certificate, ECH, SkipCertVerify and NameCertVerify are consumed only when plugin TLS is enabled | Validate TLS shape always; validate pin, pair, name and ECH semantics only when TLS is active | Local tests pending |
| Headers | Map of HTTP header names to values | Validate token names, reject controls/CRLF, and cap count/value/aggregate size | Local tests pending |
| Boolean fields | Mihomo structure decoder weakly converts integer/unsigned values to bool; zero is false and nonzero true | Mirror integer/unsigned conversion; reject string and floating-point boolean coercion | Local tests pending |
| v2ray HTTP upgrade | V2rayHttpUpgrade and V2rayHttpUpgradeFastOpen exist only on v2ray-plugin options | Validate booleans and reject these keys on gost-plugin | Local tests pending |
| Plugin option preservation | Mihomo plugin options are structured source data, not just the normalized SIP003 string | Preserve original plugin-opts as plugin_opts alongside plugin | Local tests pending |
| Text fields | Upstream weak decoder can coerce numeric scalars to strings | Importer intentionally requires canonical string values for host/path/header/fingerprint text fields; this stricter boundary is documented | Local tests pending |

Maintainer verification follow-up — 2026-12-22: the first post-pull run found 15 failing Mihomo tests and 17 warning-denied Clippy findings. Follow-up commits corrected the identified transport/TLS/WireGuard regressions and malformed or semantically incorrect fixtures. These changes remain unverified until the maintainer reruns focused Mihomo tests, formatting, full workspace tests, Clippy and native Mihomo validation.

Second maintainer run — 2026-12-22: 85/95 Mihomo tests passed and workspace Clippy completed successfully. The remaining ten failures were traced to test fixture/expectation defects: a Hysteria2 parsed-value variable was overwritten; a Hysteria v1 ECH negative case did not enable ECH; REALITY/WireGuard negative cases generated duplicate YAML mapping keys; the WireGuard keepalive assertion used the source spelling instead of the normalized option key; the H2 negative fixture emitted literal \
 text; the XHTTP one-sided certificate case did not enable effective download TLS; the TLSMirror IPv6 host was not quoted as a YAML scalar; and the literal string "null" was incorrectly treated as an empty certificate pin. Follow-up test commits: `f94fa160`, `2c268b80`. Maintainer verification remains pending.

Fourth maintainer run — 2026-12-22: 94/95 Mihomo tests passed and workspace Clippy was clean. The last failure was a negative Hysteria2 fixture with `realm-opts.certificate` but no `enable: true`. Tagged Mihomo v1.19.34 only constructs Realm TLS config inside the `RealmOpts.Enable` branch, so disabled Realm certificate fields are inert. Updated the negative fixture to enable Realm and added a positive disabled-Realm lone-certificate case. Commits: `7882d41a`, `0b7e28d6`. Verification remains pending.
Third maintainer run — 2026-12-22: 93/95 Mihomo tests passed; one Clippy single-element-loop warning remained. The two failures were fixture/source-contract issues. Hysteria v1 negative fixtures duplicated baseline `up`/`down` keys when testing those same fields; the fixture builder now omits the conflicting baseline field. Hysteria2 descending port ranges are valid because the pinned constructor uses `utils.NewUnsignedRanges` and `NewRange` swaps reversed endpoints; comma/slash separators and empty entries are also accepted by that upstream parser. Added source-backed validation and regression cases for those semantics. The one-element fingerprint loop was replaced with a direct fixture. Commits: `de955f40`, `30f1d31d`, `7fee202b`, `ba51918` (28-range boundary). Verification remains pending.

Mihomo batch-2 source-contract correction — 2026-12-22: exact pinned legacy UAPI inspection showed I1-I5 and J1-J3 are handled independently: each nonempty field is parsed and appended, with no contiguity check. Sparse legacy fields are valid; the importer now accepts them and tests high-index-only and gap-containing cases. The Mihomo adapter dispatches to v3 only when `Version == 3`; all other integer values use legacy, so the importer no longer restricts version to 0–3 and now tests versions 4 and -1. Commits: `15c09ad8`, `053098ee`, `927655e5`, `b6071857`, `4f0c505b`, `eca7a39d`. Maintainer verification remains pending.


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


## Maintainer-directed Mihomo checkpoint — 2026-12-22

- **M1-01–M1-30: marked passed at the maintainer's explicit direction.** The last test output shared before that instruction was 94/95, followed by the Realm certificate-fixture correction and a positive disabled-Realm regression. No subsequent clean 95/95 output was supplied in chat, so this is a maintainer-directed acceptance status rather than an independently observed final test run.
- **M2–M6: implementation/audit work continued.** Source-backed corrections now cover AmneziaWG null/default and inactive-v3-range semantics; TLSMirror inactive options, null defaults, ALPN and host/header validation, and VMess active security-mode exclusivity; XHTTP parent/download null defaults, TLS inheritance, certificate/profile fallback and download security-mode exclusivity; and numeric weak-boolean activation for Shadowsocks websocket-plugin TLS. The unsupported nested XHTTP download receive-buffer field was removed and its test moved to parent XHTTP options.
- **M2–M6 maintainer verification remains pending.** Pull the current `main`, run formatting, the Mihomo crate tests, full workspace tests and warning-denied Clippy, then run native Mihomo validation. Do not mark M2–M6 passed or begin sing-box until the maintainer reports those results.



XHTTP header Host validation compile correction — 2026-12-22: `valid_xhttp_headers` now binds each mapping key to a local `name` before checking its value. This keeps the case-insensitive Host-specific hostname validation inside the key's lexical scope and removes the unresolved-name compiler error. The regression fixture now includes a valid XHTTP Host override and the invalid-input set includes a Host value containing whitespace. Upstream schema remains pinned to Mihomo v1.19.34 `XHTTPOptions.Headers map[string]string` / `XHTTPDownloadSettings.Headers *map[string]string` in `adapter/outbound/vless.go`. Commits: `1ce1c6a4`, `1170fdda`. Maintainer verification pending.

## Mihomo v1.19.34 AnyTLS outbound — batch 7

Pinned to Mihomo v1.19.34 `adapter/outbound/anytls.go` (`AnyTLSOption`, `NewAnyTLS`), `shadowtls.go`, `restls.go`, `jls.go`, `ech.go`, `common/structure/structure.go`, and `transport/anytls/client.go` (checked 2026-12-22). OpenCode workflow branch reported agent-run focused AnyTLS tests (7), Mihomo crate tests (108), formatting, workspace all-targets/all-features tests, and warning-denied workspace Clippy. These results are not independently verified on the integrated main branch. Native Mihomo validation was not run; maintainer verification remains pending. The audit corrected inert REALITY preservation, private-key retention, and upstream constructor/default semantics.

| Check | Field / behavior | Importer disposition | Verification |
|---|---|---|---|
| M7-01 | Required password | Require non-whitespace string; reject missing/null/wrong type/whitespace-only | Integrated on main; maintainer verification pending |
| M7-02 | Password preservation | Keep exact source string in `secret`; never trim; omit plaintext from options and diagnostics | Integrated on main; maintainer verification pending |
| M7-03 | TLS baseline | AnyTLS TLS activation is inherent; an extraneous `tls` field never gates TLS validation and is retained opaquely rather than silently discarded | Integrated on main; maintainer verification pending |
| M7-04 | ALPN container | Accept absent/null or string sequence; reject scalar/mixed types | Integrated on main; maintainer verification pending |
| M7-05 | ALPN empty/default | Preserve explicit `[]`; omit absent/null using shared source defaults | Integrated on main; maintainer verification pending |
| M7-06 | ALPN element bounds | Cap at 32 entries and 255 bytes per element; reject controls; no invented allowlist | Integrated on main; maintainer verification pending |
| M7-07 | SNI | Validate string/null hostname and preserve explicit source value | Integrated on main; maintainer verification pending |
| M7-08 | ECH shape | Reuse pinned ECH schema validator and enable-gated config decoding; preserve object | Integrated on main; maintainer verification pending |
| M7-09 | ECH query-server-name | Reuse hostname validation when DNS discovery is active; preserve source field | Integrated on main; maintainer verification pending |
| M7-10 | ECH/TLS activation | ECH is validated in inherent AnyTLS TLS context regardless of `tls` field | Integrated on main; maintainer verification pending |
| M7-11 | ShadowTLS options | Validate nested schema; inactive only when password empty and version zero; preserve active/inert object | Integrated on main; maintainer verification pending |
| M7-12 | ResTLS options | Validate nested schema/version-hint/script bounds; active when any string nonempty; preserve object | Integrated on main; maintainer verification pending |
| M7-13 | JLS options | Validate nested username/password schema; inactive only when both empty; preserve object | Integrated on main; maintainer verification pending |
| M7-14 | Security-mode activation | Count only active ShadowTLS/ResTLS/JLS configurations; empty/null objects remain inert | Integrated on main; maintainer verification pending |
| M7-15 | Security-mode exclusivity | Reject more than one active camouflage mode; accept single-mode combinations | Integrated on main; maintainer verification pending |
| M7-16 | REALITY incompatibility | Reject active REALITY; accept and preserve empty/null/empty-public-key inert object without enabling REALITY | Integrated on main; maintainer verification pending |
| M7-17 | Client fingerprint type | Require tagged string/null shape with pinned M5 weak 360 normalization | Integrated on main; maintainer verification pending |
| M7-18 | Client fingerprint registry | Reuse exact v1.19.34 case-sensitive registry and `none`/empty omission behavior | Integrated on main; maintainer verification pending |
| M7-19 | Certificate fingerprint type | Validate string/null and keep separate from client-fingerprint selector | Integrated on main; maintainer verification pending |
| M7-20 | Certificate fingerprint semantics | Reuse SHA-256 pin decoder; validate as active because AnyTLS TLS is always active | Integrated on main; maintainer verification pending |
| M7-21 | skip-cert-verify | Require boolean/null; project typed normalized insecure value and omit null default | Integrated on main; maintainer verification pending |
| M7-22 | name-cert-verify | Validate bounded control-free hostname and preserve separately from SNI | Integrated on main; maintainer verification pending |
| M7-23 | Client certificate | Require string/null source shape; preserve PEM/path as opaque sensitive option | Integrated on main; maintainer verification pending |
| M7-24 | Private key | Require string/null source shape; retain PEM/path in normalized option entries | Integrated on main; maintainer verification pending |
| M7-25 | Client certificate pairing | Enforce both-or-neither using exact byte nonemptiness; null/empty are unset, whitespace is provided | Integrated on main; maintainer verification pending |
| M7-26 | UDP flag | Require boolean/null and preserve typed normalized option | Integrated on main; maintainer verification pending |
| M7-27 | Client metadata | Require bounded control-free string (1,024 bytes) and preserve explicit empty versus absent | Integrated on main; maintainer verification pending |
| M7-28 | Idle-session check interval | Validate signed Go-int input and safe nanosecond conversion; preserve negative/zero values and omit null default | Integrated on main; maintainer verification pending |
| M7-29 | Idle-session timeout/minimum | Validate timeout and minimum as signed Go ints independently; preserve negative/zero values, apply only the 4,096 upper resource bound to minimum sessions, and impose no cross-field constraint | Integrated on main; maintainer verification pending |
| M7-30 | Disable-reuse and retention | Validate boolean/default behavior and preserve every accepted AnyTLS field without secret leakage | Integrated on main; maintainer verification pending |


### Mihomo final-coverage phase (M9–M17)

M1–M8 are the completed importer implementation batches. The remaining audit is tracked in `IMPORTER_COVERAGE_PLAN.md` under **Phase MH-FINAL**. M9 begins with the v1.19.34 Shadowsocks outbound core schema; M10 covers remaining plugin families; M11 SSR; M12 SOCKS/HTTP; M13–M16 close protocol-specific, shared-field, TLS/transport and registry disposition gaps; M17 performs exact-version native differential validation and final matrix reconciliation.

Do not label Mihomo fully covered until every admitted protocol/field has a documented disposition and importer verification is separated from native Mihomo validation and Proxyctl runtime adapter support. M1–M8 passing importer tests does not establish native validation for every option.


### M9 Shadowsocks core — implementation checkpoint (2026-12-22)

| Area | Current disposition |
|---|---|
| Cipher names | Exact case-sensitive v1.19.34 sing-shadowsocks2 v0.2.8 method registry validated; classic AEAD, stream, 2022 names and `none` passthrough covered. `none` is unencrypted and does not require a password. |
| Password bytes | Encrypted methods reject exact-empty passwords and preserve whitespace-only values; registered `none` accepts missing/null/empty/whitespace password because the source passthrough ignores it. No key derivation or cipher initialization. |
| UDP / UDP-over-TCP | Optional bool scalar types checked; weak integer-to-bool compatibility follows shared Mihomo decoder. |
| UDP-over-TCP version | Integer scalar shape checked; source default/current/legacy numeric values still pending dependency-constant confirmation. |
| Plugin options / client fingerprint | Deferred to M10; no plugin validation claim from M9. |
| BasicOption / dialer metadata | Deferred to M14. |
| Native Mihomo validation | Not run/reported; importer tests are not native validation. |

Implementation commits: 3c2dba7f, 103d33d6. Maintainer local tests pending.


### M10 plugin-family implementation checkpoint (2026-12-22)

| Plugin family | Current disposition |
|---|---|
| v2ray-plugin / gost-plugin | Prior M6 coverage; retained, not reimplemented here. |
| simple-obfs | Only pinned dispatch name obfs accepted; option key allowlist/mode validation remains in place. Null/default and host behavior still needs final audit. |
| ShadowTLS | Expanded to option struct fields: host/password/version/fingerprint/certificate/private-key/skip-cert-verify/name-cert-verify/ALPN; constructor version range and typed nested values checked. |
| Restls / JLS | Prior coverage retained; no claim of new implementation in this slice. |
| kcptun | Complete option-key allowlist and scalar categories checked; structured plugin_opts preserved; normalized udp-over-tcp forced true; constructor's permissive mode/crypt fallback behavior retained. |
| Missing plugin-opts | Rejected for constructors that require a meaningful option struct; kcptun may use zero-value defaults. |
| Unsupported simple-obfs aliases | obfs-local and simple-obfs are no longer normalized into obfs. |
| Native Mihomo validation | Not run/reported. |

Commits: fd14d63e, a1ec6e34, 2a278ced, 7caa646e, c788d54e, 4dedbccc, a40617bb. Maintainer local tests pending.


M10 follow-up: ShadowTLS host is optional; version absent/null defaults to 2, quoted numeric strings are accepted, and malformed containers are rejected. See commits adbf4562 and 702af8d8. Maintainer verification pending.


### Mihomo M11 ShadowsocksR checkpoint (2026-12-22)

Mihomo v1.19.34 SSR importer validation now follows `ShadowSocksROption` and the tagged constructor registries. It admits the exact `none`→`dummy` compatibility plus the registered stream ciphers, rejects AEAD methods for SSR, validates the exact protocol and obfs identifiers, and preserves optional parameters. Empty/absent/null password values remain accepted because the constructor does not enforce nonempty credentials. UDP is validated as a weakly decoded boolean; `uot` is not a member of the tagged SSR option struct. Commits: `09c07ca1`, `9c77a443`, `d8021c14`. Maintainer verification pending; native Mihomo validation is not claimed.


M11 typed-preservation follow-up: SSR's structured option entries retain bool/null/string values without stringification. `uot` remains opaque source data and is not claimed as a Mihomo SSR constructor field. Commits: `b510bde0`, `59527d96`, `2457503d`.


M11 UDP scalar follow-up: integer zero/nonzero values normalize to boolean false/true, explicit null remains preserved as null, and omitted UDP retains the source false default. Commit: `4ea93c5a`.


M11 follow-up commits — 2026-12-22: `aa37a239` fixes the SSR credential match-arm syntax; `4ea93c5a` normalizes non-null weakly decoded UDP values to bool while retaining explicit null; `6ad9be89` and `af65cab1` apply formatting to the validator and regression assertions. These changes are included in the pending maintainer verification set.


M11 null UDP fixture correction (2026-12-22): the maintainer's first run exposed an overbroad test assumption. The pinned SSR field is a Go bool and the importer decoder does not admit explicit YAML null for `udp`; null parameter strings remain accepted as zero-value strings. The fixture now tests null protocol/obfs parameters with UDP omitted, and separately expects `udp: null` to be skipped. This is a decoder admission distinction, not a change to the SSR constructor. Regression correction: `cc702625`. Maintainer rerun pending.


## Mihomo v1.19.34 M11–M12 outbound disposition — 2026-12-22

| Protocol | Source fields / constructor behavior | Importer disposition | Verification |
|---|---|---|---|
| ShadowsocksR (M11) | BasicOption plus name/server/port/password/cipher/obfs/obfs-param/protocol/protocol-param/udp; stream-cipher-only constructor, exact protocol/obfs registries; no UOT field | Constructor registry and parameter schema validation landed; preserve typed values and secret redaction; empty password follows constructor behavior | Maintainer reports corrected focused SSR test passed; native Mihomo validation remains M17 |
| SOCKS5 (M12) | BasicOption plus name/server/port/username/password/tls/udp/skip-cert-verify/name-cert-verify/fingerprint/certificate/private-key; auth object only when username is nonempty; UDP false by default; TLS ServerName=server | Dedicated validator and regressions cover credential activation, secret redaction, weak bools, active/inactive TLS, SHA-256 pin and client-cert pair semantics, endpoint-derived TLS name and SOCKS UDP behavior | Maintainer-verified: focused regressions, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed; native Mihomo validation remains M17 |
| HTTP(S) (M12) | BasicOption plus name/server/port/username/password/tls/sni/skip-cert-verify/name-cert-verify/fingerprint/certificate/private-key/headers; Basic auth only when both credentials are nonempty; SNI defaults to server; no UDP field | Dedicated validator and regressions cover Basic-auth activation, secret redaction, weak bools, active/inactive TLS, pin/keypair semantics, SNI, safe CONNECT headers and precedence; UDP is not promoted to capability | Maintainer-verified: focused regressions, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed; native Mihomo validation remains M17 |

M12 notes: SOCKS5 UDP ASSOCIATE resolves unresolved destination names locally; it is not a remote-DNS selector. HTTP headers are a string-to-string map and can override generated CONNECT headers according to constructor order. Null map values are rejected by the pinned structure decoder; null map itself leaves the zero-value nil map. Shared BasicOption/dialer behavior is deferred to M14.


M12 follow-up: SOCKS5/HTTP bool fields use Mihomo's weak bool conversion for `tls` and `skip-cert-verify`; SOCKS5 also uses it for `udp`. Non-null integer values normalize to booleans. Certificate `fingerprint` is a SHA-256 pin, not a client fingerprint; active TLS validates it and requires client certificate/private-key to be paired. Inactive TLS metadata is retained without active pin/pair semantics. The importer deliberately requires canonical strings for credential/TLS/header string fields despite Mihomo's broader weak numeric-to-string decoder; this stricter policy is documented. **Maintainer verification passed on 2026-12-22:** focused regressions, formatting, full workspace all-target/all-feature tests and warning-denied Clippy. Native Mihomo validation remains M17.


### M13 protocol-specific outbound audit — initial inventory (2026-12-22)

| Slice | v1.19.34 source families | Existing importer entry points | Status |
|---|---|---|---|
| M13-A | Trojan, Hysteria v1/v2, TUIC | valid_trojan_fields, valid_hysteria_fields, valid_hysteria2_fields, valid_tuic_fields | Current implementation increment maintainer-verified on 2026-12-22: Hysteria2 hop-interval normalization and TUIC empty-token UUID/password fallback focused regressions, full Mihomo all-feature tests, workspace all-target/all-feature tests and warning-denied Clippy passed; full Trojan/Hysteria/TUIC field-level reconciliation remains open |
| M13-B | Snell, Mieru, SSH | valid_snell_fields, valid_mieru_fields, valid_ssh_fields | Audit pending |
| M13-C | OpenVPN, WireGuard/AmneziaWG | valid_openvpn_fields, valid_wireguard_fields, Amnezia validators | Audit pending |
| M13-D | AnyTLS, MASQUE | valid_anytls_fields, valid_masque_fields | Audit pending |
| M13-E | TrustTunnel, ShadowQUIC, Sudoku | valid_trusttunnel_fields, valid_shadowquic_fields, valid_sudoku_fields | Audit pending |
| M13-F | Cross-protocol preservation/dispatch | parse_proxy, normalized_options, protocol exclusion/preservation lists | Audit pending |

Existing validator/test presence is not completion evidence. Each slice must reconcile all v1.19.34 option tags, constructor behavior, weak/null decoding, secret handling and normalized-vs-source-native preservation. M14 owns shared BasicOption/dialer semantics; M15 owns cross-protocol TLS/transport interactions; M17 owns exact-version native validation.

M13-A initial finding: Hysteria v1/v2 may use a Ports range without a fixed Port. Since ProxyNode requires a single non-zero port, the importer now explicitly explains why these entries are skipped rather than inventing an endpoint. Regression added for both variants; maintainer verification pending. Commit: 88fabd0890f5987dbd9c1f58e783887bf0652027.

M13-A implementation note: Hysteria v1/v2 and TUIC constructor-contract regressions added; Hysteria port-hopping-only entries now receive an explicit non-flattenable endpoint diagnostic. Maintainer verification pending. Commits: 88fabd0890f5987dbd9c1f58e783887bf0652027, d22a304a6735cef7a4cb5c8c8bea03f036fe237c, a1b9cf9f7deb8e132a8148fa4eba8e5a612bce8.

M13-A Hysteria2 `hop-interval` was corrected against v1.19.34 `common/utils/range.go` and `adapter/outbound/hysteria2.go`: zero selects the constructor default, reversed endpoints normalize, and single-range parsing trims bracket/space wrappers. Regression now covers zero, zero-start, reversed, ordinary and empty/default values; malformed/multi-range input remains rejected. Commits: `a330774e`, `453081a8`, `496fa2e3`; maintainer verification pending.

M13-A TUIC credential selection now matches the v1.19.34 constructor's non-empty-token branch: empty/null token falls back to UUID/password, while non-empty token is exclusive. Regression asserts the UUID identity and password secret survive. Commits: `9e32b24c`, `f0852ed5`, `48e60822`; maintainer verification pending.


### M13-A verification checkpoint and M14 shared-option audit — 2026-12-22

M13-A current implementation increment is maintainer-verified: the focused Hysteria2 hop-interval normalization and TUIC empty-token fallback regressions passed, followed by the full Mihomo all-feature suite, workspace all-target/all-feature suite and warning-denied Clippy. The stale test fixture that classified a reversed Hysteria2 hop range as invalid was corrected to match Mihomo's range normalization. This checkpoint does not close the complete M13-A field audit or M13-B through M13-F. Native binary validation remains M17.

M14 source facts (Mihomo v1.19.34 adapter/outbound/base.go): BasicOption embeds tfo bool, mptcp bool, interface-name string, routing-mark int, ip-version DNSPrefer and dialer-proxy string. DialerForAPI, TunnelForAPI and ProviderName are excluded from YAML structure decoding. BaseOption consumes name/address/type/provider name/UDP; Base.DialOptions applies interface, nonzero routing mark, IPv4/IPv6 preference, TFO and MPTCP. NewDialer chooses the internal API dialer first, then a named proxy dialer for non-empty dialer-proxy, otherwise a direct dialer. Existing importer tests cover only part of these semantics (dialer-proxy, interface/routing/TCP flags and IP-version). M14 must audit all accepted outbounds, source decoder weak/null behavior, UDP defaults/field presence, name/provider/address/port coercion, and preservation. The importer must not resolve proxy references or instantiate/activate dialers.


M14-B1 finding (2026-12-22): Mihomo v1.19.34 constant.DNSPrefer implements encoding.TextUnmarshaler and lowercases input before looking up dual/ipv4/ipv6/ipv4-prefer/ipv6-prefer. The importer previously admitted only lowercase spellings, rejecting mixed/uppercase spellings that Mihomo accepts. The validator now compares the five recognized values case-insensitively while retaining the original source spelling in the option archive; unknown strings remain rejected rather than inheriting Mihomo's decoder fallback to dual. Added positive regressions for mixed/uppercase spellings and retained the unknown/type negative cases. Commits: 90d985a48e137992e74ccbe8ef26adfd74019b29, 0eb0bd9ddf00caa084b633c5144fc292630d22d1. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.


M14-B2 finding (2026-12-22): Mihomo v1.19.34 common/structure/structure.go returns immediately for nil input before decoding the destination field, so explicit YAML null leaves the struct's existing zero/default value unchanged. The shared outbound importer had rejected null for UDP, dialer-proxy, interface-name, routing-mark, tfo, mptcp and ip-version. Validation now ignores null for these shared fields while retaining the original null in the structured source-option archive; malformed non-null values remain rejected. Added a VLESS regression asserting the node remains importable and all seven source nulls remain archived as null. Commits: 67534ae1b676f72f8074e73ff6659bbc1d7e00cd, b8f7c443928b39886ee74d6e6b2ae13706369a7e. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.


M14-B3 finding (2026-12-22): adapter/parser.go constructs the v1.19.34 structure decoder with WeaklyTypedInput=true for every outbound. Its bool decoder accepts bool values and signed/unsigned integer values (zero=false, nonzero=true), but does not accept strings or floats. The shared UDP, TFO and MPTCP validators now use the same bool conversion contract for all relevant outbound protocols; null remains ignored as recorded in M14-B2. Regression coverage verifies integer 1/0 acceptance and source-type archival, while quoted string booleans and YAML string-like values remain invalid. Commits: 72b8155dea5adfadadaa72e1fd11c2f2d3015010, 94f9af6528665b302a99fb15b9e4fb18c00a105d. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.


M14-B3 fixture correction (2026-12-22): maintainer testing found three stale negative assertions after the shared weak/null decoder parity changes. The pinned structure decoder accepts integer `1` as boolean true and skips explicit null values, leaving zero-value defaults intact. Updated the dialer-proxy null regression to expect a valid node with no active dialer-proxy option, the UDP integer regression to expect normalized `true`, and the ShadowsocksR null-UDP regression to expect a valid node with UDP left at its zero-value false default. Malformed non-null string/container inputs remain negative. Test-only commit: `15e194e499e4a0a8079f567b09ba43bc40a50e98`. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.


M14-B3 assertion correction (2026-12-22): the importer intentionally preserves source-native values in `ProxyNode::option`; Mihomo's weak decoder acceptance is a validation/compatibility rule, not a request to rewrite the archived source YAML. Therefore explicit null remains present as JSON null in the option archive, and integer `1` remains JSON number `1` rather than being rewritten to boolean true. Corrected the three assertions accordingly: dialer-proxy null, UDP integer 1, and ShadowsocksR UDP null. This preserves the distinction between source representation and Mihomo's decoded runtime value. Commit: `3782fcdd07bfefcf15004f66a875b64bfdc677d8`. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.

M14-B4 routing-mark follow-up: the source field is Go int, not uint32. The v1.19.34 weak decoder accepts integer/unsigned/float values and base-0 numeric strings; importer validation now follows those scalar forms and preserves the original YAML scalar representation. Negative and above-uint32 values are no longer rejected solely by an invented range. Malformed strings and containers remain invalid. Regression and implementation commits: f407e28b, 0cbc30d8, 40530650, 15bd5855, d9376f93. Maintainer verification pending; runtime/kernel interpretation remains out of scope. The current parser intentionally does not implement Go's base-0 underscore separators; a quoted `1_000` remains rejected and is covered as a strict-importer divergence.

M14-B5 UDP disposition across accepted Mihomo outbounds: copied option flag — VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, WireGuard, Snell, Mieru, TrustTunnel, MASQUE, AnyTLS, SOCKS5; declared but ignored by constructor — OpenVPN (Base UDP hardcoded true); constructor-enabled without a UDP YAML field — Hysteria, Hysteria2, TUIC, ShadowQUIC, Sudoku; constructor-disabled without a field — SSH (false), HTTP (false/default). The importer rejects UDP on field-less types as a stricter protocol allowlist; the pinned native structure decoder ignores unknown keys unless a struct declares a remain field. The HTTP regression covers this importer-specific boundary, not a native decoder error. Commits: 7bf4b3f6, 4a4accad. Maintainer verification pending.

M14-B6 endpoint coercion disposition: `server` and optional `name` are canonical-string-only in the importer; a non-string name is rejected (not silently dropped). Port accepts positive decimal integer, decimal string or integral float in the u16 range. This is intentionally narrower than Mihomo's weak decoder (numeric-to-string coercion and Go integer conversions) to avoid changing endpoint identity or accepting wrap/truncation. OpenVPN default port is 1194, Mieru port-range selects its first endpoint, and WireGuard uses a dedicated endpoint parser. New name/server regressions and existing port coercion/boundary tests are recorded in commits ff4b0c75, cb030e9b, 7827a42c, 5e2c4eda. Maintainer verification pending.

M14-B7 strict string policy: `interface-name` and `dialer-proxy` must be non-empty, control-free YAML strings. Numeric/float weak coercions and empty values are rejected intentionally; null follows upstream zero-value behavior and remains source-native in the archive. This is stricter importer admission, not a claim that Mihomo's weak decoder rejects those scalar types. Regression commit: 7289fe0f; maintainer verification pending. Numeric IP-version scalars are rejected rather than invoking Mihomo's unknown-text fallback to dual-stack; the importer requires one of the five explicit values.

M14-B8 aliases: Mihomo's decoder normalizes underscores to hyphens and matches field names case-insensitively. Shared option validation now covers those aliases for TFO, MPTCP, interface-name, routing-mark, IP version, dialer-proxy and UDP. Conflicting duplicate spellings are rejected as ambiguous; original source keys and scalar representations remain archived. Regression commits: c64f105b, 7c66d509. Maintainer verification pending.

M14-B9 inheritance inventory: source review of the exact v1.19.34 option structs confirms every outbound currently accepted by this importer embeds BasicOption: VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, WireGuard, Snell, SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku, OpenVPN, Hysteria, Hysteria2, TUIC, AnyTLS, SOCKS5 and HTTP. DialerForAPI, TunnelForAPI and ProviderName remain internal-only fields excluded by the `proxy:"-"` tags; no YAML provider-name override is admitted. Shared validation is centralized in normalized_options, which runs for every accepted node. The importer archives the named dialer-proxy reference but does not resolve group/proxy graphs or create a dialer. This inventory closes the source-struct inheritance question; it does not certify native runtime activation. Source pin: Mihomo v1.19.34 adapter/outbound/*.go and adapter/parser.go.

M14-B4 test-fixture correction: the first authored regression fixture had over-escaped Rust newline/quoted-scalar literals; corrected the source literals so YAML receives actual line breaks and quoted base-0 integer strings. Test-only commit: 5cab10ec3f0eb6d27df3cbb269cc7cf8de1bf498. Maintainer verification pending.

## M14 shared-field disposition matrix — 2026-12-22

| Field | Mihomo v1.19.34 source behavior | Importer disposition |
|---|---|---|
| `udp` | Per-outbound bool field; weak integer conversion; null leaves zero/default; constructor may copy, force true/false, or omit the field entirely | Validate field presence against the exact outbound option struct; weak bool integer inputs accepted; original scalar/null archived; reject unknown-field use |
| `tfo`, `mptcp` | BasicOption bool; weak integer conversion; only true adds dial options | Accept bool and signed/unsigned integer scalars; reject strings/floats; preserve source representation |
| `interface-name` | BasicOption string; weak numeric-to-string conversion; empty means no interface option | Require non-empty control-free string; null accepted; reject numeric coercion intentionally |
| `routing-mark` | BasicOption Go int; weak signed/unsigned/float/base-0 string conversion; only nonzero adds dial option | Validate Go-int scalar forms and preserve original source value; OS/kernel semantics remain outside importer |
| `ip-version` | BasicOption DNSPrefer TextUnmarshaler; case-insensitive recognized values; unknown text defaults to dual | Accept five explicit values case-insensitively; reject unknown and numeric values instead of silently defaulting |
| `dialer-proxy` | BasicOption string; weak numeric-to-string conversion; non-empty value selects named proxy dialer; empty selects ordinary dialer | Require non-empty control-free string; null accepted; preserve reference; never resolve graph or activate dialer |
| `name`, `server` | String fields; weak numeric-to-string conversion | Require canonical strings; reject non-string name/server rather than dropping or reinterpreting endpoint identity |
| `port` | Outbound-specific unsigned integer field, decoded with weak conversion | Require positive decimal integer/string or integral float in 1..=65535; reject wrapping/truncation and base-prefixed strings |
| `ProviderName`, `DialerForAPI`, `TunnelForAPI` | Internal fields tagged `proxy:"-"`; supplied by API options, not YAML | Never parse as user YAML fields or expose as importer settings |

This table describes importer parsing/preservation only. It does not assert that a parsed option is activated by Proxyctl or that the host OS/kernel supports the corresponding dial option. M14 implementation and regression slices remain maintainer-verification pending.

M14 maintainer verification update (2026-12-22): maintainer reports the Mihomo test suite (128 tests) and full workspace test suites passed, including the package/integration suites shown in the run. Workspace Clippy then found one `collapsible_if` lint in the shared normalized-key lookup; fixed on main in 476aef047c9863620720ca91126fdcffabcff359. Re-run formatting and warning-denied workspace Clippy after pulling this fix; M14 was subsequently closed after the maintainer reran the full check set successfully; see the M14 acceptance update below.


## Mihomo v1.19.34 outbound registry disposition — M16

The authoritative dispatch list is the `switch proxyType` in [adapter/parser.go at v1.19.34](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/parser.go). It registers 28 canonical types:

| Disposition | Types | Importer treatment |
|---|---|---|
| Standalone node mapping (20 protocol families) | `ss`, `ssr`, `socks5`, `http`, `vmess`, `vless`, `snell`, `trojan`, `hysteria`, `hysteria2`, `wireguard`, `tuic`, `shadowquic`, `ssh`, `mieru`, `anytls`, `sudoku`, `masque`, `trusttunnel`, `openvpn` | Parsed only when the required fields and source-specific constraints are satisfied. |
| Registered, not a standalone server/port node | `gost-relay`, `direct`, `dns`, `reject`, `rematch` | Skipped with a specific non-standalone disposition; no fabricated endpoint. |
| Registered overlay/service outbounds | `tailscale`, `zerotier`, `easytier` | Skipped because overlay identity, peer and route state do not fit a standalone `ProxyNode`. |

The pinned parser does not register `shadowsocks`, `hy2`, or `socks` as type aliases; importer acceptance was removed for these names. The canonical types are `ss`, `hysteria2`, and `socks5`. The upstream switch is also case-sensitive; the importer no longer lowercases type names, and uppercase spellings are rejected. Types absent from the switch—including Naive, Juicity, OpenConnect, standalone ShadowTLS, AmneziaWG, DNSTT, VayDNS, MasterDNS, ping-tunnel and chain labels—are not claimed as supported by this Mihomo version.

This registry table is distinct from the shared model's protocol enum, other runtime cores' registries, and share-link URI schemes. Registration alone does not mean a type is a standalone importable node.


**M14 verification:** maintainer reports the focused Mihomo tests, workspace all-target/all-feature tests, formatting, and warning-denied workspace Clippy passed after the final lint correction (2026-12-22). M14 is maintainer-verified; M15–M17 remain pending campaign verification.


## sing-box outbound registry evidence — SB-3 (maintainer-verified 2026-12-24)

The outbound inventory below is derived from the exact pinned include/registry.go files and their build-tag helpers, not from protocol enum presence or documentation page availability. A registered schema may be a build stub and does not imply the running binary includes the implementation.

| Type | v1.14.11 stable | v1.15.0-beta.5 prerelease | Importer disposition / SB-3 treatment |
|---|---|---|---|
| direct, block, bridge | Registered | Registered | Graph/system behavior; preserve in profile data, validate strict options, never flatten to a proxy node. Direct has common dialer options and rejects removed destination overrides; bridge has interface/bridge/table/rule fields; block uses empty StubOptions. |
| selector, urltest | Registered | Registered | Outbound groups, not standalone nodes. Validate nonempty unique member lists, references and selector default; URL-test duration/tolerance and constructor interval/idle-timeout relation. |
| socks, http, shadowsocks, snell, vmess, trojan, ssh, shadowtls, vless, anytls | Registered | Registered | Standalone proxy-node candidates; VLESS/VMess/Trojan/Shadowsocks are covered by SB-3.2, and Snell/SSH/SOCKS/HTTP/ShadowTLS/AnyTLS by SB-3.3. Hysteria/Hysteria2/TUIC schemas are implemented and source/diff-audited in SB-3.4. |
| naive | Registered through real or !with_naive_outbound stub | Same | Strict stable/beta schema is implemented in SB-3.3. TLS/QUIC and option validation are separate from whether the binary was built with with_naive_outbound; the stub does not imply runtime availability. |
| hysteria, hysteria2, tuic | Registered through real or !with_quic stub | Same | Schema remains registered in both builds; runtime availability depends on with_quic. |
| tor | Registered | Registered | Local Tor process/service outbound; no standalone ProxyNode mapping. Preserve profile data and skip with a precise reason. |
| shadowsocksr | Registered removed-type error stub | Same | Removed since sing-box 1.6.0; do not treat as a usable outbound. |
| wireguard | Registered removed-type error stub | Same | Removed since sing-box 1.13.0; WireGuard is endpoint-oriented. Do not flatten this type into a standalone outbound node. |
| tailcat | Not registered | Registered through real or !with_tailscale stub | Beta-only overlay outbound; preserve as profile data and do not flatten. |
| dns | Explicitly rejected as removed | Same | Deprecated and removed in sing-box 1.13.0; use route actions. |
| masque | Not registered as outbound | Not registered as outbound | MASQUE is endpoint-only in the pinned beta registry; keep endpoint handling in SB-4. |
| Unknown types / importer-only aliases | Not registered | Not registered | Reject or report as unsupported; never infer registration from a shared Protocol enum or URI scheme. |

Primary upstream references: [v1.14.11 outbound registry](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/registry.go), [v1.15.0-beta.5 outbound registry](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go), [stable QUIC registration](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/quic.go), [stable QUIC stubs](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/quic_stub.go), [Naive real registration](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/naive_outbound.go), [Naive stub registration](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/naive_outbound_stub.go), [beta Tailcat registration](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/tailscale.go), [beta Tailcat stub](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/tailscale_stub.go), [common outbound option structs](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/outbound.go), [group option structs](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/group.go), [selector constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/group/selector.go), [URL-test constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/group/urltest.go), [Tor option struct](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/tor.go), and [direct option struct](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/direct.go).

This is a registry disposition baseline, not a claim that every standalone protocol is fully maintainer-verified. SB-3.1 through SB-3.3 have implementation and static source/diff audits; Hysteria/Hysteria2/TUIC schemas are implemented and source/diff-audited in SB-3.4; SB-3.5 cross-protocol closure and maintainer Rust verification remain pending.


### SB-3.1 implementation notes — source/diff audit complete, maintainer verification pending

- Common dialer validation is now applied to recognized dialer-bearing outbound types using the selected schema track. Stable 1.14 accepts string detours; beta5 also accepts OutboundReference objects with a nonempty tag. Detours resolve against declared outbound tags and self-detours are rejected. Domain resolvers resolve against DNS server tags; network namespaces resolve against the declared network namespace list.
- Selector and URL-test are treated as graph nodes, not ProxyNode candidates. Their member lists must be nonempty, unique, and resolve to declared outbound tags; selector defaults must be members. Stable references are strings; beta5 also accepts the tagged object form. Self-referencing groups are rejected.
- direct, block, bridge, selector, urltest and Tor receive strict option allowlists and remain profile-only. Direct destination overrides and nonzero removed proxy-protocol settings are rejected. Tor is never launched by the importer. Skip diagnostics now explain why each non-node type is retained rather than flattened.
- Beta5 Tailcat outbound has a strict version-gated schema: required 32-byte server public/disco keys, optional private/pre-shared keys, DERP region/server exclusivity, DERP server string/object forms, TLS, HTTP-client options and common dialer references. Inline HTTP-client objects are not mistaken for named HTTP-client references. Tailcat remains profile-only; it is not flattened or activated.
- The parser's standalone outbound entry path now uses the same version-aware dialer validator as profile-level validation, so beta5 object-form detours are not rejected prematurely.
- Regression fixtures cover group missing/duplicate/self references, default membership and empty defaults, missing/self detours, resolver and network namespace references, stable/beta reference representations, direct/block/bridge/Tor strict fields, Tailcat keys/DERP conflicts/shorthand/inline HTTP clients and exact skip reasons.

Implementation commits: f5dd9ab (group/dialer reference validation), 0c45e34 and d4739a2 (group/reference regressions), 9530c1f (versioned detour parser correction), cf30686 and f2273f2 (explicit non-node dispositions), 0fc9f1a / 19ca40b / bc7e0fa / 0cd5d31 / 8390e83 (beta Tailcat schema and DERP refinements), and 8cacdfb (HTTP-client reference semantics). Source/diff audit found no duplicate top-level functions and confirmed the new validators are wired into profile validation. No Rust compilation or tests were run by the implementer; maintainer formatting, focused 1.14.11/1.15.0-beta.5 tests, full workspace tests and warning-denied Clippy remain pending.

Additional upstream references: [v1.14.11 selector options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/group.go), [v1.14.11 Tor options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/tor.go), [v1.14.11 direct options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/direct.go), [v1.14.11 bridge options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/bridge.go), [beta5 outbound references](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/outbound_reference.go), [beta5 Tailcat options](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/tailcat.go), [beta5 Tailcat outbound constructor](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/tailscale/tailcat_outbound.go), and [beta5 Tailcat DERP constructor](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/tailscale/tailcat_derp.go).


### SB-3.2 implementation notes — VLESS, VMess, Trojan and Shadowsocks

The standalone core outbound validators now use strict top-level allowlists and validate the protocol-specific nested options before a ProxyNode is created. Invalid protocol-specific entries remain individually skippable with diagnostics; graph-level reference errors remain profile-level failures.

- VLESS validates server/port, UUID string, flow enum, network list, outbound TLS, V2Ray transport, multiplex and packet encoding. Vision flow requires enabled TLS and no V2Ray transport. V2Ray QUIC transport requires enabled TLS, matching the tagged transport constructor.
- VMess validates server/port, UUID string, security enum/default, signed AlterId, global padding, authenticated length, network, TLS, packet encoding, transport and multiplex. Empty security defaults to auto in the constructor; empty packet encoding is accepted.
- Trojan validates server/port, password string, network, TLS, transport and multiplex. The constructor hashes the password directly; an empty string remains accepted as a string value.
- Shadowsocks validates the full outbound method enum, password/plugin/plugin_opts types, network, UDP-over-TCP boolean/object form and multiplex. Method none permits an omitted password. Non-none methods require a password. Shadowsocks 2022 passwords are decoded as colon-separated PSK lists with exact per-method key lengths; AES-2022 accepts multiple PSKs, while chacha20-poly1305 rejects multiple PSKs.
- Outbound multiplex validates protocol, integer stream/connection limits, padding and Brutal options. Brutal speed checks mirror the constructor only when multiplex is actually activated: 1 Mbps is the minimum integer Mbps value (125,000 Bps) and overflow is rejected. Shadowsocks UDP-over-TCP takes precedence and disables its multiplex dialer, so unused Brutal speed settings are not treated as active runtime constraints.
- Both pinned tags have the same core outbound option structs and constructor behavior. The beta5 TLS schema additionally accepts certificate_sha256 pins; stable 1.14.11 rejects that beta-only field. Beta5 object-form detours remain handled by the shared version-aware dialer validator.
- V2Ray transport options are strict per discriminator (HTTP, WS, QUIC, gRPC and HTTPUpgrade); QUIC's empty option object is preserved, and the outbound constructor explicitly requires TLS for QUIC. The QUIC build-tag stub remains a build-availability distinction, not a schema distinction.

Upstream references: [v1.14.11 VLESS options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/vless.go), [VMess options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/vmess.go), [Trojan options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/trojan.go), [Shadowsocks options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/shadowsocks.go), [V2Ray transport options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/v2ray_transport.go), [multiplex options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/multiplex.go), [UDP-over-TCP options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/udp_over_tcp.go), [VMess outbound constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/vmess/outbound.go), [VLESS outbound constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/vless/outbound.go), [Trojan outbound constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/trojan/outbound.go), [Shadowsocks outbound constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/shadowsocks/outbound.go), [QUIC TLS requirement](https://github.com/SagerNet/sing-box/blob/v1.14.11/transport/v2ray/transport.go), [mux Brutal conversion](https://github.com/SagerNet/sing-box/blob/v1.14.11/common/mux/client.go), [VMess UUID/security constructor](https://github.com/SagerNet/sing-vmess/blob/cfd88b812f47f27d6ddce378442e3066ea4573db/client.go), [VLESS UUID/flow constructor](https://github.com/SagerNet/sing-vmess/blob/cfd88b812f47f27d6ddce378442e3066ea4573db/vless/client.go), and [Shadowsocks 2022 PSK parsing](https://github.com/SagerNet/sing-shadowsocks2/blob/5a07ac6276e6750648e9b4698b562a8bb397307b/shadowaead_2022/method.go).

Implementation commits: 7f1960e (core outbound schemas), 049d146 / 69dcd91 / 184485a / e5219ea (positive/negative schema fixtures), 9bee5bf / 7543b48 / acf10c2 (UUID and 2022 PSK semantics), c6137cd / c022da5 (multiplex activation semantics), e00c6d1 (preserve per-entry skip behavior), and e9aafed (QUIC TLS constructor requirement). Static audit found no duplicate top-level functions and confirmed the parser guard, protocol validators, multiplex call sites and beta TLS pin gate are connected. Rust formatting, tests and Clippy remain unrun by the implementer and are deferred until SB-3 is complete.


### SB-3.3 secondary outbound schema coverage — implementation/static audit (2026-12-23)

| Protocol | Stable 1.14.11 | Beta 1.15.0-beta.5 | Validation / disposition |
|---|---|---|---|
| Snell | v4 and v6 | Same | Required version/PSK, v4 obfs versus v6 mode fields, user-key byte bound, reuse and network list; strict field/version conflicts rejected. |
| SSH | Same schema | Same schema | Optional password/private-key auth, listable private/host keys and algorithm preferences, port 22 default; private-key path conflicts and orphan passphrases rejected. Cryptographic key parsing and filesystem access remain native/runtime checks. |
| SOCKS | Same schema | Same schema | Versions 4/4a/5, credentials, TCP/UDP list and bool/object UDP-over-TCP with version bound. |
| HTTP | Base HTTP proxy schema | Versions 0–3 with HTTP/2/HTTP/3 option sets | Stable rejects beta-only fields. Beta version-specific timeouts, receive windows, stream limits and HTTP/3 packet/PMTU options are strict; HTTP/3 requires TLS and HTTP/2 path/Host conflicts are rejected. |
| ShadowTLS | Versions 1–3 | Same schema | TLS required/enabled; ECH only v2; v1 enforces constructor TLS 1.2 override. |
| AnyTLS | Same schema | Same schema | TLS required/enabled; idle-session durations, minimum idle count, metadata and TCP Fast Open incompatibility checked. |
| Naive | Stable TLS, stream/QUIC windows and UoT | Adds connection receive window and connection rotation interval | TLS required/enabled; constructor-unsupported TLS settings, receive-window units, headers and QUIC congestion enum checked. Beta-only fields rejected by stable. Runtime implementation is conditional on with_naive_outbound; real and stub registrations exist in both pinned tags. |

The schemas are applied to standalone parsing and profile-level outbound entries. Positive/negative synthetic tests cover all seven protocols, profile enforcement, field conflicts, constructor restrictions and stable/beta gates. Source evidence includes the tagged option structs and constructors: option/snell.go + protocol/snell/outbound.go; option/ssh.go + protocol/ssh/outbound.go; option/simple.go + SOCKS/HTTP outbound constructors; option/shadowtls.go + protocol/shadowtls/outbound.go; option/anytls.go + protocol/anytls/outbound.go and the pinned anytls/sing-anytls v0.0.11 client/session implementation; option/naive.go + protocol/naive/outbound.go; option/http.go for beta HTTP transport options; and include/naive_outbound.go / include/naive_outbound_stub.go for build-tag availability.

Implementation commits: 201edc8, 55747c4, b8030cb, 0eea41a, b762c8e, fd0f97e, ec8a917, 3263af8, 6aa1a10 and b031241. Static source/diff audit is complete; maintainer formatting, focused 1.14/1.15 feature tests, full workspace tests and warning-denied Clippy remain pending. Next: SB-3.4 Hysteria, Hysteria2 and TUIC.


### SB-3.4 QUIC outbound field audit (2026-12-24)

- **Hysteria:** `up`/`down` byte-rate values take precedence over `up_mbps`/`down_mbps` fallback values, so both forms may coexist. At least one effective positive rate per direction is required. Legacy deprecated receive-window/MTU fields are accepted only at their inert zero/false values; use the shared QUIC fields instead.
- **Hysteria2:** covers `server_ports`/hopping, bandwidth, Salamander and Gecko obfuscation, BBR profile, Chrome-parrot toggle, QUIC fields, and 1.14+ Realm rendezvous configuration. Realm references to named HTTP clients are resolved against root `http_clients`; inline HTTP-client objects remain supported.
- **TUIC:** validates UUID, password, congestion-control and UDP relay enums, `udp_over_stream` conflicts, heartbeat/network fields, TLS and QUIC fields.
- The three protocols are registered by the real QUIC build and by typed `!with_quic` stubs in both pinned tags. Import schema acceptance is independent of whether a particular binary was built with QUIC; no runtime availability is inferred.
- Port hopping ranges conflict with a nonzero `server_port`. Valid hop durations are retained when no port range is configured because the upstream option/constructor path accepts the inactive value.
- Regression fixtures cover valid/invalid fields, both version tracks, profile-level validation, Realm HTTP-client reference resolution, and the upstream Hysteria rate precedence.

SB-3.4 is source/diff-audited. The maintainer has not yet run the local Rust verification for the complete SB-3 phase; native sing-box binary validation remains a separate SB-7 task.


**SB-3.5 profile-level disposition:** Hysteria and Hysteria2 configurations with nonempty `server_ports` and Hysteria2 `realm` configurations are schema-validated, including their cross-references, but are not converted to standalone `ProxyNode` records because their source schema has no single concrete `server_port`. They remain in archived profile data with explicit skip reasons. This preserves the full range/Realm semantics and avoids inventing a fixed endpoint. Hysteria `auth_str` overrides `auth` in the upstream constructor; both source fields are retained. For Hysteria2 Realm port mapping, only an enabled mapping conflicts with IPv6; disabled options are inert and nonpositive mapping timers select defaults.


**SB-3 verification correction (2026-12-24):** Beta WireGuard peer tags use the 1.15 tag-selection mode and may omit `allowed_ips`; stable 1.14 retains the required legacy allowed-IP list. Mixed peer modes remain invalid. Hysteria2 Realm STUN validation accepts bare hostnames (with the default port), so negative fixtures must use malformed host/port syntax rather than an ordinary hostname. These corrections are committed but await maintainer reruns.


**SB-3 maintainer verification (2026-12-24):** the maintainer reports both pinned feature-track test suites, full workspace all-target/all-feature tests, formatting and warning-denied Clippy passed after commit `dadba4ba` corrected the WireGuard negative fixture. The fixture now uses an out-of-range peer port; omitting `allowed_ips` is valid in beta5's peer-tag selection mode. SB-3 is closed. Native validation remains deferred to SB-7.

## sing-box endpoint registry evidence — SB-4 (complete; maintainer-verified 2026-12-24)

The official endpoint overview lists WireGuard, Tailscale, OpenConnect, OpenVPN client/server, IKEv2 client/server, SSTP client/server and MASQUE client/server. Exact tagged registry source confirms the stable v1.14.11 registry contains five endpoint types: WireGuard, OpenConnect, OpenVPN client, OpenVPN server and Tailscale. Beta5 retains those five and adds IKEv2 client/server, SSTP client/server and MASQUE client/server. The importer registry gate follows these registered types, not whether a particular sing-box binary was built with an optional implementation.

**Build-tag distinction:** beta5's include/registry.go calls registration helpers for WireGuard, OpenConnect, OpenVPN, Tailscale, IKEv2 and SSTP. Each has a real implementation file and a complementary *_stub.go file. The stub still registers the same typed endpoint options but returns a runtime error stating that the feature is not included in the build. MASQUE is registered directly by masque.RegisterEndpoint and has no separate endpoint build-tag stub. Thus build tags affect runtime construction, not JSON type registration or importer schema admission.

**Shared envelope and preservation:** endpoint type is required and must be in the selected version's registry. Tag is optional, but a present tag must be a string; non-empty tags share one namespace across endpoint types and duplicates are rejected by the profile-reference validator. Endpoint objects are archived as source profile data, not flattened into ProxyNode or activated. SB-4.1 regression commit bcc063fb tests the exact stable/beta registry split, unknown/malformed envelopes, cross-type duplicate tags and equality of the archived endpoint array with the input.

The existing WireGuard, Tailscale, OpenConnect and OpenVPN client/server validators were reconciled with both pinned tags in SB-4.2, and SB-4.1–4.3 are maintainer-verified. Strict beta-only IKEv2, SSTP and MASQUE client/server schemas are implemented in SB-4.3–4.5. SB-4.6 closes endpoint listener/dialer detours, nested Tailscale dialers, DNS/namespace and certificate-provider references, route/preferred-route references and endpoint dependency cycles. Maintainer verification for SB-4.4–4.6 passed with the complete check set on 2026-12-24; SB-4 is closed.

Primary references: [official endpoint overview](https://sing-box.sagernet.org/configuration/endpoint/), [v1.14.11 endpoint registry](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/registry.go), [v1.15.0-beta.5 endpoint registry](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go), [IKEv2 real registration](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/ikev2.go), [IKEv2 build stub](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/ikev2_stub.go), [SSTP real registration](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/sstp.go), [SSTP build stub](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/sstp_stub.go), and [v1.15.0-beta.5 changelog](https://sing-box.sagernet.org/en/docs/changelog/).

### Existing endpoint differential — SB-4.2 (implementation/source audit and maintainer verification complete)

| Endpoint | v1.14.11 stable | v1.15.0-beta.5 | Importer disposition |
|---|---|---|---|
| WireGuard | Legacy peer AllowedIPs routing; no endpoint on_demand or peer tags | Adds on_demand and peer tag selection; peer-tag mode omits AllowedIPs and cannot mix with legacy AllowedIPs | Both schemas strict and version-gated. Explicit null AllowedIPs is rejected in beta5, matching its custom decoder; only omission selects peer-tag mode. |
| Tailscale | Original endpoint fields and shared dialer | Adds on_demand, custom DERP region/server selection, disable_control_derp_servers, and separate DERP/WireGuard dialers | Beta-only fields are version-gated. DERP server accepts Listable string/object/array forms, typed ports and TLS; dialer nested options and constructor conflict constraints are validated. Nested DERP/WireGuard dialer references are resolved and cycle-checked in SB-4.6. |
| OpenConnect | Original endpoint fields | Adds on_demand; beta5 adds F5 SAML authentication behavior through graphical clients and sing-box API | on_demand is beta-only. F5 uses the existing flavor=f5 and strict form_entries options; no additional JSON option field is introduced by the SAML capability. |
| OpenVPN client | Original client options | Adds on_demand | Version-gated boolean field. |
| OpenVPN server | Listener and server options; users are username/password entries | Adds users[].address through shared VPNServerUser options | Beta-only user address lists are checked for canonical network prefixes, containment in server address pools, duplicate-username consistency and overlapping pools. ListenOptions.detour remains a string inbound reference in both tracks; it is not a beta outbound Tag Option. Its target is resolved against declared inbound tags in SB-4.6. |

The SB-4.2 audit also corrected an earlier validator mismatch: OpenVPN server embeds ListenOptions, not DialerOptions. It now uses the shared ListenOptions validator so its detour is string-typed and listener-specific fields are checked against the actual upstream struct. The beta WireGuard peer-tag audit also corrected an old expectation that explicit allowed_ips:null was equivalent to omission; beta5's custom decoder rejects explicit null.

Implementation and regression commits include e54e1521, 398fbf4b, f67f7c9e, b7d00325, 83cb6bdf, 32e613c5, 31face7a, 056a9c24, abf14bba, 617ffa1c, e6d78646, 48623e71, c4a6b6f0, b67fcbed and 05fd1a02. The maintainer reports focused stable/beta tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Native sing-box validation remains in SB-7.

Primary references: [WireGuard endpoint](https://sing-box.sagernet.org/configuration/endpoint/wireguard/), [WireGuard migration](https://sing-box.sagernet.org/en/docs/migration/), [Tailscale endpoint](https://sing-box.sagernet.org/configuration/endpoint/tailscale/), [OpenConnect endpoint](https://sing-box.sagernet.org/configuration/endpoint/openconnect/), [OpenVPN client endpoint](https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/), [OpenVPN server endpoint](https://sing-box.sagernet.org/en/docs/configuration/endpoint/openvpn-server/), [beta5 changelog](https://sing-box.sagernet.org/en/docs/changelog/), and the exact-tag option/constructor sources under SagerNet/sing-box v1.14.11 and v1.15.0-beta.5.

### SSTP endpoint schemas — SB-4.4 (implementation/source audit and maintainer verification complete)

| Endpoint | v1.14.11 stable | v1.15.0-beta.5 | Importer disposition |
|---|---|---|---|
| SSTP client | Not registered | Registered; requires server and enabled TLS; supports PPP credentials, identity, ordered auth methods, EAP-TLS inner TLS sources, MPPE, MTU/system interface, UDP NAT and on-demand | Strict beta-only schema; PPP credential/auth-method constraints are matched to `auth.Config.Validate`; EAP-TLS accepts scalar or array `Listable` material and independent inline-over-path certificate/key precedence, including mixed sources. |
| SSTP server | Not registered | Registered; ListenOptions, TLS, tunnel address pools, users, auth methods, EAP-TLS CA, MPPE, advertised routes, DNS/search domains and IPv4 WINS | Strict beta-only schema; validates TLS certificate/key or provider/ACME source, per-user pool containment/overlap, DNS/WINS types and all nested fields. |

**Pinned source audit:** `option/sstp.go`, `option/inbound.go` (`UDPNATBehavior`), `protocol/sstp/client.go`, `server.go`, `tls.go`, endpoint registry and constructors at `v1.15.0-beta.5`. The importer follows the pinned structs rather than later live documentation. `Listable[string]` certificate fields accept both scalar and array forms; `clientEAPTLS` and `tls.NewSTDClient` independently prefer inline certificate/key values over their respective path fields, so mixed inline/path pairs are valid and covered. The server per-user address checks reuse the beta5 `option.BuildVPNAddressPools`-compatible validator. SSTP records remain archived profile data; no PPP session, TLS handshake, certificate read, listener, interface or route is created.

**Independent implementation cross-checks:** [sstp-client](https://gitlab.com/sstp-project/sstp-client), [ACCEL-PPP](https://github.com/accel-ppp/accel-ppp), and [sorz/sstp-server](https://github.com/sorz/sstp-server). These corroborate PPP authentication, MPPE, TLS, address assignment and DNS concepts; they are not treated as sing-box schema sources.

**Regression commits:** `d85bfc1` (validators), `a5993ea` (endpoint dispatch), `c4380a1` (positive/negative fixtures), `536d281` (credential/EAP-TLS constraints), `81e8960` (valid archived fixtures), `d0068ed` and `fe9e4c4` (explicit duplicate-user fixture), `1d9928c`/`38c991b` (Listable scalar forms), and `08b12e1`/`a14e378` (mixed inline/path precedence).

Primary references: [SSTP client docs](https://sing-box.sagernet.org/en/docs/configuration/endpoint/sstp-client/), [SSTP server docs](https://sing-box.sagernet.org/en/docs/configuration/endpoint/sstp-server/), [beta5 SSTP options](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/sstp.go), [beta5 SSTP client constructor](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/sstp/client.go), [beta5 SSTP server constructor](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/sstp/server.go), and [beta5 endpoint registry](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go).




### MASQUE endpoint schemas — SB-4.5 (implementation/source audit and maintainer verification complete)

| Endpoint | v1.14.11 stable | v1.15.0-beta.5 | Importer disposition |
|---|---|---|---|
| MASQUE client | Not registered | Registered; CONNECT-IP over HTTP/1.1, HTTP/2 or HTTP/3; protocol/path/headers, Basic auth, TLS, version fallback, address and route advertisement, UDP NAT and dial fields | Strict beta-only schema; validates token/header syntax, URI-template expansion constraints, HTTP-version-specific transport fields, Host/fallback/TLS cross-fields, and static address/route prefixes. |
| MASQUE server | Not registered | Registered; HTTP version list defaults to 1/2/3; TLS required when HTTP/3 is enabled; server address pools, users, per-user address pools and allowed routes | Strict beta-only schema; validates ListenOptions, TLS material/provider, URI template, at most one usable pool per IP family, user pool containment/canonicality/overlap, and per-user route authorization. |

**Pinned source audit:** `option/masque.go`, `option/http.go`, `option/vpn.go`, `option/inbound.go`, `protocol/masque/{client,server}.go`, and `transport/masque/{client,server,template,pool}.go` at `v1.15.0-beta.5`. The importer distinguishes the schema version from optional build-tag availability; it does not execute the endpoint or infer native binary support.

**Cross-field and pool fidelity:** Client version 3 requires enabled TLS; version 2 without TLS is rejected only when version fallback is disabled; HTTP/2+ rejects Host authority override; HTTP/1-only mode rejects HTTP2/QUIC transport fields and nonzero connection rotation. Server HTTP/3 requires enabled TLS. Server address pools reserve the configured server address, network address and IPv4 broadcast address and must retain usable addresses. Per-user addresses must be canonical, contained, usable and non-overlapping across users. `allowed_routes` follows beta5 `buildAllowedRoutes`: a route is excluded when its starting address is inside a server pool; routes overlap-check across different users, while duplicate routes inside one user's list are accepted. Repeated entries for one username must retain the same route list.

**Protocol cross-checks:** [RFC 9484](https://www.rfc-editor.org/rfc/rfc9484.html), [connect-ip-rs](https://github.com/howyay/connect-ip-rs), [masque-rs](https://github.com/Kotodian/masque-rs), [connect-ip-go](https://github.com/quic-go/connect-ip-go), and [Pasque](https://github.com/PasiSa/pasque). Cloudflare WARP implementations ([usque-rs](https://github.com/FireMasterK/usque-rs), [WARP interop analysis](https://github.com/howyay/connect-ip-rs/blob/main/docs/warp-interop-analysis.md)) use a separate `cf-connect-ip` dialect and registration/certificate flow; those non-standard fields are not imported as sing-box schema options.

**Regression commits:** `625e36f` (validators), `8ffcfd8` (endpoint dispatch), `ce76ba2` (positive/negative fixtures), `b2af5fd` (archived endpoint fixture), `65a4895` (client fallback/Host constraints), `c35e930` and `d563aad` (URI-template validation), `17b963b` and `fa527bb` (URI/version regression coverage), `bc96e5a` (pool edge cases), `25d9c41` (token/path style correction), `b9002e9` and `5917f27` (upstream allowed-route duplicate/overlap semantics).

Primary references: [MASQUE client docs](https://sing-box.sagernet.org/en/docs/configuration/endpoint/masque-client/), [MASQUE server docs](https://sing-box.sagernet.org/en/docs/configuration/endpoint/masque-server/), [HTTP2 fields](https://sing-box.sagernet.org/en/docs/configuration/shared/http2/), [QUIC fields](https://sing-box.sagernet.org/en/docs/configuration/shared/quic/), [beta5 changelog](https://sing-box.sagernet.org/en/docs/changelog/), [beta5 MASQUE options](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/masque.go), [beta5 endpoint registry](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go), and [RFC 9484](https://www.rfc-editor.org/rfc/rfc9484.html).


### Endpoint reference graph and regression closure — SB-4.6 (implementation/source audit and maintainer verification complete)

The final graph pass compares the exact stable/beta endpoint option structs and constructor interfaces rather than treating every endpoint `detour` as an outbound reference.

- Client endpoint `DialerOptions.detour` resolves to an outbound or endpoint tag. OpenVPN, IKEv2, SSTP and MASQUE server `ListenOptions.detour` resolves to an inbound tag; it is deliberately excluded from the outbound dependency graph.
- Endpoint-level and nested Tailscale DERP/WireGuard dialers resolve detours, DNS `domain_resolver` tags and network namespace tags. Nested detours participate in cycle detection with endpoint and outbound/group dependencies.
- IKEv2 server direct certificate-provider references and inline provider HTTP-client references resolve against root registries. SSTP/MASQUE TLS certificate-provider references resolve in both shared-tag and inline-provider forms.
- Existing graph checks cover DNS endpoint-backed transports (Tailscale, OpenConnect, OpenVPN, IKEv2 and SSTP) with exact endpoint-type matching; route final/action/group references; stable/beta `preferred_by` support; parameterized WireGuard peer and Tailscale exit-node references; duplicate endpoint tags and endpoint/outbound tag collisions.
- Regression fixtures cover all four listener endpoint detour families, endpoint-to-endpoint cycles, nested Tailscale cycles, endpoint/nested resolver and namespace references, certificate-provider/HTTP-client references, and beta-only server endpoint `preferred_by`.

Endpoint records remain archived as original source profile objects and are not flattened into `ProxyNode` or activated. No endpoint construction, VPN/TUN startup, certificate reads/issuance, remote authentication, listener/device creation or host networking mutation occurs during import.

Primary references: [v1.14.11 endpoint registry](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/registry.go), [beta5 endpoint registry](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go), [beta5 endpoint registry envelope](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/endpoint.go), [DialerOptions](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/outbound.go), and [ListenOptions](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/inbound.go), [beta5 certificate-provider references](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/certificate_provider.go), [beta5 SSTP TLS material precedence](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/common/tls/std_client.go), [beta5 MASQUE route construction](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/masque/server.go), and [beta5 MASQUE address pool](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/transport/masque/pool.go).

**Regression commits:** `2b87ac2`, `7f6fb72`, `8f488e8`, `06bb1c9`, `27f7b09`, `3b8a8da`, `f8e3122`, `aa5feb3`, and `d5f0381` (endpoint listener/dialer graph and references); `b9002e9` and `5917f27` (MASQUE per-user route semantics); `1d9928c`, `38c991b`, `08b12e1` and `a14e378` (SSTP Listable and inline/path precedence).

**SB-4 maintainer verification — CLOSED (2026-12-24):** the maintainer confirms the complete check set passed after commit `b25d5b13723f94ee329619bce29cdc04655f741c`: `cargo fmt --all -- --check`, `cargo test -p proxy-import-structured --all-features -q`, `cargo test --workspace --all-targets --all-features -q`, and `cargo clippy --workspace --all-targets --all-features -- -D warnings`. SB-4.1 through SB-4.6 are maintainer-verified on stable sing-box v1.14.11 and prerelease v1.15.0-beta.5. The phase covers the exact endpoint registry/envelope, existing endpoint differential, IKEv2, SSTP and MASQUE client/server schemas, and cross-endpoint dependency/reference graph. Endpoint records remain archived profile data and are not activated or flattened into standalone nodes. Native exact-binary sing-box validation remains a separate SB-7 requirement.

## sing-box services, certificate providers and shared root services — SB-5 (SB-5.1–SB-5.7 implemented; SB-5.1–SB-5.4 maintainer-verified)

The exact per-tag registry and option-source comparison is complete for all seven SB-5 sub-phases. Both pinned registries include API, Resolved, SSM API, Hysteria Realm, DERP, OOM-killer, USB/IP server/client, and removed CCM/OCM stubs; certificate providers are ACME, Tailscale and Cloudflare Origin CA. Optional build/platform stubs retain typed schema registration, so schema admission remains independent of whether a particular binary can instantiate the service/provider.

**Verification checkpoint — SB-5.1 through SB-5.4 maintainer-verified after all stable, beta, all-features, workspace, formatting and warning-denied Clippy checks passed. SB-5.5 through SB-5.7 are implemented and source/diff-audited; maintainer verification is pending (2026-12-24):**

| Sub-phase | Implemented and audited coverage | Current status |
|---|---|---|
| **SB-5.1** | Exact service/provider registry inventory across both pinned tags; real versus build/platform stub registrations; removed CCM/OCM rejection; shared type/tag envelope and duplicate/unknown-type fixtures. | Implemented, audited and maintainer-verified on both pinned tracks. |
| **SB-5.2** | Strict API, Resolved, SSM API, Hysteria Realm, DERP, OOM-killer and USB/IP client/server schemas; nested dashboard/TLS/HTTP2/HTTP-client options; required SSM mappings/Hysteria users/DERP TLS and config path; OOM interval constraints; USB/IP provider/device forms. Beta-only DERP fields gated. | Implemented, audited and maintainer-verified on both pinned tracks. |
| **SB-5.3** | ACME provider, ZeroSSL account/email condition, supported key types, DNS-01 AliDNS/Cloudflare/acme-dns variants, duration bounds and HTTP-client options. | Maintainer-verified. |
| **SB-5.4** | Tailscale endpoint requirement and inline option shape; Cloudflare Origin CA domain, credential exclusivity, request type, validity and HTTP-client options. | Maintainer-verified. |

The final source/diff pass includes DERP string/object/array verification URLs, object/numeric STUN forms, Hysteria Realm HTTP/2 fields, OOM default interval bounds, and positive ACME DNS-01 fixtures for AliDNS, Cloudflare and acme-dns. SB-5.5 now covers HTTP/1.1, HTTP/2 and HTTP/3/QUIC variants, Go/Apple engine constraints, inherited HTTP2 tuning fields on QUIC, headers, TLS, dialer fields, beta-only connection rotation and all shared-client consumers, including API dashboard and DERP verification URL tags. Inline client detours, network namespaces and DNS resolvers are checked across providers, services, TLS, Tailcat, Hysteria2 Realm and remote rule sets. SB-5.6 closes certificate/NTP/namespace schema differentials and root-level namespace/dialer references, including DNS transport namespaces and DNS resolver dependency cycles; disabled NTP correctly permits an omitted server while enabled NTP requires one. SB-5.7 closes service listener and DERP STUN detours, USB/IP client outbound dialers, SSM API managed Shadowsocks inbound targets, DERP mesh detours and shared-client references. Commits include `f317c8e`, `e2c7ca0`, `f0c11e9`, `2e71d6c`, `0439841`, `20dd6f6`, `adfa53f`, `e470e0b`, `d80651a`, `10879bc`, `b22f0e9`, `6c6478f`, `5f6f0bc`, `124fe4c`, `1488aac`, `59e9ab0`, `96f38c8`, `32ef342`, `93ea4a9`, `927da7a`, `bea2d3c`, `f1d5d70`, `5ea3dd7`, `87fec12`, `ea85568`, `205dc91`, `41b14f4`, `c9440af`, `07beaab`, `5497631`, `3b318d3`, `b01aef9` and `c7f3653` and `a649c5f`. The final code and fixtures are source/diff-audited; the HTTP/3 correction explicitly covers inherited HTTP2/QUIC fields on both tracks. Maintainer verification for SB-5.5–SB-5.7 remains pending. No service is instantiated, no HTTP/provider request is made, no certificate is issued, and no host filesystem or network state is changed.

| Sub-phase | Planned coverage | Acceptance boundary |
|---|---|---|
| **SB-5.1** | Service and certificate-provider registry differential; exact tags/types; real vs stub registration; removed CCM/OCM; shared envelopes and duplicate/unknown tags. | Stable 1.14.11 and beta5 registry tables independently verified; no runtime build assumptions. |
| **SB-5.2** | Strict nested schemas and constructor-facing constraints for API, Resolved, SSM API, QUIC, DERP, OOM-killer and USB/IP services, as actually registered per tag. | Positive/negative type and cross-field fixtures; removed services rejected. |
| **SB-5.3** | ACME provider, external account, key/profile/domain fields, DNS-01 challenge-provider registry, HTTP-client selection and constructor constraints. | Secret-safe validation only; no ACME challenge or certificate issuance. |
| **SB-5.4** | Tailscale and Cloudflare Origin CA provider options, credentials, endpoint/domain, request type/validity, data paths and optional build gates. | Strict version/build differential; no provider API call or certificate issuance. |
| **SB-5.5** | Shared HTTP-client registry; HTTP/1.1, HTTP/2 and HTTP/3/QUIC variants; engine, headers, TLS, dialer, inline/shared references and consumers. | Duplicate/missing references and version gates tested; no HTTP request. |
| **SB-5.6** | Differential closure for root certificate, NTP and network namespace schemas already partially covered by earlier root-schema work. | No duplicated implementation; fill only gaps against both exact tags; no system time or namespace mutation. |
| **SB-5.7** | Cross-section service/provider/client reference graph, duplicate namespaces, missing/self/cyclic references, archive preservation, redaction and final dispatch audit. | Complete stable/beta positive/negative matrix; runtime actions remain excluded. |

**SB-5.5 implementation status:** implemented and source/diff-audited; maintainer verification pending. Shared-client registry schemas and all supported consumer references are covered. No outbound HTTP activity is performed.

**SB-5.6 implementation status:** implemented and source/diff-audited; maintainer verification pending. Certificate, NTP and namespace root schemas are reconciled with both pinned tags, with reference resolution for root dialers and service/DERP namespace use.

**SB-5.7 implementation status:** implemented and source/diff-audited; maintainer verification pending. SSM API targets are checked for managed Shadowsocks semantics; service, NTP, HTTP-client, DERP mesh, provider and route references are closed. Native exact-binary validation remains SB-7.

**Upstream audit anchors:** [configuration root index](https://sing-box.sagernet.org/configuration/), [certificate provider overview](https://sing-box.sagernet.org/en/docs/configuration/shared/certificate-provider/), [NTP options](https://sing-box.sagernet.org/en/docs/configuration/ntp/), [v1.14.11 registry](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/registry.go), [v1.15.0-beta.5 registry](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go), and exact-tag option sources `option/service.go`, `option/certificate_provider.go`, `option/acme.go`, `option/origin_ca.go`, `option/http.go`, `option/netns.go`, `option/ntp.go` and `option/certificate.go`.



**SB-5 regression-fixture correction (2026-12-24):** corrected two HTTP/3 negative fixtures that had incorrectly rejected valid embedded HTTP/2 options, made the SSM API service fixture reference a declared managed Shadowsocks inbound, and removed the HTTP-client reference helper's Clippy argument-count warning through a context struct. Commits: `6386880`, `6ef220e`, `b8aebbc`. Maintainer-local stable/beta and workspace verification remains pending.


## Sing-box SB-6 route coverage

| Sub-phase | Planned coverage | Current implementation / acceptance |
|---|---|---|
| **SB-6.1** | Route root, GeoIP/Geosite, defaults, resolver, HTTP client, network/mark/duration fields and root reference shapes. | Implemented and maintainer-verified on both pinned schema tracks; route.final and GeoIP/Geosite download_detour accept strings on both tracks; beta additionally accepts OutboundReference objects. |
| **SB-6.2** | Default/logical route rules, nested match-only rules, strict discriminators, action composition and recursion/resource limits. | Implemented and maintainer-verified; nested match-only rules and action composition have strict versioned allowlists. |
| **SB-6.3** | Route matcher fields, stable/beta CIDR and protocol differences, interface maps, ports/ranges, domain constraints and regex boundary. | Implemented and maintainer-verified; Go RE2 compilation remains native-only. |
| **SB-6.4** | Route, bypass, route-options, reject, hijack-dns, sniff and resolve actions; action-specific fields and constructor constraints. | Implemented and maintainer-verified; TLS spoof dependency and version-specific action fields have regressions. |
| **SB-6.5** | Inline/local/remote rule-set and headless schemas. | Implemented, source/diff-audited and maintainer-verified on stable and beta tracks; format inference, tag placeholders, custom durations, MemoryBytes, HTTP-client variants/engine constraints and detour conflicts are covered. Native file contents remain outside import. |
| **SB-6.6** | Route and rule-set cross-section references, including nested rules and versioned outbound references. | Implemented, source/diff-audited and maintainer-verified; route, DNS, inbound, endpoint, rule-set, preferred-route, HTTP-client and Clash API references resolve, including nested logical rules and custom-duration fields. |
| **SB-6.7** | Experimental cache-file, Clash API, V2Ray API and debug schemas. | Implemented, source/diff-audited and maintainer-verified; beta cache fields, exact MemoryBytes/day-duration formats, deprecated Clash fields, nullable pointers and removed OOM-killer behavior are covered. |
| **SB-6.8** | Both-version final field inventory, fixture reconciliation and closure. | Implemented, source/diff-audited and maintainer-verified; beta.6 overlay and verbatim profile archival/non-activation are confirmed. Native-only checks remain SB-7. |

SB-6.1–SB-6.4 were maintainer-verified on 2026-12-24. Beta OutboundReference keeps string-tag compatibility and adds object forms; object forms remain beta-only. SB-6.5–SB-6.8 implementation commits: 5f8b09ce, 5c1b7efb, 0dd6724f, 0b89b3ad, 81848df4, bfcf21ab, a69ecda8, 0d5eeff7, 249be380, 365420e9, 2926894a, 525ad409, 4a5f094b, 747334d0, a413b210, 56ea9100, 63b08e02, 047c9e6d, 67e49ccc, d16e011c, ba1f4dd0, 64046e6c, e3fab7c8, 33c1174f, df3e4b62, 24119466, d0ea4ad7, 682d525f, 05bac0c6, a7ea2a69, 7f60c23d, 6ab6e141, 44f9aab9, dd10dc11, b3a1e5e9, 301e5092, 74be2c9f and edd7501f. SB-6.1–SB-6.8 are maintainer-verified on 2026-12-25 after the complete stable/beta/combined/all-feature and workspace test matrix, formatting and warning-denied Clippy passed. Native-only checks are tracked separately in SING_BOX_NATIVE_VALIDATION.md.


## Xray v26.11.9 matrix correction — XR-0 (2026-12-25)

Use [XRAY_COVERAGE_BASELINE.md](XRAY_COVERAGE_BASELINE.md) as the current authoritative Xray matrix supplement. It supersedes older matrix descriptions that:
- list Hysteria v2 and MASQUE client outbounds as missing (both are implemented in the current parser);
- describe `sockopt` as wholly opaque (selected field types, bounds and enums are validated, then the full object is retained);
- call legacy HTTP/H2 a supported transport (the current method normalizer rejects `http` and `h2`, matching the pinned source's removed-feature behavior).

XR-2 now recognizes `splithttp`/SplitHTTP, MASQUE and XDrive transport methods and retains their corresponding settings objects source-specifically; full nested MASQUE/XDrive field validation remains XR-5. The previously identified non-native `hysteria2`/`hy2` alias gap is closed in XR-1; `socks5` is also rejected on the Xray path. Parser retention does not imply Proxyctl runtime support. Xray native binary acceptance remains unrecorded and is reserved for XR-7.


## Xray XR-1 outbound matrix checkpoint — 2026-12-25

- **Outbound registry:** current parser admission is limited to VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, Hysteria and MASQUE client nodes. Shared aliases `hysteria2`, `hy2`, and `socks5` are rejected for Xray. Direct/freedom, block/blackhole, loopback, DNS and device-level WireGuard are not flattened into ProxyNode.
- **Protocol-specific schemas:** separate allowlists and server/user cardinality checks are implemented for the six VLESS/VMess/Trojan/Shadowsocks/SOCKS/HTTP families. VLESS encryption/Flow and ID parsing, VMess experiments, level widths, HTTP headers and source metadata retention have new regressions.
- **Outbound mux (XR-6.2 implementation; local verification pending):** `enabled`, signed-int16 `concurrency`/`xudpConcurrency`, and the case-sensitive `xudpProxyUDP443` values `""|reject|allow|skip` now mirror `MuxConfig.Build()`; empty/absent policy is preserved without materializing the runtime default `reject`. The source object remains `xrayLegacyMux`. `OutboundDetourConfig.Build()` does invoke `MuxSettings.Build()`; the earlier claim that this enum was ignored is superseded.
- **Verification:** maintainer-local focused Xray-only/all-feature tests, embedded NapsternetV tests, workspace tests, formatting and warning-denied Clippy passed; XR-1 is complete.


XR-1 follow-up: VLESS now enforces required tagged Encryption and supported Flow values. VMess `experiments` is retained; legacy V2RayN `alterId` is retained only as `xrayLegacyAlterId` because Xray v26.11.9's VMess account builder has no `alterId` field. VLESS `seed`, `reverse`, `testpre`, and `testseed` are retained as source-specific `xrayVless*` options after schema checks; runtime support is not implied.

XR-1 VLESS advanced fields: flattened `seed`, `reverse`, `testpre`, and `testseed` are validated and retained as source-specific `xrayVlessSeed`, `xrayVlessReverse`, `xrayVlessTestPre`, and `xrayVlessTestSeed`. Reverse sniffing fields are type-checked; no runtime behavior is implied.

XR-1.5 audit note: root `tag` type, VLESS Reverse sniffing `destOverride` enum values, legacy VMess `alterId` in flattened/nested forms, and VLESS/SOCKS cardinality now have regression coverage. Maintainer-local verification passed for XR-1; XR-2's first transport-registry increment is committed and awaits its focused/local verification.

VMess `experiments` is retained as source-specific `xrayVmessExperiments`; no generic runtime behavior is implied.


## Xray XR-2 transport-registry checkpoint — 2026-12-25

The parser recognizes Xray v26.11.9's case-insensitive transport names and aliases (RAW/TCP, WS/WebSocket, KCP/mKCP, XHTTP/SplitHTTP, gRPC, HTTPUpgrade, Hysteria, MASQUE and XDrive). It accepts the legacy `splithttpSettings` field as the XHTTP settings alias, rejects simultaneous alias objects and mismatched transport settings, and continues to reject removed HTTP/H2/H3/QUIC/XTLS methods. Hysteria and MASQUE require TLS; REALITY is limited to RAW, XHTTP/SplitHTTP and gRPC; MASQUE transport is bound to the MASQUE outbound and XDrive to VLESS. MASQUE outbound parsing accepts its separate transport settings object. XDrive VLESS encryption/Flow/TestPre restrictions are checked. MASQUE/XDrive nested builder schemas remain XR-5. XR-6.1–XR-6.4 are maintainer-verified. XR-6.5–XR-6.7 implementation and source audits are complete and maintainer-verified (2026-12-27). No runtime adapter support is implied.


**Xray XR-2 evidence update (2026-12-25):** Transport alias registry and source precedence are checked against Xray-core v26.11.9 `infra/conf/transport_internet.go`. The importer now honors `method` over legacy `network` when both exist, with a regression fixture. Removed transports remain rejected. This is a Rust parser differential correction only; maintainer-local verification is pending and native Xray acceptance remains XR-7.

**Xray XR-2 maintainer test feedback correction (2026-12-25):** the maintainer's Rust 1.100.1 run on `7bd913bc` reported 3 failing Xray tests in structured runs (Xray-only: 46 passed / 3 failed; all-features: 174 passed / 3 failed) with other workspace suites and warning-denied Clippy passing. Two negative fixtures predated the `method`-over-`network` precedence correction and were updated to assert override success plus rejection of non-selected transport settings; MASQUE outbound parsing was fixed to accept omitted `streamSettings` via `Option<&Value>` stream parsing instead of `v.get("streamSettings")?`. Agent-run checks on Rust 1.100.1 passed Xray-only (49), all-features structured (177), full workspace tests, `cargo fmt --all -- --check`, warning-denied Clippy, and isolated `sing-box-1-14`/`sing-box-1-15` feature checks. Maintainer rerun remains pending and XR-2 stays open.

**Xray XR-2 increment maintainer-verified (2026-12-25):** the maintainer reran the verification set on commit `abc0d952` (Xray-only tests, structured all-features tests, workspace all-target/all-feature tests, `cargo fmt --all -- --check`, and warning-denied Clippy) and reported all passed. XR-2.1 registry/alias normalization and the current transport settings-selection and method/security compatibility checks are maintainer-verified. XR-2 remains open for XR-2.3–XR-2.5 (field-by-field RAW/TCP, WS, gRPC, HTTPUpgrade and mKCP reconciliation, cross-transport/unknown-field regressions, and final XR-2 differential/closure audit). MASQUE/XDrive nested schemas remain XR-5, XDrive mux prerequisites remain XR-6, and native Xray validation remains XR-7.

**Xray XR-2.3 transport schema reconciliation (2026-12-25, `d44abc49`):** field-by-field audit of TCP/RAW, WS, HTTPUpgrade, gRPC, and mKCP against v26.11.9 sources; fixes for `header.type` case folding, WS `?ed=` extraction and non-source key removal, optional settings defaults, and gRPC clamped generic options. Agent-run Rust 1.100.1 Xray-only (53), structured all-features (181), workspace tests, fmt, and Clippy all passed; maintainer-local verification pending with XR-2 closure.

**Xray XR-2.4 transport envelopes and XDrive h3 checks (2026-12-25, `ba886c6f`):** optional `masqueSettings`/`xdriveSettings`/`xhttpSettings` defaults and upstream `StreamConfig.Build` XDrive-over-h3 FinalMask/QUIC restrictions implemented with regression tests. Agent-run Rust 1.100.1 Xray-only (56), structured all-features (184), workspace tests, fmt, and Clippy passed; maintainer-local verification pending.

**Xray XR-2.5 matrix audit — XR-2 implementation complete, maintainer closure check pending (2026-12-25, `f05f3dcb44bf77352d37d817a33909a4d2b8fc23`):** reconciled XHTTP/xmux `Int32Range` types to upstream string/integer grammar, fixed `int64` bounds and xmux mutual exclusion, accepted `security: ""`, and added full transport alias/removed-method/method-precedence/security matrices. Agent-run Rust 1.100.1 Xray-only (59), structured all-features (187), full workspace tests, fmt check, Clippy `-D warnings`, and isolated feature builds all passed. Formal XR-2 closure requires the maintainer's local check confirmation on `f05f3dcb44bf77352d37d817a33909a4d2b8fc23`; XR-3 is next after confirmation. Nested MASQUE/XDrive/deep XHTTP details remain XR-5, mux prerequisites XR-6, native acceptance XR-7.

**Xray XR-2 maintainer-verified closure (2026-12-25, `f05f3dcb44bf77352d37d817a33909a4d2b8fc23`):** the maintainer confirmed the complete local Rust 1.100.1 verification set passed on `f05f3dcb` (`all passed`). XR-2.1–XR-2.5 are formally closed and maintainer-verified. Deep XHTTP/MASQUE/XDrive nested schemas remain XR-5, XDrive mux prerequisites remain XR-6, and native Xray executable validation remains XR-7. XR-3 (TLS, REALITY and ECH) is now active.

**Xray XR-3.1 TLS field audit (2026-12-25, `dd900daa`):** reconciled `TLSConfig` and `TLSCertConfig` against exact v26.11.9 `infra/conf/transport_security.go` and `transport/internet/tls/{config,tls}.go`. All 64 registered fingerprints (including `random`, `randomized`, `randomizednoalpn`, and `unsafe` for TLS) plus empty/omitted are accepted; emitted `fp` is lowercased. ALPN `StringList` forms enforce single-element-only `fromMitm` case-insensitively. `TLSCertConfig` requires `certificateFile` or non-empty `certificate` (`[]string` only) and validates uint64/bool/string fields. Agent-run Rust 1.100.1 tests/fmt/Clippy passed; maintainer verification pending with XR-3 closure. XR-3.2–XR-3.5 remain open.

**Xray XR-3.2 REALITY client field audit (2026-12-25, `bdf48b84`):** fixed REALITY `fingerprint` admission (omitted/empty accepted via `GetFingerprint("")`, `hellogolang`/`unsafe` rejected, `random`/`randomized`/`randomizednoalpn` accepted, lowercase `fp` emitted) and added `show`/`masterKeyLog` schema-checked preservation under `xrayRealitySettings`. Strengthened negative `lib.rs` fixtures so each case uses a valid 32-byte base64url public key. Client-only field allowlist, password/publicKey conflict rejection, and RAW/XHTTP/gRPC REALITY transport restriction are documented strict policies. Agent-run Rust 1.100.1 checks passed; maintainer verification pending with XR-3 closure.

**Xray XR-3.3 ECH schema reconciliation (2026-12-25, `fc45866c`):** `echServerKeys` now matches upstream `TLSConfig.Build` (non-empty standard base64 string, CR/LF tolerant); `echConfigList` now matches `Build` (string only — upstream does not validate its content until runtime `ApplyECH`). `echSockopt` remains validated against `SocketConfig.Build()` and all three are preserved-only under `xrayTlsSettings` (no runtime ECH/DNS traffic is initiated by import). Agent-run Rust 1.100.1 tests/fmt/Clippy passed; maintainer verification pending with XR-3 closure. XR-3.4/XR-3.5 remain open.

**Xray XR-3.4 outbound transport security rule (2026-12-25, `ed191f59`):** added `validateOutboundTransportSecurity` parity from `infra/conf/xray.go`. Public-IP/public-domain VLESS without `tls`/`reality` stream security and without non-`none` encryption, and public Trojan without `tls`/`reality`, are now rejected by the Xray importer as upstream rejects them at `Build` time. Private/loopback/link-local IPs (IPv4/IPv6, bracketed IPv6 supported) and exact private-suffix/dotless domain rules are accepted. VMess and other protocols are intentionally unaffected per upstream scope. Agent-run Rust 1.100.1 checks passed; maintainer verification pending with XR-3 closure. XR-3.5 and XR-3 closure remain open.

**Xray XR-3 closure-readiness audit — implementation complete, maintainer check pending (2026-12-25, `2b79aa6bb789fbce2aeae191104c802a6ef53253`):** XR-3.1–XR-3.5 reconcile TLS, REALITY and ECH against exact v26.11.9 `transport_security.go`, TLS `config.go`/`tls.go`/`ech.go`, REALITY `config.go`/`reality.go`, `common.go` (`StringList`), `transport_internet.go`, and `xray.go` (`validateOutboundTransportSecurity`). Includes exact fingerprint registry/defaults, ALPN `fromMitm` string-list rule, cert source and `[]string` checks, pin hex checks, REALITY client schema/defaults and `show`/`masterKeyLog` preservation, Build-parity ECH string/base64 admission with documented runtime `ApplyECH` boundary, `echSockopt` validation, and public VLESS/Trojan no-security rejection. Sensitive paths/PEM/key material are metadata-only (no host IO, no X509 crypto, no ECH DNS queries, no secrets echoed in skip reasons). Retained strict-parser policies (unknown/non-selected key rejection, password/publicKey conflict rejection, client-only REALITY allowlist, explicit-null rejection, legacy `tlsSettings.show` preservation) are recorded in the plan. Agent-run Rust 1.100.1 checks: 73 Xray-only, 201 all-features lib, full workspace tests, fmt, Clippy, isolated feature checks all passed. Maintainer-local verification on `2b79aa6bb789fbce2aeae191104c802a6ef53253` is required to close XR-3.

**Xray XR-3 maintainer-verified closure (2026-12-25, code commit `2b79aa6bb789fbce2aeae191104c802a6ef53253`):** the maintainer confirmed the complete local verification set passed on the XR-3 branch (`all passed`). XR-3.1–XR-3.5 are formally closed and maintainer-verified: TLS schema/fingerprints/ALPN/certs, REALITY client fields and defaults, Build-level ECH admission, and public VLESS/Trojan outbound transport security enforcement. Retained strict-parser policies documented in the plan remain importer policy. XR-4 (FinalMask completeness) is now active; deep XHTTP/MASQUE/XDrive nested schemas remain XR-5, mux prerequisites XR-6, and native Xray validation XR-7.

## Xray XR-4 closure and XR-5 advanced stream-settings matrix (2026-12-25)

XR-4.1–XR-4.6 FinalMask schema/Build-boundary coverage is maintainer-verified after the maintainer reported the complete local test, formatting and warning-denied Clippy set passed. Lua compilation, external geodata file/code lookup, runtime activation and native Xray configuration acceptance remain outside importer execution; native acceptance is XR-7.

| XR-5 area | Current importer baseline | XR-5 completion target | Status |
|---|---|---|---|
| SplitHTTP/XHTTP fields and extra | All field types, effective extra merge precedence and builder enums/default constraints are validated; original object is preserved. | Complete pinned-source differential coverage and maintainer verification. | Maintainer-verified |
| SplitHTTP builder constraints, xmux and h2Params | Padding/session-table capacity, placement/mode dependencies, Host restrictions, xmux mutual exclusion, int64 fields and raw h2Params Build behavior are validated. | Complete pinned-source differential coverage and maintainer verification; runtime h2Params listener decoding remains outside importer execution. | Maintainer-verified |
| Nested downloadSettings | Recursive StreamConfig validation with bounded depth, address/port types, method/security/settings selection and effective stream-one pointer rule; full source object preserved. | Complete pinned-source differential coverage and maintainer verification. | Maintainer-verified |
| MASQUE transport masqueSettings | Host/path template, headers, Basic auth conflicts, WARP PEM/Base64 key structure and IP/prefix cardinality, and xmux validation are implemented; full source object is preserved. | Maintainer verification and final differential closure. Separate from MASQUE outbound protocol settings. | Maintainer-verified |
| XDrive transport xdriveSettings | All fields and uint32 widths, service registry/requirements, Google Drive secret cardinality, raw template presence, S3 ValidateS3Config constraints and xmux validation are implemented and maintainer-verified; full source object is preserved. | Maintainer verification and final differential closure. Provider/template runtime behavior is not executed. | Maintainer-verified |
| Cross-field integration | Top-level/nested MASQUE and XDrive pairing, selected-settings envelopes, stream-one prohibition, H3/ALPN, FinalMask constraints and non-materialized H3 mux defaults have regression coverage. | Maintainer verification; keep mux prerequisites, sockopt and graph references in XR-6. | Maintainer-verified |
| Differential closure | Field-by-field pinned-source audit and validator-call-site review are complete; original MASQUE/XDrive settings remain preserved. | Maintainer verification and final closeout. | Maintainer-verified |

XR-5.1–XR-5.3 are maintainer-verified after the maintainer reported Xray-only tests, structured all-features tests, workspace tests, formatting and warning-denied Clippy passed. XR-5.4–XR-5.7 implementation, integration fixtures and final source/call-site audit are complete and maintainer-verified after the complete local check set passed. XR-6.1–XR-6.4 are maintainer-verified; XR-6.5–XR-6.7 implementation and source audits are complete, pending maintainer-local verification. Preserved source settings do not imply Proxyctl adapter/runtime support.

**XR-5.1–XR-5.3 implementation update (2026-12-25):** SplitHTTP/XHTTP schema and effective-extra validation, builder constraints, nested recursive downloadSettings StreamConfig validation, address/port fields, stream-one prohibition and nested XDrive H3 constraints are implemented and maintainer-verified. The final regression correction added `sessionIDLength` to the XHTTP allowlist in commit `6cd033c`; the maintainer then reported the full local check set passed.

**XR-5.4–XR-5.5 implementation update (2026-12-25):** MASQUE host/path/auth/header/WARP/xmux validation and XDrive service/S3/uint32/xmux validation are implemented with positive/negative/boundary fixtures. XR-5.6 integration tests also cover top-level and nested MASQUE/XDrive pairings, method-selected settings, stream-one prohibition, nested XDrive schema checks without outbound-only mux requirements, and Google Drive H3/non-H3 mux-default preservation. XR-5.7 source differential and call-site audit is complete. Focused commits: `ec69eb0`, `234fe6f`, `bc580e8`, `789a4ad`, `dcb1a4d`, `9c068e1`, `cc8161b`, `0b043e0`, `b612632`, `50b23e6`, `9569405`, `872c19d`, `0b3e0eb`, `89938c31`, `56f38e25`, `355b8bb1`, `9fa552d5`, `303f6e6c`, `b72d7436`, `dc274602`, `3953164f`, `4f9c7ef1`, `fb354278`, `098319b9`, `a2c1e4b5`, `4e1ffbf5`, `d3827f8d`, `ab015988`, `ed6d24fc`, `1c4b616f`, `99794f95`, `dfda1b5e`, and `273a0144`. Maintainer-local verification passed.


**XR-5 closure (2026-12-25):** XR-5.1–XR-5.7 are formally closed and maintainer-verified. The maintainer reports 111 Xray-only tests, 239 structured all-features tests, the full workspace all-target/all-feature suite, formatting, and warning-denied workspace Clippy all passed. Final Clippy corrections: `190fcd7e8153b8a53e9472d47c48fa31c13654bf` and `bc26cc534b9fbf4a7b853c2a3563adc3873a7d29`. This is importer/schema verification, not runtime adapter or native Xray validation; XR-6 and XR-7 remain separate.

## Xray v26.11.9 XR-6.1–XR-6.4 implementation matrix (2026-12-25; maintainer-verified)

| Area | Implementation state | Coverage and boundary |
|---|---|---|
| XR-6.1 SocketConfig (`sockopt` / TLS ECH) | Maintainer-verified | Closed source-struct allowlist; signed int32, TCP Fast Open bool/number, strategy strings, Happy Eyeballs uint64/uint32, customSockopt string members, trustedXForwardedFor and remaining field types. Top-level, TLS ECH `echSockopt`, and nested XHTTP downloadSettings covered. No options are applied. |
| XR-6.2 outbound `mux` | Maintainer-verified | `enabled`, signed int16 concurrency values, exact case-sensitive UDP/443 enum/default behavior; source object preserved. Kept distinct from transport `xmux`. |
| XR-6.3 XDrive outbound prerequisites | Maintainer-verified | VLESS-only, valid non-`none` encryption, empty Flow, zero TestPre, enabled mux/nonnegative concurrency/no `skip`; simplified Reverse account exception retained; nested downloadSettings excluded from outbound-only checks. |
| XR-6.4 `dialerProxy` graph | Maintainer-verified | Resolves forward and backward references by outbound tag; rejects missing targets, duplicate nonempty tags, self-reference and cycles; follows DNS-backed TLS ECH `echSockopt` and effective nested XHTTP downloadSettings after Extra replacement; standalone outbound references without a profile tag namespace are rejected. Empty tags remain untagged. Cycle rejection is an explicit importer safety policy, not a native Xray validation result. |

The implementation is committed in `8ddbea9`, `865bdfc`, `b49c720`, `dca2fd0`, `2d3f7a7`, `7b21251`, `1f1950f`, `516b0e8`, `b047ff1`, `67b48ef`, `5582719`, `053be4c`, `3ab0944`, `2d0c7ac`, `b859c04`, `d37fa2c`, `5ceeb71`, `ed866d4`, `7dfbdda`, `39ac5e9`, `66bb90b`, `903c626`, `107e607`, and `647f136`. XR-6.1–XR-6.4 are maintainer-verified; the maintainer confirmed the final Xray-only, structured all-features, workspace, formatting and warning-denied Clippy checks passed. XR-6.5–XR-6.7 implementation and source audits are complete, pending maintainer-local verification. XR-7 native validation and XR-8 final acceptance remain separate.


## Xray XR-6.5 outbound envelope and tag namespace (maintainer-verified 2026-12-27)

| Area | Implementation state | Coverage and boundary |
|---|---|---|
| `sendThrough` | Typed and source-checked | Accepts IP/special-token forms; CIDR suffix behavior mirrors the source parser's permissive split. Preserved as `xraySendThrough`; never binds an interface or creates a socket. |
| `targetStrategy` | Typed enum validation | Case-insensitive Xray `DomainStrategy` values; preserved as `xrayTargetStrategy`, not applied by the importer. |
| Removed `proxySettings` | Rejected | Presence is rejected, including explicit null under the importer's strict-null policy. Xray reports the setting as removed and points to `streamSettings.sockopt.dialerProxy`. |
| Freedom migration | Source semantics tested | Top-level outbound `targetStrategy` takes precedence; otherwise the built Freedom config strategy migrates to `sockopt.domainStrategy`. That built value selects `settings.targetStrategy` when nonempty, else `settings.domainStrategy`; explicit settings-level `targetStrategy: "asis"` suppresses a non-AS_IS `domainStrategy`. The selected migration overwrites an existing socket value. Freedom/direct are not imported as ProxyNodes. |
| Outbound tag namespace | Validated before flattening | Nonempty tags are unique and case-sensitive; empty tags remain untagged; inbound/routing tags are not targets. Root `outbounds` must be an array. Per-outbound envelope failures remain outbound-local. |

Implementation/test commits: `9ef2411`, `97ba2ae`, `19c14f4`, `c32cfad`, `c7b2123`, `855239e`, `d1e0a16`, `aeca22d`, `d7438d7`, `0a86b37`, `7a0b310`, `278cacf`, `8e08990`, `0d7df15`, `02fd36b`, `211ea8d`, `7d4e26e`, `88dd402`, `0cd7e8f`, `4452023`, `474d139`, `74e071a`, `4ca48ea`, `dd0b824`, `b3ce910`, `3d464c8`, `44534f2`, `2be6f5e`, `4b626b9`, `a4200c0`, `b666c69`. Source-specific skip diagnostics distinguish removed `proxySettings` and Xray special-purpose outbound types. The maintainer subsequently confirmed the focused Xray tests, structured all-features tests, full workspace tests, formatting and warning-denied Clippy passed locally (2026-12-27). The existing profile parser still projects supported nodes and skipped diagnostics; this work does not add complete source-profile archival or execute dependencies.


### XR-6.6 call-site/recursion audit checkpoint

| Call site | Audit result |
|---|---|
| Standalone outbound and profile projection | Common envelope validation is applied per outbound; malformed entries remain skipped individually. The graph extractor shares the parser's stream envelope/transport normalization and only extracts references from schema-valid socket/TLS objects before flattening. |
| Top-level and nested `sockopt` | Same closed `valid_xray_sockopt` schema; nested XHTTP/SplitHTTP download settings recurse with bounded depth. |
| TLS ECH `echSockopt` | Same socket schema; graph edges are active only when TLS security is selected and ECH config is DNS-backed. |
| Outbound `mux` / XDrive | Mux schema is validated once; XDrive checks consume validated values and apply source prerequisites. |
| Alias/Extra handling | `method` wins `network`; XHTTP/SplitHTTP aliases follow the selected parser path; object `extra` replaces outer download settings and `extra: null` leaves them effective. |

Malformed stream/TLS/socket containers are ignored by graph extraction and rejected by the per-outbound parser, preventing unrelated profile-wide errors. Graph edges are extracted only from schema-valid socket objects. Source-specific metadata remains inert; the tag graph is validation-only, with `dialerProxy` retained inside `xraySockopt` rather than represented as linked dependencies. No runtime activation or secret-bearing diagnostics are introduced. The maintainer subsequently confirmed the focused Xray tests, structured all-features tests, full workspace tests, formatting and warning-denied Clippy passed locally (2026-12-27).


### XR-6.7 final differential audit (maintainer-verified 2026-12-27)

| Source area | Confirmed behavior | Importer boundary |
|---|---|---|
| Protocol loader | Lowercases protocol IDs before registry lookup. | Parser dispatch is case-insensitive. |
| `sendThrough` / `dialerProxy` | `dialerProxy` takes precedence; send-through gateway is not applied when a dialer proxy is configured. | Both are preserved as inert source metadata; no network operation. |
| Freedom strategy | Top-level outbound strategy wins; otherwise built Freedom strategy (`settings.targetStrategy` if nonempty, else `settings.domainStrategy`) migrates into `sockopt.domainStrategy`. | Effective enum is validated; no migration is applied to runtime config. |
| Outbound manager | Duplicate nonempty tags rejected; empty tags are untagged; exact tag lookup; missing handler errors at dial time. | Graph checked early against outbound-only tags; cycle rejection is importer safety policy. |

XR-6.5–XR-6.7 implementation/source audits are complete and maintainer-verified (2026-12-27). Unknown-field and explicit-null policies are intentionally stricter than Xray Go JSON decoding. No native runtime activation or complete profile archive is claimed.


Null `streamSettings`/`mux` pointer behavior is covered: generic and MASQUE parsing treat null stream settings as absent, while the Hysteria projection requires its transport object.

## Xray v26.11.9 XR-7 native validation and XR-8 reconciliation (2026-12-27)

Pinned target: XTLS/Xray-core `v26.11.9`, commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`. Exact binary provenance, build command, SHA-256, commands, and complete fixture logs are recorded in [`XRAY_NATIVE_VALIDATION.md`](XRAY_NATIVE_VALIDATION.md).

| Area | Evidence state | Result and boundary |
|---|---|---|
| Native positive differential | Agent-run exact pinned binary; 5/5 accepted (exit 0) | Core protocols/transports/TLS/ECH/REALITY/sockopt/mux/dialer graph, all FinalMask masks, Lua noise script, null `streamSettings`/`mux`, XDNS edge cases all accepted by native Xray and importer. |
| Native strict-policy accepts | Agent-run exact pinned binary; 13/13 accepted (exit 0) | Importer deliberately rejects/skips unknown fields, explicit nulls, removed `proxySettings`, unselected TLS settings, REALITY password/publicKey conflict, and fail-closed missing/cyclic `dialerProxy`; these are documented importer policies, not native schema failures. |
| Native rejects | Agent-run exact pinned binary; 21/21 rejected | 20 align with importer reject/skip behavior; invalid Lua noise script is native-only (`negative-finalmask-invalid-lua`, importer accepts because it has no Lua VM); VLESS short-padding input panics natively (exit 2) but is safely skipped by importer. |
| VLESS encryption parity | Implemented/tested; agent-run checks | Importer mirrors pinned suffix slicing, validates padding and 32/1184-byte keys, accepts valid padded-then-key/key-only/two-key forms, and rejects padding-only/short or malformed forms. Regression test `xr7_vless_encryption_native_parity_tests`; code commit `3e7d32e2`. |
| Profile entry local-skip boundary | Implemented/tested; agent-run checks | Sing-box-core root validation no longer rejects malformed Xray entries profile-wide in all-features builds; entries dispatching to Xray remain outbound-local, while typed sing-box root validation is retained. |
| Local Rust verification | Maintainer-confirmed 2026-12-27 | Xray-only 138 passed; structured all-features 266 passed; workspace all-target/all-feature tests passed; `cargo fmt --all -- --check` passed; workspace warning-denied Clippy passed. |

XR-7 exact-binary evidence and XR-8 differential/doc reconciliation are recorded for code commit `3e7d32e2`. The maintainer subsequently confirmed the focused Xray, structured all-features, workspace, formatting and warning-denied Clippy checks passed on 2026-12-27. Parser admission does not imply runtime adapter support.
