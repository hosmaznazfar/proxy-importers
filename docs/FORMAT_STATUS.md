**Historical SB-3 WireGuard fixture correction (2026-12-24; superseded):** the negative fixture was changed to `port: 65536` because omitting `allowed_ips` is valid for beta peer-tag mode. The maintainer subsequently verified SB-3; no SB-3 rerun remains open.

**Historical SB-3 verification remediation (2026-12-24; superseded):** the initial focused 1.14/1.15 runs exposed shared dial/duration, beta-reference, QUIC/secondary-protocol, profile-error and Clippy issues. The cited correction commits were subsequently followed by the SB-3 maintainer verification closure recorded below; this historical note does not mean SB-3 is currently unverified.

# Import format status

**Current three-core checkpoint (2026-12-27):** Xray v26.11.9 XR-0–XR-8 is closed, including maintainer-confirmed Rust verification and the 39-fixture native differential. Mihomo v1.19.34 is the active source-audit priority: re-check each M batch against the current implementation and pinned upstream before carrying forward old completion claims; maintainer verification and M17 native validation follow the source/code/documentation reconciliation. sing-box stable v1.14.11 native SB-7 is closed (see `SING_BOX_STABLE_1_14_11_CLOSURE.md`); prerelease v1.15.0-beta.5 SB-7.1–SB-7.4 native passes are reported; SB-7.5–SB-7.8 remain pending. SB-5.5–SB-5.7 Rust verification remains pending in the detailed SB-5 record. Keep schema, Rust verification, native validation and runtime activation claims separate.
**SB-7.4 importer parity regression (2026-12-25; verification superseded):** added `singbox_empty_regex_lists_match_native_non_null_slice_semantics` for empty regex arrays in route, DNS and headless rules. Empty lists are accepted but instantiate no matcher; malformed Go regex compilation remains native-only. This regression is covered by the subsequent SB-6 maintainer verification closure.

> Coverage audit: this page records the current implementation baseline and known limits. sing-box is tracked against both v1.14.11 (stable baseline) and v1.15.0-beta.5 (prerelease audit track); 1.15 is not labelled stable or LTS until upstream confirms that status. The dated protocol/field evidence matrix and completion sequence are maintained in [IMPORTER_COVERAGE_MATRIX.md](IMPORTER_COVERAGE_MATRIX.md) and [IMPORTER_COVERAGE_PLAN.md](IMPORTER_COVERAGE_PLAN.md). Matrix classifications are preliminary until their fixtures and native-validation evidence are complete.

**Sing-box verification and release-pin refresh (2026-12-24):** stable 1.14.11 and prerelease 1.15.0-beta.5 remain the schema pins; beta5 is not stable or LTS. The maintainer reports SB-2 and SB-3 passed focused tests for both feature tracks, formatting, full workspace all-target/all-feature tests and warning-denied Clippy. SB-4.1 registry/envelope, SB-4.2 existing-endpoint differential and SB-4.3 IKEv2 client/server schemas are maintainer-verified on both pinned tracks. SB-4.3 adds strict client/server authentication, proposal and identity parsing, transport cross-field checks, server address-pool validation, routes and DNS. The final IKEv2 audit tightened DN hex values to complete DER TLVs, enforced the upstream 253-byte split-DNS domain limit, aligned beta5 server/user address-pool validation with `option.BuildVPNAddressPools`, and rejected IPv4-mapped IPv6 pool prefixes shorter than `/96`; the maintainer's OpenVPN fixture and Clippy regressions were corrected and checks rerun successfully. SB-4.4 SSTP and SB-4.5 MASQUE client/server schemas, plus SB-4.6 endpoint graph closure, are now implemented and source/diff-audited. The final audit corrected SSTP Listable scalar/array and independent inline/path certificate precedence, matched MASQUE per-user route overlap/duplicate behavior to `buildAllowedRoutes`, distinguished server ListenOptions detours from client DialerOptions detours, and added nested Tailscale, DNS resolver, namespace and certificate-provider reference checks. Maintainer-local verification for SB-4.4–4.6 passed with the complete check set on 2026-12-24; SB-4 is closed. Endpoint data remains profile-archived and is never activated or flattened into standalone nodes. Native sing-box stable SB-7 is now closed; prerelease beta.5 SB-7.5–SB-7.8 remains pending as tracked in `SING_BOX_NATIVE_VALIDATION.md`.

**SB-3.4 QUIC outbound schemas (2026-12-24):** Hysteria, Hysteria2 and TUIC now have strict standalone and profile-level validators for both pinned tracks. Coverage includes QUIC windows/timeouts/packet limits, Hysteria byte-rate/Mbps precedence and minimum speed, port-range conflicts and hopping intervals, Hysteria2 Salamander/Gecko obfuscation and BBR options, Realm URL/STUN/IP/port-mapping/HTTP-client options, TUIC UUID/congestion/UDP relay modes, and shared TLS/dialer fields. The upstream differential audit corrected Hysteria rate-field precedence, rejected conflicting nonzero `server_port` plus `server_ports`, accepted valid inactive hop intervals when no port ranges exist, and resolved Hysteria2 Realm named HTTP-client references. Historical SB-3.4 source/diff checkpoint; its phase-level verification was subsequently closed by the SB-3 maintainer verification record. No native sing-box binary validation is implied by that Rust verification.

**SB-3.5 cross-protocol audit corrections (2026-12-24):** Hysteria now accepts both `auth` and `auth_str` and mirrors the constructor's plaintext `auth_str` precedence; byte-rate `up`/`down` values likewise take precedence over Mbps fallbacks. Hysteria/Hysteria2 port hopping and Hysteria2 Realm are schema-validated but remain profile-level data because they do not supply a single concrete server port for `ProxyNode`; explicit safe skip reasons and archive tests prevent them from being silently flattened. Hysteria2 Realm named HTTP-client references are resolved. Realm port mapping conflicts with IPv6 only when enabled; disabled settings are inert, and nonpositive timeout/lifetime values use upstream defaults. These are source-backed compatibility corrections; the subsequent SB-3 maintainer verification closure supersedes the earlier pending status.

**SB-3.5 outbound-reference and registry closure (2026-12-24):** the final audit now validates stable string references versus beta5 OutboundReference objects at the schema boundary, including Selector defaults, group members, DialerOptions detours, DNS transport detours, inbound Reality handshake detours, route final/action references, and remote rule-set/GeoIP/Geosite download detours. Parameterized references are accepted only for the tagged upstream ParameterizedOutbound endpoints: WireGuard peer selection and Tailscale exit-node selection. WireGuard peer tags and on_demand are beta-only; peer selection requires the non-legacy peer-routing mode (no peer AllowedIPs), checks peer existence/uniqueness, models the upstream derived tag (first peer retains the endpoint tag), and rejects derived-tag collisions. Dependency validation includes direct outbound detours and endpoint/group cycles. Endpoint dialer validation is version-aware for both schema tracks. Hysteria's deprecated recv_window_conn/recv_window/disable_mtu_discovery fields now follow their upstream fallback types and precedence; byte-rate fields take precedence over Mbps values, and QUIC max_concurrent_streams accepts the full uint64 range. These changes have source-backed regression fixtures. Historical SB-3 readiness note; the maintainer subsequently confirmed SB-3 Rust verification passed. No native binary validation is implied.

**Core-first gate (reconciled 2026-12-27):** Xray importer acceptance is closed and maintainer-verified. Mihomo batch-by-batch source/code/documentation reconciliation is active; Rust verification and M17 native validation follow that audit. sing-box stable native validation is closed, beta native validation remains open, and SB-5.5–SB-5.7 Rust verification remains open in the detailed records. The remaining cross-core regression gate must compare equivalent profiles, preservation and version/capability behavior before downstream VPN/mobile phases are treated as fully unblocked.

**SB-2 acceptance (2026-12-23):** maintainer reports all focused stable 1.14.11 and prerelease 1.15.0-beta.5 structured feature-track tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed after the final direct/VMess/Tailcat fixture corrections. SB-2 is maintainer-verified. This is Rust importer verification only; exact-version native sing-box binary validation remains reserved for SB-7.

**SB-3 start (2026-12-23):** the outbound audit is pinned to stable v1.14.11 and prerelease v1.15.0-beta.5. Initial source inventory confirms both tags register direct, bridge, block, selector, urltest, SOCKS, HTTP, Shadowsocks, Snell, VMess, Trojan, Naive (real or build stub), Tor, SSH, ShadowTLS, VLESS, AnyTLS, Hysteria/TUIC/Hysteria2 (real or QUIC stub), plus removed ShadowsocksR and WireGuard stubs. Beta5 additionally registers Tailcat as an outbound; MASQUE remains endpoint-only, not an outbound. The current importer already skips Tor, Tailcat, removed WireGuard, endpoint-only MASQUE and importer-only aliases rather than flattening them. SB-3.1 now audits common dialer fields, graph references, group schemas and explicit per-version/build dispositions. Upstream evidence: tagged `include/registry.go`, `include/quic.go`/`include/quic_stub.go`, `include/naive_outbound.go`/`include/naive_outbound_stub.go`, `include/tailscale.go`/`include/tailscale_stub.go`, `option/outbound.go`, `option/group.go`, `option/tor.go`, `option/direct.go`, and `protocol/group/{selector,urltest}.go`.

| Format | Status | Notes |
|---|---|---|
| Share links / subscriptions | Implemented | URI parser and Base64 text subscription support |
| sing-box JSON | SB-1–SB-4 and SB-6 Rust coverage maintainer-verified; SB-5.1–SB-5.4 verified; SB-5.5–SB-5.7 Rust verification pending. Stable v1.14.11 native SB-7 closed; beta.5 SB-7.1–SB-7.4 passes reported and SB-7.5–SB-7.8 pending. | Versioned `sing-box-1-14` (stable 1.14.11) and `sing-box-1-15` (prerelease 1.15.0-beta.5) tracks remain separate. The legacy `sing-box` facade targets stable 1.14.11. Stable native evidence is in `SING_BOX_STABLE_1_14_11_CLOSURE.md`; beta native procedure and outstanding ledger are in `SING_BOX_NATIVE_VALIDATION.md`. SB-5.5–SB-5.7 are implemented/source-audited but their maintainer-local Rust check set is not recorded as complete. Beta.5 is not stable or LTS. |
**sing-box feature/registry architecture (2026-12-23):** `sing-box-core` is the shared importer implementation feature; `sing-box-1-14` and `sing-box-1-15` independently compile the stable 1.14.11 and prerelease 1.15.0-beta.5 schemas. The legacy `sing-box` feature remains a stable 1.14 facade. Explicit `SingBoxJsonImporter` instances now have distinct registry IDs and can coexist. Version-only facade builds require explicit registration rather than silently selecting a default schema. Cross-feature test gating and a conflicting TLS regression fixture were corrected in the initial architecture pass. The maintainer reports the feature-matrix tests, formatting and warning-denied Clippy passed after the initial architecture fixes. Differential fixes version-gate dial bind-address prefixes and beta-only connection rotation, reject non-native/non-mappable outbound aliases, and recognize the beta-only IKEv2/SSTP/MASQUE endpoint registry while preserving those endpoint objects as inactive profile data. The current DNS batch adds recursive default/logical rule validation, match-field type checks, all six DNS action variants, response-match requirements for `race`, listable numeric user IDs, typed interface-address maps, and explicit 1.15-only gates for `gateway_mac_address`, `dns_server_address`, `dns_search_domain`, beta protocol match values, and beta Prefixable CIDR forms. DNS query-type and response-code representations are checked against the tagged option types and the exact `github.com/miekg/dns v1.1.72` enum maps pinned by both core tags. Synthetic positive/negative DNS regressions are committed and await maintainer verification. The audit uses the exact v1.14.11 and v1.15.0-beta.5 `option/rule_dns.go` sources and the corresponding `option/rule_action.go`; it is not a native sing-box validation result. The follow-on transport batch now covers every type registered in the pinned 1.14.10 DNS transport registry and adds beta-only IKEv2/SSTP DNS transports behind the 1.15 schema gate. It includes QUIC (`quic`) and HTTP/3 (`h3`), DHCP, resolved, Tailscale, OpenConnect and OpenVPN endpoint-backed transports, with strict transport-specific key/type checks. Build-tagged stub registrations remain valid source schemas but do not imply those transports are present in a particular binary. Positive/negative fixtures are committed and await maintainer verification. The DNS root options are now also checked against the tagged `option/dns.go` and `dns/router.go`: `client_subnet` must be a Prefixable IP/prefix, `optimistic` accepts its boolean or strict object representation, and enabling it together with `disable_cache` or `disable_expire` is rejected. Synthetic root-option regressions are committed and await maintainer verification. DNS cross-reference/runtime validation is now covered: DNS server tags are required and unique, `final` and route/evaluate actions resolve to declared servers, default/evaluate `fakeip` restrictions are enforced, `preferred_by` resolves to outbounds/endpoints implementing `adapter.OutboundWithPreferredRoutes` (bridge plus supported stable/beta endpoint types), not DNS server tags, and beta DNS server/search-domain map keys are restricted to the pinned source-type set. Rule-order checks enforce evaluate-before-respond, unique evaluate tags, tagged/anonymous response references, response-match prerequisites, and logical-subrule restrictions. The validator also mirrors runtime restrictions for DNS `race`, reject reply mode, route-options emptiness, and `client_subnet` versus `remove_client_subnet`. Synthetic regression fixtures are committed and await maintainer verification. The DNS matcher semantic pass now parses stable CIDR strings and beta Prefixable CIDRs, validates the upstream port-range grammar, mirrors nested default-rule zero-value checks, rejects nil prefix elements and empty DNS record strings. Full regex compilation and DNS RR zone/base64 parsing remain native-only; new positive/negative fixtures were added to `SING_BOX_NATIVE_VALIDATION.md` for both exact core versions. DNS profile-level references are now checked too: endpoint-backed DNS transports must resolve to the correct endpoint type, `resolved` DNS transports must resolve to a `resolved` service, and DNS rule-set tags (including nested logical-rule references) must exist under `route.rule_set` and be unique. This is implemented from the pinned transport `Start` methods and RuleSetItem lifecycle; synthetic regressions are committed. Route rule-set coverage now includes inline/local/remote schemas, recursive headless rules, stable/beta CIDR forms, format inference, upstream multi-tag constraints (inline single-tag only; local/remote multi-tag require {tag} in path/URL and remote non-empty initial_path), remote HTTP-client and detour rules, and tag uniqueness. Top-level HTTP-client definitions are validated; remote rule-set references and route default HTTP/DNS resolver references are cross-checked. Native rule-set fixtures were added for both pinned versions; Go RE2 regex compilation remains native-only. Additional profile sections, remaining protocol-specific schemas, and native validation for both exact core versions remain open.

**Route rule/action schema batch (2026-12-23):** the previously defined route-rule helpers are now wired into the top-level route.rules validation. Default and logical rules are recursively checked, nested rules are match-only, and action unions cover route, bypass, route-options, reject, hijack-dns, sniff and resolve. Stable/beta differences are enforced for protocol match values and resolve.route_only; synthetic positive/negative regressions cover the principal branches. Cross-reference validation for action targets and exact-binary validation remain pending; maintainer Rust verification is pending.

**Route profile reference batch (2026-12-23):** route final and action outbound targets, resolve-action DNS servers, inbound matchers, nested rule-set/preferred_by references, and GeoIP/Geosite download detours are checked against declared tags. Preferred-route references are restricted to upstream-supported outbound/endpoint capabilities, with prerelease endpoint types gated to 1.15. Duplicate inbound tags are rejected. Synthetic valid/missing-target regressions are committed. Maintainer Rust verification and exact-binary native validation remain pending.

**Route matcher semantic batch (2026-12-23):** empty domain/domain_suffix values are rejected consistently in route, DNS, and headless rule validators. CIDR and port-range checks have positive/negative route fixtures. Go RE2 compilation for domain_regex, process_path_regex, and package_name_regex is explicitly native-only, with exact positive/negative fixtures added to the native validation guide. Maintainer Rust and native-binary verification remain pending.

**SB-2.2 HTTP receive-window correction (2026-12-23):** upstream `option/simple.go`, `option/http.go`, `option/inbound.go`, `protocol/http/inbound.go`, and `protocol/mixed/inbound.go` are byte-for-byte unchanged between stable v1.14.10 and v1.14.11; the corresponding HTTP option and constructor files are also unchanged between prerelease beta4 and beta5. The shared `MemoryBytes` parser in the exact sing dependency commits accepts nonnegative integer JSON values and integer strings with the `b`, `k`/`kb`, `m`/`mb`, `g`/`gb`, `t`/`tb`, `p`/`pb`, and `e`/`eb` units (case-insensitive); it does not accept arbitrary strings, fractional quantities, or `KiB`/`MiB` spellings. The importer now validates that grammar and rejects negative values and multiplication overflow rather than preserving Go's wraparound edge behavior. It also mirrors Go JSON decoding for integer options: `null` becomes the zero value for HTTP/2 `max_concurrent_streams` and HTTP/3 `initial_packet_size`, while those fields remain rejected for HTTP/1 because they are unknown in that version. Mixed inbounds explicitly reject HTTP-only version and receive-window fields. Positive and negative regressions are committed in `7b87f533`, `88bc844e`, and `02e6f154`; the maintainer confirmed formatting, focused tests on both feature tracks, both full structured feature suites, workspace tests and warning-denied Clippy passed. Beta5's release also adds Tag Options to outbound/endpoint references and updates Tailscale, OpenConnect, MASQUE and Tailcat schemas; those changes belong to the relevant later outbound/endpoint/routing phases, not this HTTP/mixed batch.

**Inbound registry/common-listener batch (2026-12-23):** the versioned inbound registry is enforced (Tailcat beta-only; removed ShadowsocksR rejected). Shared listener types and legacy inbound fields are checked; strict schemas now cover direct, redirect, tproxy and SOCKS, including SOCKS users/domain resolver. Inbound detour and domain-resolver DNS references are checked. Maintainer Rust verification passed in the 2026-12-23 full check set. HTTP/mixed, TUN, protocol inbounds, QUIC, Cloudflared and Tailcat nested schemas remain separate SB-2 work.

**HTTP/mixed inbound batch (2026-12-23):** strict HTTP/mixed envelopes and inbound TLS base fields are validated, including the beta-only client-certificate SHA field. HTTP v1.15 beta version gates cover HTTP/2 and HTTP/3 flattened fields, HTTP/3 TLS requirement, and set_system_proxy compatibility. The maintainer's 2026-12-23 full Rust check set passed. SB-2.2 is maintainer-verified against the refreshed 1.14.11 and beta5 tags.

**Inbound TLS nested-options batch (2026-12-23):** ACME/DNS-01, shared and inline certificate providers, ECH, and Reality now have nested schema checks and runtime cross-field constraints. Certificate-provider tags/HTTP clients and Reality handshake references are resolved against profile tags. ECH key parsing follows standard-TLS versus Reality runtime behavior; Reality dialer network and address fields use the shared exact validators. Maintainer Rust verification passed in the 2026-12-23 full check set. PEM/file contents, cipher-suite availability and kTLS platform checks remain native-only; native validation remains pending in SB-7.

**SB-2.3 Shadowsocks/Snell source-audit batch (2026-12-23):** the upstream option structs and protocol constructors were checked in stable v1.14.11 and prerelease v1.15.0-beta.5. Snell's `obfs_mode` (v5) and `mode` (v6) are flattened top-level fields decoded through version-specific excluded-field structs, not nested `obfs_options`/`v6_options` objects; the opposite version's field is rejected. The importer now matches that wire shape and version gate, with PSK and user-key bounds retained from the protocol implementation. Shadowsocks' options struct accepts a top-level `password` even when the constructor ignores it: for `none`, and for AEAD multi-user/managed modes where per-user credentials are used. The validator now accepts those ignored values while preserving type checks and required password validation for single-user and 2022 modes. Source code for the Shadowsocks option struct, relay constructor and Snell inbound constructor is identical between the current pins; the beta5 Shadowsocks inbound change only adds inbound-detour propagation and does not change option validation. Regression commits: `874c1fc6`, `0f535955`, `982ba82d`, `c24774bf`, `3a3a279a`. Static audit and maintainer Rust verification complete (2026-12-23): formatting, focused regressions, both feature tracks, full workspace all-target/all-feature tests and warning-denied Clippy passed.

**Shadowsocks/Snell inbound batch (2026-12-23):** strict schema and cross-field validation now covers Shadowsocks cipher/mode combinations, users, relay destinations, managed mode, network lists and multiplex options; Snell v5/v6 option gates and credentials are validated. Common listener validation rejects removed proxy-protocol flags. The maintainer confirmed the combined SB-2.3 focused regressions, formatting, both feature tracks, full workspace tests and warning-denied Clippy passed.

**SB-2.4 VMess/Trojan user and fallback batch (2026-12-23):** source review against the pinned option structs, protocol constructors, official inbound references and shared authenticator found the following behavior. Both VMess and VLESS use `gofrs/uuid/v5` parsing and fall back to UUIDv5 derived from the original string when parsing fails; the importer mirrors the accepted UUID text forms and rejects duplicate effective identities (including equivalent canonical/compact/braced forms and repeated fallback strings). VMess `alterId` is a Go `int`; the constructor creates legacy IDs only when the value is greater than zero, so negative values are accepted and behave as zero rather than being rejected. Trojan requires a non-empty users list per its documented schema and a string password per entry. Repeated passwords across users and multiple passwords for one username are valid: the upstream authenticator groups password lists by username. TLS, V2Ray transport, multiplex and fallback checks remain in place, including the requirement that ALPN fallbacks have TLS enabled. Regression tests exercise both schema tracks. Implementation commits include `a9b744b9`, `49afd66d`, `04b7413a`, and `05d19f7b`. Rust verification is pending in the consolidated SB-2 check; no native validation is claimed. Upstream references: [VMess inbound reference](https://sing-box.sagernet.org/en/docs/configuration/inbound/vmess/), [Trojan inbound reference](https://sing-box.sagernet.org/en/docs/configuration/inbound/trojan/), [VMess option struct](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/vmess.go), [Trojan option struct](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/trojan.go), [VMess constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/vmess/inbound.go), [Trojan constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/trojan/inbound.go), [VMess UUID fallback implementation](https://github.com/SagerNet/sing-vmess/blob/cfd88b812f47/service.go), [VLESS UUID fallback implementation](https://github.com/SagerNet/sing-vmess/blob/cfd88b812f47/vless/service.go), and [authenticator password grouping](https://github.com/SagerNet/sing/blob/36ef201ba833/common/auth/auth.go).

**SB-2.5 VLESS/AnyTLS/ShadowTLS/Naive inbound batch (2026-12-23):** the four option structs were compared at both pinned tags. `option/vless.go`, `option/shadowtls.go`, and `option/anytls.go` are identical; `option/naive.go` changes only outbound fields, not its inbound schema. VLESS uses the same sing-vmess UUIDv5 fallback as VMess, supports only the documented empty or `xtls-rprx-vision` flow values, and Vision requires TLS directly without a V2Ray transport. AnyTLS passwords are keyed by SHA-256 in both pinned implementations, so duplicate passwords overwrite the prior user and are rejected by the importer; the `padding_scheme` parser requires a valid integer `stop` setting for nonempty custom text. The stable v1.14.11 AnyTLS constructor rejects an explicitly supplied nonempty list that joins to empty bytes, while beta5 defaults an empty byte slice to the default padding scheme; the validator and tests preserve that difference. Naive requires at least one auth user, accepts repeated usernames with multiple passwords, defaults an empty network setting to TCP+UDP, and requires TLS whenever UDP/QUIC is included; its congestion-control enum is `bbr`, `cubic`, or `reno`. ShadowTLS defaults omitted version to v1, requires a default handshake address unless v3 `wildcard_sni` is `all`, requires nonempty v3 users, and only supports the documented version-specific fields. The v2 password is optional in the actual constructor; v3 user name/password strings are optional fields in the tagged option struct. Stable ShadowTLS dialer detours are strings, while beta5 uses `OutboundReference` (string or `{tag,...}` object); both shapes are validated by version. The pinned protocol constructors differ in reference representation and internal HTTP/TLS plumbing, but the schema-relevant behavior above is accounted for. Regression fixtures cover both tracks. Commits: `65199f00`, `06d17661`, `d399bfea`, `6aa90dfe`, `97f6a684`, `c8448cde`, `37f60cc1`, `6d2469b3`, `5b3c4834`, `322be782`, `9c312c58`, `8e2832e1`, `da854dfe`, `b3c01e58`, `0da95c60`, `1e4db955`, `56b5ae4a`, `935d6e32`, `82c757b8`, `d4ff1843`, `0c532976`, `f3fae4ab`, and `5894fe0c`. Maintainer formatting and Rust verification remain pending. Upstream references: [VLESS inbound](https://sing-box.sagernet.org/en/docs/configuration/inbound/vless/), [AnyTLS inbound](https://sing-box.sagernet.org/en/docs/configuration/inbound/anytls/), [ShadowTLS inbound](https://sing-box.sagernet.org/en/docs/configuration/inbound/shadowtls/), [Naive inbound](https://sing-box.sagernet.org/en/docs/configuration/inbound/naive/), and the pinned [VLESS options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/vless.go), [AnyTLS options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/anytls.go), [ShadowTLS options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/shadowtls.go), and [Naive options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/naive.go).

**SB-2.6 Hysteria/TUIC/Hysteria2 inbound batch (2026-12-23):** audited `option/hysteria.go`, `option/hysteria2.go`, `option/tuic.go`, the shared `QUICOptions`, and all three inbound constructors in sing-box v1.14.11 and v1.15.0-beta.5. The Hysteria and TUIC inbound option structs are unchanged; Hysteria2's STUN server list moves from `Listable` to `LegacyListable` in beta5, preserving the accepted scalar-string and string-array forms. `QUICOptions` is unchanged. The sing-box protocol constructors are identical between the pins; the pinned `sing-quic` dependency has internal packet-codec/Realm transport refactors, but its authentication maps retain their relevant semantics: Hysteria and Hysteria2 key users by effective password (duplicates overwrite), while TUIC keys users by parsed UUID (duplicates overwrite). The importer now validates Hysteria's `NetworkBytesCompat` number/unit forms, base64 `auth` bytes and nonempty `auth_str` precedence, effective-password collisions, legacy receive windows, bandwidth values and QUIC options. Hysteria2 validates optional users and password collisions, Salamander/Gecko obfs, the file/proxy/string masquerade union, BBR profile, bandwidth, and Realm server/realm/STUN/HTTP-client/IP-family/port-mapping constraints. TUIC validates UUID forms and duplicate identities, congestion-control values, durations (rejecting negative heartbeat timers that would panic in the upstream ticker), TLS and QUIC options. All three require enabled TLS. The Realm HTTP-client dialer now handles the stable string detour and beta5 `OutboundReference` string/object forms.

**SB-2 integration repair (2026-12-23):** Restored 79 shared DNS/route/inbound validator definitions from the last known-good SB-2.3 revision after the final compile exposed missing symbols; reinstated the prior inline protocol dispatch while retaining dedicated TUN, Cloudflared and beta-only Tailcat validation. Rust verification is pending.

**SB-2.7/SB-2.8 special-inbound and registry-closure batch (2026-12-23):** strict TUN validation now covers interface/netns, MTU, IP/prefix and DNS lists, route/rule-set filters, UID and base-0 UID ranges, MAC filters, fwmarks, UDP timeout/NAT behavior, platform HTTP proxy and deprecated removed fields. The constructor constraints auto_redirect requires auto_route and beta multi_queue requires the Go stack; Linux/App Store availability remains platform-dependent and is not guessed. Cloudflared validates its Base64 JSON token envelope (account tag, tunnel UUID, optional secret and endpoint/region exclusivity), HA connection count type, protocol/edge-IP/datagram enums, post-quantum, grace-period duration, region and both dialer option objects. Tailcat is accepted only in the 1.15 prerelease schema; private/preshared/user keys must decode as standard Base64 to 32 bytes, the private key must be nonzero, user public keys must be unique, and DERP map URLs, region/server alternatives, conflicts, nested outbound TLS, HTTP client and dialer fields are checked.

The registry comparison covers both exact tags. TUN is registered in both; Cloudflared is registered in both with a with_cloudflared implementation or error stub; Tailcat is registered only in beta with a with_tailscale implementation or error stub. The removed ShadowsocksR stub is explicitly rejected. Cross-reference checks now resolve TUN route-address-set and route-exclude-address-set tags, Cloudflared control/tunnel dialer detours and DNS resolvers, Tailcat outbound detour/DNS resolver/HTTP-client references, and network-namespace references. The validator distinguishes common inbound ListenOptions detours from the outbound DialerOptions detours used by Cloudflared and Tailcat. Duplicate network-namespace and inbound tags are rejected. Regression fixtures are committed, but consolidated Rust verification for SB-2.4 through SB-2.8 remains pending. Native validation is deferred to SB-7; no listener or host networking behavior is activated by the importer.


The build-tag audit is explicit: `include/quic.go` registers the real Hysteria, TUIC and Hysteria2 inbounds and Realm service under `with_quic`; the identical `include/quic_stub.go` files in both pins register stubs returning `ErrQUICNotIncluded` when `with_quic` is absent. The same stub also makes Naive's HTTP/3 listener unavailable, while its TCP-only path remains separate. These are runtime build capabilities, not reasons to discard the protocol schemas during import. Regression tests cover both schema tracks, including the beta5 HTTP-client detour object. Commits: `6ea7dcec`, `9502b4fe`, `a9ddd52d`, `717852e4`, `d8d88fa6`, `58c5cb35`, `c850b72c`, `4e398824`, `5db4fe25`, `09699fac`, `0f6a82d2`, `61cbdcc0`, `f75c30e7`, and `6aa34570`. Source/diff audit is complete; maintainer formatting, focused tests, both feature tracks, workspace tests and warning-denied Clippy are pending. Upstream references: [Hysteria options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/hysteria.go), [Hysteria2 options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/hysteria2.go), [TUIC options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/tuic.go), [QUIC options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/http.go), [with_quic registrations](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/quic.go), and [without-QUIC stubs](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/quic_stub.go).

| Xray JSON | Implemented with explicit limits | Feature-selectable structured importer; supports Xray MASQUE client outbounds with strict address/port and remoteDNS IP validation (source-specific DNS list retained opaquely; runtime support not implied); the five-case Trojan/Shadowsocks/Hysteria/WireGuard/MASQUE batch is maintainer-verified by focused regression, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy; rejects non-empty Trojan Flow because the v26.11.9 builder removed it; validates the documented Shadowsocks AEAD and Shadowsocks 2022 cipher names; explicitly rejects device-level WireGuard rather than flattening peers; supports Xray Hysteria v2 only, not v1; supports selected RAW/TCP (`rawSettings` and legacy `tcpSettings`), WebSocket, gRPC, HTTPUpgrade and XHTTP; removed HTTP/H2 transport names are rejected (host/path/mode normalized; documented direct XHTTP settings are type-checked and retained as opaque `xrayXhttpSettings`, including advanced fields and `extra`), Hysteria v2 and mKCP transport subsets; accepts current `method` and legacy `network` spellings with upstream `method`-over-`network` precedence (non-selected settings objects still rejected); mKCP tuning fields are strictly type/range checked and retained as a structured option object. Xray `streamSettings.sockopt` is validated against the reviewed v26.11.9 selected field/type/range/enum subset and retained intact as the source-specific `xraySockopt` JSON option; no runtime activation is implied. Existing TLS/REALITY and Hysteria v2 paths remain constrained to documented subsets. REALITY client imports require a non-empty `password` (or legacy `publicKey`) and non-empty `fingerprint`; the maintainer reports the focused required-field/alias regressions, formatting, full workspace tests and Clippy passed. The documented advanced TLS fields are now retained as opaque source-specific `xrayTlsSettings` data after strict known-field/type checks; certificate/key material, master-key-log paths and ECH socket options remain sensitive and are not activated by Proxyctl. The legacy/debug TLS `show` field is retained in the opaque `xrayTlsSettings` object (not normalized or activated), preserving mobile-client exports such as NapsternetV. The maintainer reports the retention regression, embedded NapsternetV V2Ray import regression, structured importer tests, formatting, full workspace tests and warning-denied Clippy all passed. The expanded XHTTP schema preservation/type-check regression is maintainer-verified; the maintainer reports the focused regression, structured importer tests, formatting, full workspace tests and warning-denied Clippy passed. FinalMask envelope validation is maintainer-verified: it checks the v26.11.9 TCP/UDP mask registries, array/item/settings object shapes, and QUIC parameter names/types/enums; QUIC receive windows, idle timeout, keepalive and incoming-stream ranges are checked against the tagged source builder; the maintainer reports the focused regression, formatting, full workspace tests and warning-denied Clippy passed. A follow-up now parses Xray's documented decimal bandwidth units and enforces the 65,536-byte/s nonzero minimum plus `force-brutal` upload semantics; the maintainer reports the focused FinalMask regression, formatting, full workspace tests and warning-denied Clippy passed. The complete source object is preserved. Nested FinalMask validation now covers every registered Xray v26.11.9 TCP/UDP mask type: `filter`, `header-custom`, `fragment`, `sudoku`, `xmc`, `mkcp-legacy`, `noise`, `salamander`, `xdns`, `xicmp`, `realm`, and `udphop`. The implementation adds direction-aware settings allowlists, nested field types, range/enum/IP/port checks, custom sequence structure, XDNS resolver and QUIC/TLS structure, Realm URL/STUN/port-mapping shape, and XMC profile identity/texture field checks. Positive preservation and malformed-input regressions cover all six remaining types; the maintainer reports the focused FinalMask regression, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy all passed. A follow-up Clippy-only correction replaced manual prefix slicing with `strip_prefix` and `map(...).flatten()` with `and_then`; the maintainer reran all checks successfully. This remains schema/selected-builder validation, not full semantic parity: Lua scripts and noise expressions are not compiled, custom packet/transform byte payloads are not decoded, XDNS IDNA/domain construction and all resolver URL edge cases are not fully replicated, and cryptographic XMC texture signatures are not verified. The complete FinalMask object remains preserved opaquely; no runtime support is implied. Xray v26.11.9 pin and certificate-name settings are scalar comma-separated strings (not JSON arrays); the importer rejects pin arrays and `allowInsecure: true`, which the current Xray builder rejects as a removed feature. The maintainer reports the dedicated current comma-separated multi-pin/removed-option regression, the structured importer tests, formatting, full workspace tests and warning-denied Clippy all passed. Transport and sockopt regression tests are also verified. This is not full Xray transport or outbound-schema parity |
| SIP008 JSON | Implemented with explicit limits | Feature-selectable structured importer; combines plugin/plugin_opts, archives per-server IDs and usage counters as source profile metadata, and does not treat source-only IDs as runtime node options. When present, root version must be integer 1, usage counters must be unsigned integers, server IDs must be UUID-shaped and unique, remarks are bounded/control-free, and endpoint/credential/plugin fields receive bounded type/content checks. For compatibility, omitted version, ID and remarks remain accepted by the legacy parser path. Custom-field round-trip and downstream plugin support remain incomplete. Focused synthetic regressions are committed; maintainer reports SIP008-focused tests, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed |
| Mihomo / Clash YAML | Implemented with explicit limits | YAML parser; prior M1–M16 implementation/verification records are being re-audited against v1.19.34 source and current code. The 2026-12-27 M1 pass found and corrected additional REALITY Base64 CR/LF and nested-key handling, VLESS encryption padding bounds and ALPN sequence typing, common weak-bool TLS/UDP and TLSMirror flag decoding, protocol-scoped TLS/SNI normalization, Hysteria v1 null defaults/empty ports/effective protocol and auth precedence, WireGuard slice/Base64/reserved/multi-peer/weak-integer semantics, and AmneziaWG weak bool/int/string scalar conversion. Regression tests are committed but these new changes await maintainer-local Rust verification. Hysteria v1 CA/CA-string remain rejected because they are absent from the pinned HysteriaOption schema. WireGuard optional MTU/workers/keepalive/refresh scalar nulls follow the decoder's zero-default behavior, and null elements in `[]uint8` reserved lists decode as zero; WireGuard multi-peer execution remains distinct from the current single-node projection; peer arrays and endpoint reserved metadata are retained, but a dedicated tunnel/profile model is future work. AmneziaWG I1–I5/J1–J3 legacy/v3 generator grammars and JC/JMin/JMax/S1–S4 semantic bounds are implemented in M2 with explicit importer resource ceilings; device activation remains outside importer scope. M17 exact-binary native validation remains pending; its procedure is expanded in MIHOMO_NATIVE_VALIDATION.md. |
| OpenVPN profile files (`.ovpn`) | Implemented with explicit conversion limits | Bounded client-profile parser; multiple remotes and `<connection>` blocks, repeated identical inline blocks, inline CA/cert/key and inline username/password, `keepalive` conversion, `udp-client`/`tcp-client` normalization, `data-ciphers` list conversion, and warnings for client-local device/route/DNS/socket/tuning settings; external credential files, executable hooks, incomplete certificate pairs, and unrepresentable compression modes remain fail-closed; the first hardening batch adds DNS/IP remote-host validation, remote argument and decimal-port checks, exact global `proto` arity, inline material/credential size bounds, and control-free bounded inline credentials (maintainer reports tests passed). Follow-on groups are committed and pending verification: TCP/UDP client aliases (including v4/v6 variants) with explicit family-loss warnings; typed cipher/digest/compression/key-direction/device/timer/MTU/port checks and directive arity; forward-only defaults for connection-scoped options, profile-wide directives and profile-level credentials applied across blocks regardless of position, and per-block remote/port/proto/TLS settings; and a non-secret normalized profile archive plus explicit loss/security diagnostics. `connect-timeout` is retained as a per-remote diagnostic rather than mis-mapped to Mihomo `handshake-timeout`. This is not raw `.ovpn` round-trip or native-core validation |
| WireGuard .conf | Implemented | Multiple peers and profile-level settings preserved; unknown sections, duplicate keys, invalid endpoint hosts and prohibited hook directives rejected |
| WGTunnel plain WireGuard .conf | Supported | Standard WireGuard syntax only; app-specific containers not supported |
| AmneziaWG .conf | Implemented | AWG fields preserved; compatibility/version validation is consumer-specific |
| NapsternetV `.nvpm` / `.nvpt` / `.npvs` / `.npvt` | Broad practical support for common `.nvpm` and `.nvpt` cases; NPVO1, NPVT1 and creator-passphrase NPVS Gen-1/Gen-2 paths are implemented | Strict NPVO1, authenticated NPVS Gen-1 v0/1 and Gen-2 v5 decryption, and the documented three-chunk NPVT1 legacy container; embedded Xray `v2rayJson` outbounds (including mux and common TCP/Reality/TLS variants) are normalized; NPVTSUB1 marker is recognized with an explicit unsupported-generation diagnostic, but its framing is not documented/fixture-verified and import remains unsupported; NPVS Gen-2 key method 2 (diagnosed explicitly but not decoded), AppKey/recipient-private-key unlock, producer-signature and optional content-digest verification |
| NPV Tunnel `.npv4` / `.inpv` | Detection only | Reported as a separate subtraction-cipher family; no compatible licensed implementation, verified format specification, or authorized fixture is established |
| HA Tunnel Plus .hat / .ha | Partial: user-passphrase AES-128-ECB decoder; imports embedded Xray/V2Ray outbounds and valid share links | Active method/device/expiry lock metadata is rejected; app-specific SSH/payload settings are not mapped; no genuine device-produced fixture has been validated |
| HTTP Injector .ehi | Partial: MIT decoder integrated for HTTP Injector 6.5.0 unlocked, non-device-bound EHI with embedded Xray/V2Ray JSON or share links | Locked/HWID/provider/expiry profiles are rejected; SSH/custom settings are not mapped; no genuine device-produced fixture has been validated |
| HTTP Custom .hc | Broad practical support for common modern and legacy exports; MIT modern/legacy container decoder plus custom-licensed CJK-XOR/AES-128-ECB manual-key decoder; imports supported Xray/V2Ray JSON and explicit legacy SSH profiles | User real-world testing reports successful imports in roughly 90% of tested mobile-format cases overall; password/HWID/expiry/provider/device locks and some uncommon payload/server settings remain unsupported; manual mode requires a user-supplied key and ships no default key list; legacy slot semantics remain provisional |
| TLS Tunnel .tls | Partial: generic cleartext URI/JSON only | Reported key rotation means current-version decryption is not established |
| DARK TUNNEL VPN .dark / .drak / .dt | Partial: generic cleartext URI/JSON only | Encoded/encrypted Base64 JSON / AES-CFB / MessagePack export; distinguish it from the separate DarkTunnel app; AGPL or unlicensed decoders are not integrated; lock metadata is not bypassed |
| ZIVPN .ziv | Partial: generic cleartext URI/JSON only | Official sample confirms a three-segment dot-delimited Base64 envelope (32/12/2279 decoded bytes in the inspected sample); key/version semantics remain unresolved and policy/lock metadata must be preserved |

The mobile importer accepts supported proxy URI strings embedded in clear text, JSON, or one Base64-encoded UTF-8 subscription layer for the extensions listed in its metadata. User real-world testing reports roughly 90% successful imports across the tested mobile-format cases. Across the broader tested importer-file set—including formats outside mobile—the observed success rate is approximately 95%. These are sample-specific observations, not formal compatibility benchmarks or guarantees for every application version/export generation.

The current compatibility-hardening backlog specifically includes NPVS/NPVT generation and unlock variants, broader real-world `.ovpn` verification, and the individual files that failed in the user's test set. Existing implementations for selected NPVS creator-passphrase and legacy NPVT1 paths must not be interpreted as complete support for every NPVS/NPVT generation. Keep each unresolved real-world sample as a secret-redacted regression fixture and record the precise skipped-entry/error reason. Base64 is accepted only when the decoded text contains valid proxy share links; opaque encrypted data is not treated as a subscription. NapsternetV NPVO1 is additionally parsed as a distinct unencrypted format: `NPVO1
` marker, bounded JSON config list, strict `npvs1:` Base64/UTF-8 field decoding, nesting and profile-count limits, and protocol conversion for VLESS, VMess, Trojan and Shadowsocks. Unknown non-empty profile fields, wrong types for mapped scalar fields, conflicting TLS-validation aliases, Shadowsocks TLS/transport extras, missing Shadowsocks cipher methods, or other unrepresentable settings reject the whole NPVO1 batch instead of silently dropping settings. Numeric VMess alterId/aid values are normalized without loss. The decoded original config objects are retained in the shared `ImportedProfile` section. The documented NPVT1 three-chunk legacy layout is implemented against a reference-generated fixture, with explicit warnings for unauthenticated encryption and unenforced root/mobile-network/official-store runtime policy; password/device/expiry access locks are rejected; confirmation against a genuine device-produced export is still needed. Mixed NPVT1 exports now import supported profiles individually and attach one-based skipped-entry diagnostics for unsupported siblings; the collector retains the source attachment whenever any profile is rejected. NPVTSUB1 remains unsupported. NPVS Gen-1/Gen-2 creator-passphrase envelopes are decrypted with PBKDF2/HKDF and ChaCha20-Poly1305 authenticated encryption; AppKey and recipient-private-key unlock paths remain unsupported. Producer signatures and optional content digests are not verified and generate an explicit warning.

**Mihomo batch 4–6 maintainer verification checkpoint (2026-12-22):** the first post-pull run exposed 15 test failures and 17 warning-denied Clippy findings; follow-up implementation and lint commits addressed those groups. The next run reported 85/95 Mihomo tests passing and Clippy clean; subsequent follow-up corrections were rerun successfully by the maintainer. The remaining ten failures were traced to regression-test defects (overwritten Hysteria2 parse result, disabled ECH negative fixture, duplicate YAML mapping keys in REALITY/WireGuard fixtures, normalized WireGuard keepalive key expectation, literal backslash-n H2 fixture, inactive XHTTP certificate-pair fixture, unquoted TLSMirror IPv6 YAML scalar, and treating the string "null" as an empty certificate pin). Test-fixture follow-ups are committed as `f94fa160` and `2c268b80`; plan/matrix details record each correction. This is not a clean verification result: the maintainer must rerun focused Mihomo tests, formatting, full workspace tests, warning-denied Clippy and native Mihomo validation before batches 4–6 can be marked verified.

**Mihomo third maintainer run (2026-12-22):** 93/95 tests passed; one warning-denied Clippy issue remained. The final failures exposed a Hysteria v1 negative-fixture duplicate `up`/`down` mapping and an incorrect Hysteria2 expectation: Mihomo v1.19.34 accepts reversed port ranges by normalizing endpoints, and its unsigned-range parser supports comma/slash separators and ignores empty entries. The Hysteria2 validator and tests now follow the tagged source; the one-element fingerprint loop is also removed. Commits: `de955f40`, `30f1d31d`, `7fee202b`, `ba51918` (28-range boundary). Verification is pending a clean maintainer rerun.

**Mihomo fourth maintainer run (2026-12-22):** 94/95 tests passed; workspace Clippy was clean. The remaining Hysteria2 test incorrectly rejected a lone Realm certificate while `realm-opts.enable` was false. In Mihomo v1.19.34, Realm TLS configuration is constructed only when Realm is enabled, so disabled certificate fields are inert. The negative fixture now enables Realm, and a positive regression covers the disabled case. Commits: `7882d41a`, `0b7e28d6`. Awaiting a clean maintainer rerun.
 
The shared ImportDocument retains profile-level data (e.g. WireGuard interface addresses/DNS) alongside peer nodes. Proxyctl currently persists normalized node records only; when profile sections are present it emits a LossyConversion warning and identifies the settings not persisted. This is not full end-to-end profile preservation in Proxyctl yet. Import success does not imply destination-core compatibility.

For remaining encrypted proprietary mobile formats (NPVTSUB1, NPV Tunnel `.npv4`/`.inpv`, TLS Tunnel, DARK TUNNEL VPN and ZIVPN containers), format-specific decoding remains unimplemented. Detection and import errors now distinguish these known extension families and explain the specific evidence/licensing/version blocker instead of returning only a generic unknown-format message; this diagnostic is not a claim that extension-only content has been decoded. NPVS Gen-1/Gen-2 support is limited to creator-passphrase envelopes; Gen-2 key method 2 is identified with a specific unsupported-method warning, while AppKey and recipient-key paths remain unavailable. This is intentional rather than a false compatibility claim: decoder work would require reliable format/version-specific documentation, user-owned fixtures, explicit handling of password/lock states, and a carefully reviewed decoder implementation. This importer does not bypass application/device locks or recover secrets from protected exports.

See [MOBILE_FORMAT_RESEARCH.md](MOBILE_FORMAT_RESEARCH.md) for generation distinctions, licensing constraints, evidence and fixture requirements.

**Implementation status:** Steps 421–450 add sing-box v1.14.11 OpenConnect client endpoint validation and archival, including nested token/mobile/TNCC/TLS/form-entry schemas, URL constraints, numeric limits and documented conflicts. Regression coverage is committed; local maintainer verification is pending. No VPN connection or host networking change is performed.

**Maintainer verification:** Steps 391–420 (sing-box v1.14.11 Tailscale endpoint) passed the maintainer's focused regression, structured importer tests, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy. The complete endpoint remains archived; Tailscale is not started and host networking is not changed.

## Detection audit note

WireGuard and AmneziaWG detection scopes AWG-specific parameter recognition to the `[Interface]` section instead of scanning arbitrary lines across the entire file. The parser rejects unknown sections, duplicate keys, invalid endpoint hosts and prohibited hook directives rather than silently ignoring or ambiguously resolving them. Regression coverage validates section-scoped detection and these fail-closed cases.

The installed Throne 1.4.5 application binary exposes URL schemes for VLESS, VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, AnyTLS, TUIC, SOCKS, HTTP, WireGuard, Naive, SSH, Mieru, Snell and ShadowTLS. The installed v2rayN 8.0.2 application binary exposes VLESS, VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, AnyTLS, TUIC, SOCKS, HTTP and WireGuard URL schemes. These scheme inventories were read from the local application binaries; they establish scheme presence, not successful GUI import or protocol-specific field compatibility. ShadowTLS share links remain generic URL imports with a warning; the structured sing-box importer separately supports standalone ShadowTLS outbound objects (version, optional password and nested TLS only). This does not imply destination-core adapter support or cover dial-field/outer-proxy combinations.

Mihomo YAML conversion validates the declared scalar/container types for connection-critical optional fields (network, TLS/SNI/ALPN/fingerprint, certificate-validation flags, and transport-specific paths/hosts/service names). Invalid YAML scalar coercions are reported as skipped entries instead of being stringified or silently dropped into a different default transport. YAML anchors, aliases, merge sequences, explicit overrides, flow collections and quoted scalars have regression coverage and were also accepted by the installed core's `-t` validator. Differential scalar checks found that Mihomo accepts decimal-string ports (including quoted strings), leading-zero strings, and integral floating-point notation; the importer now normalizes those to a valid integer port while continuing to reject booleans, fractional values, zero, negative and out-of-range ports. Mihomo itself rejects wrong types for `network`, `tls`, WebSocket paths, gRPC service names, certificate flags and REALITY public keys; the importer mirrors those type checks. Direct differential checks against the v2rayN-bundled Mihomo Meta v1.19.29 and Proxyctl-managed Mihomo Meta v1.19.34 binaries found that `naive`, `juicity`, `openconnect`, both `shadowtls`/`shadow-tls`, AmneziaWG, DNSTT, VayDNS, MasterDNS, ping-tunnel and chain are rejected by both checked cores; the importer skips those Mihomo YAML entries with a version-specific explanation instead of claiming native runtime support (even though v2rayN itself advertises `naive://` links). Mihomo accepts Tailscale, ZeroTier and EasyTier as overlay outbounds when their required fields are present, but the importer deliberately skips them because their identity, peer and route state cannot be represented as standalone server/port nodes. The same checks confirmed native Hysteria, Snell, WireGuard, Mieru, SSH, ShadowQUIC, Sudoku, TrustTunnel, MASQUE and OpenVPN entries can be accepted when their required fields are present; Mieru's transport, multiplexing, handshake mode and traffic pattern are preserved. Runtime-required fields are now checked before accepting Mieru (`transport`), WireGuard/MASQUE (at least one local `ip`/`ipv6` address), and OpenVPN (CA certificate), based on failures from the installed core's own configuration validator. A direct differential check also found that `tls` must be a boolean: a nested `tls: { enabled: true, servername: ... }` mapping is rejected by `mihomo -t`. The importer now reports that exact incompatibility as a readable skipped-entry reason rather than normalizing it as a valid native Mihomo node. A synthetic profile covering VLESS, VMess, Trojan, Shadowsocks (including obfs plugin), Hysteria2, TUIC, AnyTLS, SOCKS5 and HTTP passed the installed core's `-t` validation after using the native boolean TLS shape. This validates the tested profile shapes, not every Mihomo option or every client-specific export.


### Generic URI coverage and diagnostics

The share-link parser accepts the expanded URI scheme aliases for common clients, including SOCKS4/SOCKS4a/SOCKS5h, Naive QUIC/HTTPS, Hysteria2 Realm variants, and generic URL-shaped forms for Snell, ShadowTLS, SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku, OpenVPN/OpenConnect, DNSTT, VayDNS, MasterDNS, ping-tunnel, and chain labels. For these generic forms it retains endpoint, credentials, query fields, and name where a conventional URL can be parsed. This is a permissive import/preservation path, not a promise that the current core can run each protocol or interpret every protocol-specific field. The report attaches a readable warning and a developer detail for these generic imports. Non-URL payloads, custom configurations, chained structures, or URLs without a conventional endpoint still require dedicated importers and are not guessed.



Share-link subscription parsing supports partial success: recognized links are imported even if other lines are malformed or unsupported. Each skipped line now receives a reason tailored to its parsing failure (malformed URL, unknown scheme, missing endpoint, invalid credentials/encoding, invalid VMess JSON, or invalid port). URI-based HTTP/HTTPS proxy URLs and Shadowsocks URLs can omit their standard ports; other schemes still require a usable explicit endpoint/port unless the URL parser defines a standard port. URI query parsing preserves literal plus signs, percent-decoded values, empty values, and repeated parameters in source order. Non-canonical aliases also retain meaningful distinctions such as HTTPS proxy TLS, Naive HTTPS versus QUIC, SOCKS4/4a/5h mode, and Hysteria2 Realm variants. IPv6 authorities and percent-encoded credentials/names are covered by regression tests; malformed/out-of-range ports receive the invalid-port diagnostic.


### Structured sing-box Snell outbound

The sing-box JSON importer now has a dedicated strict Snell outbound path for the stable 1.14.10 schema documented upstream: versions 4 and 6 only. It validates the required PSK, enforces the 12–255 byte PSK constraint for v6, validates optional userkey/reuse/network fields, restricts v4 HTTP obfuscation fields to v4, and validates the v6 traffic-shaping mode. The `userkey` is retained as the normalized identity and as an explicit option because Proxyctl's sing-box adapter consumes the option entry; boolean `reuse` is normalized to a string for the adapter contract. This is importer schema coverage, not a claim that every Snell option or advanced obfuscation mode is supported by every destination core. The maintainer reports the targeted Snell test, full workspace tests and Clippy all passed.

The sing-box SSH outbound parser is also implemented for password/private-key authentication, host-key pins and algorithms, client version and cipher/MAC/KEX preferences. The maintainer reports the targeted SSH test, full workspace tests and Clippy all passed after the test-fixture corrections. Proxyctl's current sing-box adapter does not advertise SSH support.


### Structured Xray mKCP transport

The Xray stream importer accepts the current `method` field as well as the legacy `network` field and follows upstream precedence: `method` wins when both are present. It normalizes `tcp/raw`, `ws/websocket`, and `kcp/mkcp` spellings to the parser's internal transport vocabulary. Current `rawSettings` and legacy `tcpSettings` are accepted as mutually exclusive RAW configuration names; inbound-only PROXY protocol acceptance is rejected for outbound imports. For mKCP, it validates the documented `kcpSettings` subset (`mtu`, `tti`, uplink/downlink capacities, congestion-window multiplier and maximum sending window), applies the documented MTU/TTI bounds and default-window relationship, and retains the typed settings object without flattening or silently dropping fields. Removed legacy `header`/ `seed` settings are not admitted. This is parser/model preservation only; it does not assert that Proxyctl's Xray adapter can emit or run every mKCP setting. Focused positive and fail-closed tests are committed; maintainer verification is pending.

### Structured Xray socket options

The importer now accepts an object-valued `streamSettings.sockopt` and preserves the complete value as one source-specific `xraySockopt` JSON option. This is intentionally opaque retention: fields such as `mark`, `tproxy`, `domainStrategy`, `dialerProxy`, `interface`, `happyEyeballs`, and `customSockopt` can alter routing, DNS resolution, interface binding, or low-level socket behavior. The importer does not normalize, execute, or authorize these settings. Proxyctl's current generic option allowlists do not advertise `xraySockopt`, so imported nodes carrying it must remain incompatible until an explicit, separately reviewed adapter policy exists. Non-object values are rejected. Focused preservation and fail-closed tests are committed; the maintainer reports the focused test, full workspace tests, formatting and Clippy passed. See the [official Xray sockopt reference](https://xtls.github.io/en/config/transports/sockopt.html).

### Structured Xray Hysteria v2 outbound and transport

The Xray importer now has a constrained Hysteria v2 path matching the upstream split schema: outbound settings require version 2, address and port; `streamSettings.network` must be `hysteria`; `hysteriaSettings.version` must be 2. Optional transport authentication is stored as the node secret. UDP idle timeout is checked against Xray's accepted range/default behavior, and the masquerade object is type-checked and retained as structured data, including string headers and the supported masquerade type values. This is not an Xray Hysteria v1 implementation, nor does it make the separate `hysteria2` outbound spelling supported. Focused positive and fail-closed regression tests have been added; the maintainer previously verified the focused tests, full importer workspace all-target/all-feature tests, formatting, and Clippy. This is not an Xray Hysteria v1 implementation.

### Structured Xray REALITY client settings

The Xray JSON importer requires the documented client-side `password` field (or legacy `publicKey` alias), accepts omitted/empty REALITY `fingerprint` using Xray's default fingerprint behavior, rejects conflicting values when both key spellings are supplied, preserves the public key as the normalized `pbk` option, and validates `shortId` as even-length hexadecimal up to 16 characters. Inbound-only `show` and unsupported `allowInsecure` fields are rejected rather than silently ignored. Existing `spiderX` and `mldsa65Verify` fields remain preserved. The maintainer reports both focused REALITY tests passed, followed by `cargo test --workspace --all-targets --all-features`, `cargo fmt --all`, and `cargo clippy --workspace --all-targets --all-features -- -D warnings` completing successfully. This verifies the implemented subset, not complete REALITY schema parity. This does not claim that every fingerprint or key exchange is supported by every destination core.


### sing-box endpoint sections (profile-level preservation)

The structured JSON importer recognizes a root `endpoints` array, including endpoint-only documents, and archives entries under the namespaced `sing-box.endpoints` profile section. All entries retain profile-level semantics and are not flattened into `ProxyNode` records. The shared envelope validates the version-registered endpoint type, object shape and optional string tag; non-empty endpoint tags are unique across endpoint types. Stable v1.14.11 nested schemas cover WireGuard, OpenConnect, OpenVPN client/server and Tailscale, with beta5 deltas validated explicitly. Beta5 also has strict `ikev2-client` and `ikev2-server` schemas covering auth methods, proposals, identities, transport constraints, certificate sources, server address pools, user assignments, routes and DNS. DN `#hex` values are checked as complete DER TLVs, and split-DNS domains enforce upstream total/label length limits. Strict beta-only `sstp-client` and `sstp-server` schemas cover PPP authentication, outbound/inbound TLS, EAP-TLS material, MPPE, address pools, per-user assignments, advertised routes, DNS/search domains, WINS, UDP NAT and dial/listen fields. Strict beta-only `masque-client` and `masque-server` schemas cover HTTP/1.1–HTTP/3 versioning, URI-template paths, headers/protocol tokens, TLS/fallback constraints, HTTP2/QUIC transport fields, address assignment, server pool usability, per-user address pools and beta5 per-user route authorization. The MASQUE validators follow `BuildVPNAddressPools`, `newAddressPool` and `buildAllowedRoutes`, including canonical prefixes, containment, reserved-address handling and cross-user overlap rules. RFC 9484 implementations were used for protocol cross-checking; Cloudflare WARP's custom `cf-connect-ip` dialect and private-key/registration fields are deliberately not treated as standard sing-box options. SB-4.1 through SB-4.3 are maintainer-verified; SB-4.1 through SB-4.6 are implementation-complete, source-audited and maintainer-verified on both pinned schema tracks; native exact-binary validation remains SB-7. The importer does not load certificate/key files, execute endpoints, issue certificates, create interfaces/listeners/routes, or activate system-level behavior. Values serialized in an imported profile are not encrypted. See the [official sing-box endpoint index](https://sing-box.sagernet.org/configuration/endpoint/).


### sing-box inbound sections (profile-level preservation)

Root `inbounds` arrays are retained under `ImportedProfile.sections["sing-box"].fields["inbounds"]`, including inbound-only documents. The importer bounds the array and requires each entry to be an object with a string `type`; an optional `tag` must be a string. Inbounds are profile-level listeners, not standalone proxy nodes: the importer archives them and does not create listeners, open ports, request privileges, or activate routing. Credentials and settings in archived profile JSON are not encrypted.

**SB-2 implementation and source audit are complete; consolidated maintainer Rust verification is pending.** Dedicated strict validators now cover common listener options, direct/redirect/TProxy/SOCKS, HTTP/mixed, Shadowsocks/Snell, VMess/Trojan, VLESS/AnyTLS/ShadowTLS/Naive, Hysteria/TUIC/Hysteria2, TUN, Cloudflared and beta-only Tailcat. The full pinned registry has an explicit disposition: Tailcat is beta-only, removed ShadowsocksR is rejected, and build-tagged implementations/stubs are distinguished from schema availability. Cross-section checks cover duplicate inbound/network-namespace tags, inbound versus outbound detours, DNS resolvers, TUN rule-set references, Tailcat HTTP-client references and inbound TLS certificate-provider references. SB-2 is divided into eight local-test sub-phases (SB-2.1 through SB-2.8) in the [coverage plan](IMPORTER_COVERAGE_PLAN.md). No importer path activates listeners, TUN devices, routes, system proxy settings or host networking. Native validation for both pinned binaries, including build-tagged Cloudflared/Tailcat behavior, remains in SB-7.

**SB-2.1 implementation checkpoint (2026-12-23):** exact option structs and constructors were reconciled for direct, redirect, TProxy and SOCKS in both pinned tags. Added positive/negative version-track tests for each type, shared listener fields, strict unknown-field rejection, IP/scoped-IPv6 address and port boundaries, network enum values, fwmark base-0 syntax and TProxy NAT options. Corrected custom-vs-standard JSON null behavior: FwMark rejects null because its custom unmarshaller parses the empty string, while standard integer fields and the custom NAT enum follow their respective upstream decoder behavior. The shared domain-resolver validator now validates Prefixable client-subnet IP/prefix values and permits null for pointer-backed rewrite_ttl; Go base-0 fwmark parsing now also matches underscore separator rules. The importer continues to archive inbound profile data without activating listeners. Implementation and static review are committed; maintainer formatting, focused tests, feature-matrix tests, workspace tests and warning-denied Clippy are pending. Do not treat this as local verification. See [the dual-version audit](SING_BOX_DUAL_VERSION_AUDIT.md) and [the official inbound reference](https://sing-box.sagernet.org/en/docs/configuration/inbound/).


### sing-box route section (profile-level preservation)

The root `route` object is retained under `ImportedProfile.sections["sing-box"].fields["route"]`, including route-only documents. The importer validates the root section is an object and preserves its nested values opaquely; malformed non-object values fail closed. The import report states that routing rules are archived and not activated. Rule matching, DNS interactions, outbound tag resolution, and execution are not validated or applied. Synthetic regression coverage is committed; the maintainer reports focused tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed.


### sing-box DNS section (profile-level preservation)

The root `dns` object is retained under `ImportedProfile.sections["sing-box"].fields["dns"]`, including DNS-only documents, and the importer detects this document shape. The root value must be an object; malformed non-object values fail closed. Nested server, rule, strategy, cache, and resolver semantics remain opaque and are not validated or activated. The report explicitly states that DNS configuration is archived rather than applied. Synthetic regression and detection tests are committed; the maintainer reports focused tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed.


### sing-box experimental section (profile-level preservation)

The root `experimental` object is retained under `ImportedProfile.sections["sing-box"].fields["experimental"]`, including experimental-only documents, which the structured importer now detects. The root value must be an object; malformed non-object values fail closed. Nested cache-file, Clash API, and other experimental schemas remain opaque. The report explicitly states that experimental features are archived, not activated; no controller listener, cache file, or runtime feature is created. Synthetic regression and detection tests are committed; the maintainer reports focused tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed.





### WireGuard field correctness (Step 9)

The WireGuard importer now validates canonical base64 32-byte interface private keys, peer public keys and optional preshared keys; parses DNS/IP endpoints including bracketed IPv6; validates Address and AllowedIPs IP/CIDR syntax and prefix bounds; and validates PersistentKeepalive as `off` or an unsigned 16-bit interval. Repeated `[Interface]` Address/DNS and `[Peer]` AllowedIPs entries are accepted and retained in ordered `OptionEntry` records/profile metadata. Other duplicate keys remain rejected. The implementation is source-aligned with upstream `wg(8)` and `wg-quick(8)`; it does not execute hooks or activate wg-quick routes/DNS. Focused positive/negative regressions are committed; maintainer verification is pending.


### AmneziaWG generation-aware validation (Step 10)

AmneziaWG imports now infer a minimum feature generation from the highest-version fields present (1.x, 1.5, 2.0, or 3.1), without claiming an exact application build. Validation covers Jc/Jmin/Jmax/S1-S4 uint16 values, H1-H4 uint32 scalar/ranges and non-overlap (including defaults), Jmin/Jmax ordering, official CPS tags `b`, `t`, `r`, `rc`, and `rd` with a 1,000-byte random-length ceiling and one timestamp tag per packet, AWG 3.1 timing/padding ranges, on/off flags, and HeaderProtectionKey's 32-byte key plus S1-S4 minimum 12-byte requirement. The profile archive redacts HeaderProtectionKey. Positive/negative synthetic regressions are committed; maintainer verification is pending. This does not claim matching server-side parameters or destination runtime support.


### NapsternetV NPVT1 chunk encoding compatibility (Step 11)

The NPVT1 chunk decoder now removes embedded ASCII whitespace before encoding detection and aligns with the maintained MIT reference's hex-vs-Base64 discriminator (hex requires an even-length token of at least 32 characters). Short all-hex-alphabet strings are treated as Base64, preventing ambiguous short tokens from being misdecoded. Positive and negative regression tests are committed; maintainer verification is pending. NPVT1 remains unauthenticated and NPVTSUB1 remains unsupported.


### HA Tunnel Plus lock and passphrase hardening (Step 12)

The HAT importer now refuses empty passphrases as well as absent ones. Recursive lock detection also recognizes plural device-ID and allowed-device lists, while empty lists remain inactive. This closes a gap where device restrictions could be missed by checking only a singular deviceId field. The official app description confirms that exported .hat files are encrypted and can be locked by their creator; it does not publish the exact serialized field names. Regression coverage is committed; maintainer verification is pending.


### HTTP Injector EHI framing and lock metadata (Step 13)

EHI recognition now requires a non-empty length-framed encrypted payload instead of accepting a structurally framed zero-length container. Regression coverage exercises empty payloads, truncation, and the 4 MiB limit. The APK-derived lock-field tests now cover all five lock fields and their falsey defaults, including carrier ID and lock hash. The importer continues to reject locked/device/carrier/expiry-bound exports and does not attempt the locked XChaCha/Argon2 path. Maintainer verification is pending.


### HTTP Custom profile/resource and manual-key hardening (Step 14)

Modern HC section count is now bounded to 2,000 before per-section decryption and profile-view construction; excess input maps to a resource-limit error rather than a generic parse error. The manual-key legacy path now treats an empty supplied key as missing input and requests a key instead of attempting SHA-1/AES with an empty string. Legacy slot semantics, SSH/custom payload behavior and app-level routing remain explicitly partial. Regression tests are committed; maintainer verification is pending.


Step 14 integration follow-up: the cleartext importer now maps the modern decoder's early profile-count rejection to ResourceLimitExceeded and rejects empty manual keys before decryption. This keeps the resource boundary effective before section work and ensures the empty-key regression expects PasswordRequired.


### Maintainer feedback correction (Step 15)

The WireGuard repeated-field and invalid-keepalive tests now replace actual newline delimiters rather than literal backslash-n text, ensuring the tests exercise repeated Address/DNS/AllowedIPs and the out-of-range keepalive case. The WireGuard source also adopts Rust 1.100 Clippy's let-chain suggestions and removes a redundant String conversion. Hostname validation accepts a single DNS root dot but rejects multiple trailing dots. The HTTP Custom profile-limit test module now follows its helper functions to satisfy `items_after_test_module`. These are corrective test/layout/lint changes; maintainer verification is pending.


### WireGuard interface and wg-quick scalar validation (Step 16)

The importer now validates optional interface ListenPort as uint16, FwMark as `off`/zero or uint32 decimal/hex, wg-quick MTU as a nonzero uint32, Table as `auto`, `off`, or a uint32 ID, and SaveConfig as a boolean string. Values remain preserved in the existing namespaced options and profile archive. No routes, MTU changes, DNS changes, scripts, or save operations are executed. Positive and negative boundary regressions are committed. The initial test insertion used an over-escaped newline in its replacement fixture; the follow-up commit corrects it before maintainer verification.


### Mihomo Hysteria port-jump grammar (Step 17)

Hysteria v1 and Hysteria2 `ports` values now receive structural validation instead of string-type checking alone. The parser accepts individual ports and ascending inclusive ranges, with comma or slash separators, and rejects empty items, malformed values, zero/out-of-range ports, and descending ranges. Original text remains preserved. Positive and negative regressions are committed; maintainer verification is pending.


### Mihomo Hysteria client certificate pairing (Step 18)

Hysteria v1 and Hysteria2 now validate the shared mTLS `certificate` and `private-key` fields together: both must be strings and either both contain non-whitespace content or neither is configured. This prevents one-sided client-certificate configuration from being treated as valid. The importer does not parse PEM, open certificate paths, verify key correspondence, or expose key contents in diagnostics. Positive and negative regressions are committed; maintainer verification is pending.


### Mihomo Hysteria ECH option validation (Step 19)

Hysteria v1 and Hysteria2 now validate `ech-opts` as a mapping with only `enable`, `config`, and `query-server-name`. The enable field must be boolean; config and query-server-name must be strings; non-empty config must decode as standard Base64. Empty config remains valid for DNS-based ECH resolution. Nested ECHConfigList semantics and runtime activation are not validated. Positive and negative regressions are committed; maintainer verification is pending.


### Mihomo Hysteria2 Realm options (Step 20)

Hysteria2 `realm-opts` now has a version-pinned schema based on Mihomo v1.19.34: only the documented outbound fields are accepted; enable/skip-cert-verify must be booleans; STUN servers and ALPN must be string arrays; other declared fields must be strings; and client certificate/private-key values must be paired. The nested object remains preserved as structured option data. This does not execute Realm registration or validate server reachability. Positive preservation and negative type/unknown-key regressions are committed; maintainer verification is pending.


Step 20 test-fixture correction: the valid Hysteria v1 port list now exercises the documented slash separator, and a duplicate invalid Hysteria2 private-key-only case was removed. No parser behavior changed; maintainer verification remains pending.


Step 19 correction: ECH options are optional; Hysteria v1/v2 configurations without an `ech-opts` object continue to be accepted. The initial helper incorrectly treated absence as invalid; this follow-up restores the documented optional behavior. Test formatting was also normalized. Maintainer verification remains pending.


### Mihomo TUIC v4/v5 schema validation

TUIC v4 token authentication and TUIC v5 UUID/password authentication are now distinguished and mutually exclusive. Positive integer timing/packet/stream limits, boolean flags, UDP relay mode, congestion-controller, and BBR profile values are validated. The v4 token is retained as identity metadata. This is source validation only; QUIC/TLS runtime behavior is not activated or certified.

### Mihomo Snell v1.19.34 schema audit — Steps 301–330

The validator now follows the tagged v1.19.34 `SnellOption` schema: versions 1–6 with the transport's v1 default; required non-empty `psk`; no `userkey` or password alias (those are not fields in this version's outbound option type); and v6 PSK length of 12–255 bytes. UDP and reuse are rejected only when enabled below their supported versions, while explicit false remains valid. v6 mode values and mode-specific HTTP/TLS/ShadowTLS/Restls/JLS obfuscation fields are checked, including ALPN values. Source options are normalized/preserved only; no Snell client or server compatibility is claimed. The maintainer confirms the focused Snell regression, Mihomo importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 301–330 are maintainer-verified.

### Mihomo Mieru validation

Mieru port and port-range are mutually exclusive; ranges are ascending nonzero uint16 pairs. Transport, multiplexing, and handshake-mode enums are validated, and traffic-pattern is bounded and Base64-checked while remaining opaque. Its binary semantics and runtime behavior are not interpreted.

### Mihomo SSH validation

SSH username/password and private-key fields are type-checked; a private-key passphrase requires a non-empty key. Host-key and host-key-algorithms are bounded string sequences, with an empty host-key list retained as the documented accept-all setting. No connection or cryptographic host-key verification is performed.

### Mihomo OpenVPN validation

OpenVPN requires a non-empty CA and exactly one complete authentication mode: username/password or client certificate/private-key. Protocol, TLS static-key exclusivity, key-direction dependency, timing fields, UDP flag, cipher/auth types, and data-cipher list types are checked. Sensitive certificate/key data remains inert source configuration; no tunnel is started.

| Mihomo TUIC, Snell, Mieru, SSH and OpenVPN | Protocol-specific validators are wired into `parse_proxy`; local maintainer verification pending | The validator implementations now run for matching proxy types before normalization. |

| Mihomo Mieru and OpenVPN regression fixtures | Duplicate YAML mapping keys removed; maintainer verification pending | Test cases now isolate the intended invalid field combinations and reach protocol validation. |


### Mihomo common outbound IP version (Step 31)

The shared `ip-version` field is now restricted to `dual`, `ipv4`, `ipv6`, `ipv4-prefer`, and `ipv6-prefer`. The source value remains preserved unchanged. This validates the Mihomo field shape only; it does not perform DNS resolution or address-family selection. Regression coverage includes every documented value and rejects unknown/non-string values. The maintainer confirmed formatting, the focused OpenVPN endpoint regression, structured importer tests, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 331–360 are maintainer-verified. The endpoint remains archival data and is not activated.


### Mihomo common outbound UDP flag (Step 32)

The shared `udp` field now requires a YAML boolean and preserves its boolean type. Quoted strings, numbers, null and containers are rejected. No UDP default or runtime capability is inferred. Maintainer verification pending.


### Mihomo common interface, routing and TCP fields (Steps 33–35)

The shared outbound parser now checks `interface-name`, `routing-mark`, `tfo`, and `mptcp` types and basic bounds. Values remain source-native metadata; no interface binding, routing mark, TCP Fast Open, or multipath socket behavior is applied by the importer. Maintainer verification pending.


### Mihomo common dialer-proxy reference (Step 36)

The common `dialer-proxy` value now requires a non-empty control-free string. The importer preserves the reference but does not resolve the referenced proxy/group or execute a chain. Maintainer verification pending.


### Mihomo tunnel remote DNS options (Step 37)

WireGuard, MASQUE and OpenVPN now accept typed `remote-dns-resolve` and `dns` fields only in their documented protocol contexts. The DNS list is preserved as structured data; resolver URLs, reachability and actual remote DNS behavior are not tested. Maintainer verification pending.


### Mihomo sing-mux envelope (Step 38)

The shared `smux` object now rejects unknown keys and validates its boolean switches and `smux`/`yamux`/`h2mux` protocol enum. Numeric stream/connection limits and TCP Brutal bandwidth validation remain separate follow-ups. Maintainer verification pending.


### Mihomo sing-mux numeric limits (Step 39)

The smux connection/stream counts now receive unsigned 32-bit validation. Zero is accepted for `max-streams` (upstream example), while supplied `max-connections` and `min-streams` must be positive. The documented `max-streams` conflicts are enforced. Maintainer verification pending.


### Mihomo sing-mux TCP Brutal options (Step 39)

The nested `brutal-opts` object now rejects unknown keys, validates its boolean switch, and bounds positive numeric or non-empty string bandwidth values. It preserves the original representation. Full bandwidth-unit parsing and host-kernel TCP Brutal availability remain outside this importer validation. Maintainer verification pending.


### Mihomo common TLS certificate fields (Step 40)

The shared TLS validator now type-checks `name-cert-verify` and requires client certificate/private-key values to be supplied together and non-empty. Values may be PEM text or paths; no filesystem access, PEM parsing, key matching or TLS activation occurs. Maintainer verification pending.


### Mihomo client TLS fingerprint (Step 41)

The shared client fingerprint field now accepts only the documented browser/platform identifiers and preserves the selected value as `fp`. No fingerprint generation or TLS handshake behavior is performed. Maintainer verification pending.


### Mihomo ShadowTLS option dependency (Step 42)

ShadowTLS nested options now require enabled TLS and a supported version/password shape. The importer preserves source options but does not execute ShadowTLS or certify a target core. Maintainer verification pending.


### Mihomo Restls TLS options (Step 43)

Restls options now require enabled TLS, a non-empty password, a supported optional TLS version hint, and a bounded control-free script string. Script syntax is preserved but not interpreted. Maintainer verification pending.


### Mihomo JLS TLS options (Step 44)

JLS nested settings now require enabled TLS and non-empty string username/password values, with unknown fields rejected. Values are preserved as source options only. Maintainer verification pending.


### Mihomo VMess TLSMirror envelope (Step 45)

TLSMirror is now restricted to VMess with TLS enabled, and its required primary key must decode from standard Base64 to 32 bytes. The top-level object is allowlisted and retained; nested traffic-generator and carrier semantics remain unaudited. Maintainer verification pending.


### Mihomo TLSMirror cipher and watermark fields (Step 46)

TLSMirror explicit-nonce cipher suites now require a bounded array of uint16 values, and sequence-watermarking-enabled requires a boolean. Runtime cipher negotiation and watermarking are outside importer scope. Maintainer verification pending.


### Mihomo TLSMirror timing and connection options (Step 47)

TLSMirror's two nanosecond fields, transport-layer-padding enabled flag, and connection-enrolment outbound tag strings now receive structural validation. Values are preserved but not executed or graph-resolved. Maintainer verification pending.


### Mihomo HTTP transport options (Step 48)

The importer now validates HTTP transport method, path and multi-value header structures, requires `network: http`, and preserves the full nested object. This is not transport execution or adapter support. Maintainer verification pending.


### Mihomo gRPC transport options (Step 49)

The gRPC parser now validates the documented user-agent and numeric tuning fields, enforces stream-count conflicts, requires `network: grpc`, and preserves the complete nested object. Runtime multiplexing is not tested. Maintainer verification pending.


### Mihomo WebSocket transport options (Step 50)

WebSocket options now require `network: ws`, preserve arbitrary typed header mappings, normalize Host, validate early-data settings, and retain the two documented HTTP-upgrade flags. No WebSocket/upgrade runtime behavior is implied. Maintainer verification pending.


Mihomo steps 31–50 integration follow-ups: corrected structured-option test access, restricted client-fingerprint to VLESS/VMess/Trojan/AnyTLS, and corrected the YAML unsigned-integer accessor. Commits: `b73e25ce`, `c0c65f71`, `c2928fcc`. All 20 steps remain pending maintainer local verification.


### Mihomo steps 31–50 integration follow-up — 2026-12-20

The maintainer's first local build exposed two integration errors: WebSocket headers were passed to the shared serializer as a bare YAML mapping instead of a YAML value, and the ShadowTLS regression assertion indexed an optional option value without unwrapping it. Both corrections are committed. Steps 31–50 remain pending maintainer verification until formatting, focused Mihomo tests, workspace tests, and warning-denied Clippy pass locally.


### Steps 31–50 integration corrections — 2026-12-20

The maintainer's first local test run found nine regressions and four Rust 1.100 Clippy findings. Follow-up fixes address the shared causes: scope TLS certificate/private-key pairing so it does not reinterpret WireGuard/SSH/MASQUE private keys; accept the numeric YAML representation of the documented fingerprint enum value `360`; permit documented Shadowsocks TLS-plugin fingerprints; preserve typed common `udp` and remote-DNS fields; and retain legacy WebSocket transport inference when `ws-opts` is present without `network`. The four nested conditional blocks were collapsed to satisfy warning-denied Clippy. These changes are committed, but Steps 31–50 remain pending maintainer verification until the focused and full checks pass.


## Local verification fixes for Steps 51–80 — 2026-12-20

The maintainer's first local verification found source-generation escaping and test-call issues before Rust compilation. Corrected Mihomo PEM control-character matching to use Rust newline/carriage-return/tab character literals, corrected sing-box HTTP header CR/LF/NUL character literals in both validation paths, borrowed the temporary replaced ShadowQUIC fixture strings when calling `parse_profile`, and applied rustfmt's required wrapping to the OpenVPN connection-block regression assertions. These are compile/format corrections only; they do not change accepted input semantics. OpenVPN's focused package tests passed locally (25/25) in the reported run. The Mihomo, sing-box, workspace, formatting and Clippy checks must be rerun before this cycle can be marked verified.


### Mihomo protocol option preservation follow-up — 2026-12-20

Local regression output exposed that validated TrustTunnel, ShadowQUIC, Sudoku and MASQUE fields were excluded from generic option collection without being restored to the node. Protocol-specific typed option preservation is now explicit. The MASQUE malformed-input fixtures were corrected to avoid duplicate YAML keys, and the TLS alias test now targets the lower-level validator because public profile parsing rejects mapping-valued `tls:` as non-native. Focused and full verification remains pending.


### sing-box TLS test fixture corrections — 2026-12-20

Three focused regressions were corrected without weakening validation: pin-preservation expected values now match the valid Base64 inputs; the WebSocket negative case uses actual CR/LF control characters; and the advanced ECH fixture uses valid Base64 config bytes. Maintainer rerun of structured package tests, workspace tests, formatting and warning-denied Clippy remains pending.

### Verification follow-up

- Corrected the sing-box advanced TLS/ECH preservation assertion to expect the valid Base64 config fixture `AQ==` used by the test input. This resolves a stale expected value; no importer behavior changed.

## sing-box TLS engine and ECH validation follow-up — 2026-12-20

The structured importer now enforces the documented field subset for the Apple and Windows TLS engines, rejecting Go-only TLS options while retaining supported common settings. ECH client configuration is validated as a PEM ECH CONFIGS block (or empty for DNS lookup), rather than treating each config line as an independent Base64 value. Both changes have focused positive/negative regression coverage. Maintainer verification pending. No TLS engine is executed by the importer.

## sing-box TLS/transport schema follow-up — 2026-12-20

The parser now enforces the Apple/Windows TLS engine field subset, validates ECH as PEM ECH CONFIGS rather than independent Base64 strings, checks spoof SNI shape, validates Go-style duration strings for TLS/HTTP/gRPC timers, and bounds WebSocket max_early_data to uint32. These are source-schema checks only; no TLS engine, spoof packet, or transport is executed. Focused local verification pending.

## Steps 81–110 — current implementation status

Source-backed changes are committed for sing-box TLS engine-specific fields, PEM ECH, spoof dependencies, duration syntax, listable HTTP headers, uint32 WebSocket early data, QUIC transport, TLS source-option preservation, profile-level root-section archival and root outbound discriminators. Mihomo XHTTP now validates and preserves extended client/download settings, range strings, session ID capacity, reuse conflicts, padding dependencies, nested ECH/REALITY and certificate/key pairing. Focused positive/negative regressions are committed. **Maintainer verification pending.** These changes do not claim native-core execution or runtime feature support.


## Maintainer verification checkpoint — Steps 31–50 (2026-12-20)

The maintainer confirmed the integration follow-ups and all checks passed. Steps 31–50 are locally verified. This checkpoint supersedes older pending-verification notes for that cycle.

## sing-box TLS schema precision follow-up — 2026-12-20

Refined Apple/Windows TLS engine validation to match tagged upstream value-based checks: false/empty defaults are accepted, active unsupported features are rejected, and certificate_public_key_sha256 conflicts with custom certificate material. Outbound certificate now accepts its upstream Listable[string] representation. For Go, empty spoof disables injection and spoof_method alone is inert; Apple/Windows reject either non-empty spoof field. Maintainer verification pending.

### sing-box TLS default semantics — 2026-12-20

The importer now follows the v1.14.11 OutboundTLSOptions.Enabled default: a TLS object without enabled:true is inactive, and its complete source object is archived rather than activating TLS. Apple/Windows unsupported-feature checks run only for enabled TLS and mirror upstream's active-value conditions. Empty/false defaults remain valid; outbound certificate accepts a string or line array. Maintainer verification pending.

### Mihomo XHTTP follow-up — maintainer test fixes

Corrected two over-restrictive assumptions: `x-padding-key` and `x-padding-method` may be present without enabling padding obfuscation; only `x-padding-placement` is gated by `x-padding-obfs-mode`. UUID session mode validates a positive session-length lower bound but skips alphabet-capacity calculation. The empty session-table mode leaves session-length inactive. Sing-box import cleanup also fixed the missing `push_option` import and removed an unused `optional_number` import. Maintainer verification pending.


## Local verification follow-up — sing-box profile metadata and ECH fixture

- Root `experimental` is now retained in the sing-box profile archive alongside other profile-level sections. Its settings are preserved as data and are not activated as runtime behavior.
- The advanced outbound TLS fixture now uses the documented PEM `ECH CONFIGS` envelope. A bare Base64 payload is not a valid sing-box ECH `config` line array; this corrects the fixture without relaxing validation.


## Local verification follow-up — sing-box TLS engine and spoof defaults

- The Apple/Windows engine fixture no longer includes `certificate_sha256`, which was added in sing-box 1.15.0 and is outside the importer’s 1.14.10 target. The fixture retains supported common TLS settings; the engine validator continues to reject unsupported active features.
- For the Go engine, an empty `spoof` disables SNI spoofing; `spoof_method` alone does not activate it and remains a valid inert setting. Apple/Windows reject any non-empty `spoof` or `spoof_method`, as required by the tagged system-engine validator.

### Mihomo XHTTP root-option validation placement correction — 2026-12-20

Moved numeric range and session-ID-space checks to the top-level `xhttp-opts` validator. Previously they were mistakenly nested under `download-settings`, so malformed root `x-padding-bytes` ranges and insufficient root session tables were accepted. Existing negative fixtures now exercise the correct validation path; no constraints were relaxed. Maintainer verification pending.


### Mihomo VMess mKCP and Mekya transport validation

The VMess-only `mkcp` and `mekya` network values now validate their matching option objects and preserve them as `mkcp_opts` / `mekya_opts` typed JSON. mKCP numeric fields follow the upstream uint32 types; congestion is boolean; seed is a control-free string; header uses the documented enum. Mekya requires its options object and validates its HTTP(S) URL shape, non-negative signed-64-bit integer controls, and nested KCP options. Cross-protocol use, mismatched option/network pairs, unknown fields, and malformed scalar types are rejected. This is source-schema validation and preservation only, not runtime activation or full transport parity.


### Mihomo XHTTP receive-buffer boundary correction — 2026-12-20

Aligned root and nested `download-settings.max-receive-buffer-per-stream` validation with the documented `0..=2147483647` range. The regression case `2147483648` must be rejected; this corrects an overly permissive signed-64-bit check. Maintainer verification pending.

## Structured outbound dial and socket schema audit — Steps 121–150 (2026-12-20)

The sing-box v1.14.11 outbound importer now validates shared DialerOptions fields: detour/interface/namespace strings, bind and reuse booleans, uint32 routing marks (numeric or base-0 strings), Go duration fields, TCP/UDP flags, string/object domain resolver forms, resolver strategy and interface-network enums, and documented network-strategy/bind conflicts. The original source values remain in typed options. The address-wrapper semantics of `inet4_bind_address` and `inet6_bind_address` remain outside this validation claim.

The Xray v26.11.9 stream `sockopt` object now receives typed validation for signed int32 socket values, boolean/string fields, TCP Fast Open's boolean/numeric representation, domain and address/port strategy enums, Happy Eyeballs limits, custom socket option string members, and trusted X-Forwarded-For arrays. The complete object remains preserved as `xraySockopt`. Kernel algorithm availability, platform support, privileges and runtime effects are not tested or activated.

Implementation commits: sing-box `5ff24437`; Xray `bb70b0cf`. Focused regressions are committed. Maintainer formatting, focused tests, workspace tests and warning-denied Clippy passed.


The follow-up review tightened wrong-type enum handling, aligned sing-box routing-mark strings with Go base-0 parsing, left incompletely audited sing-box address wrappers preservation-only, and matched Xray TCP Fast Open's positive numeric clamp. Follow-up commits: sing-box `2a77ff29`, `b3ba0ad0`, `2552a949`; Xray `e86a78c3`, `b9d2e1c0`. Maintainer verification passed.

## Xray TLS and REALITY security material — Steps 151–180 (2026-12-20)

The Xray v26.11.9 structured importer now validates TLS fingerprint names against the tagged uTLS registry (including Xray's special TLS unsafe handling), SHA-256 pin syntax, ECH Base64 inputs and the server-key length-prefixed envelope, supported ECH DNS resolver forms, ECH socket options, ALPN's fromMitm constraint, and TLS certificate field types. It rejects the removed allowInsecure=true behavior. Existing TLS settings remain preserved in xrayTlsSettings.

REALITY client settings now validate the tagged fingerprint lookup rules, raw URL-safe Base64 public key length (32 bytes), publicKey/password alias agreement, short-ID hexadecimal shape, ML-DSA-65 verification material length (1952 decoded bytes), and SpiderX's absolute-path requirement. Empty SpiderX continues to use Xray's / default. Source settings remain preserved in normalized options.

This is structural validation only: certificate files are not read, PEM/X.509 chains are not parsed, certificate/private-key correspondence is not checked, ECH DNS is not queried, and no TLS/REALITY connection is performed. The accepted fingerprint registry is pinned to the reviewed Xray v26.11.9 tag. Maintainer formatting, focused tests, workspace tests and warning-denied Clippy passed.

Implementation commits: 340797bc, 6e121ae3, aead88be, 95fbce30, 0aac05d1, 73a9cdfe, e2aefc72.


## Xray TLS/REALITY fixture and Clippy follow-up — 2026-12-20

Corrected pre-existing Xray regression fixtures that became invalid under the newly audited binary-encoding checks. REALITY fixtures now use valid 32-byte public keys and 1952-byte ML-DSA-65 material; TLS fixtures use valid ECH server-key framing and ECHConfigList Base64; multiple SHA-256 pins use the documented comma-separated form. Also replaced the fixed two-byte `chunks_exact` loop with `as_chunks::<2>()` for warning-denied Clippy. Maintainer verification pending.


Xray follow-up correction: fixed the advanced TLS fixture's ECH server-key record framing and corrected the certificate-pin assertion to inspect the established `pcs` option mapping. Maintainer formatting, focused tests, workspace tests and warning-denied Clippy passed.


## Xray outbound transport schema completion — Steps 181–210 (2026-12-20)

Implementation and regression coverage are committed. The v26.11.9 audit extends outbound WebSocket, HTTPUpgrade and gRPC typed validation/preservation, and aligns mKCP field types and builder constraints with upstream. WebSocket and HTTPUpgrade custom headers are validated as string maps with their respective Host handling; gRPC now covers user_agent and signed int32 values; mKCP now covers seed/header and exact MTU, TTI, congestion multiplier and sending-window rules. Existing overly restrictive mKCP fixture expectations were corrected to match the tagged builder.

This remains source-schema validation and preservation only. The KCP header is raw JSON and is not interpreted; none of these transport settings are activated by this importer.

Implementation commits: `2944b6fc`, `827c5d93`, `05ae3b68`. Maintainer formatting, focused tests, workspace tests and warning-denied Clippy are pending.


## Maintainer verification checkpoint — Xray transport Steps 181–210 (2026-12-20)

The maintainer confirmed all checks passed for the Xray v26.11.9 WebSocket, HTTPUpgrade, gRPC and mKCP schema batch. The implementation and fixture-correction commits are verified. The importer validates and preserves source data only; it does not activate these transports. KCP header content remains raw JSON and is not interpreted.

Implementation commits: `2944b6fc`, `827c5d93`, `05ae3b68`, `daa22597`.

## Xray RAW/TCP header authenticator — Steps 211–240 (2026-12-20)

The Xray v26.11.9 structured importer now validates `tcpSettings` and legacy `rawSettings` using the tagged TCPConfig and HTTP header-authenticator schemas. It validates the `none`/`http` header discriminator, request/response fields, StringList scalar/array representations and header maps; preserves the complete settings object as `xrayTcpSettings`; and retains existing normalized path/host/header options. Simultaneous TCP aliases and outbound `acceptProxyProtocol: true` are rejected.

The parser also rejects legacy `h2`/`http` transport aliases: Xray v26.11.9 explicitly returns a removed-feature error for HTTP/2 and HTTP transport selection. No TCP camouflage or proxy-protocol listener behavior is executed. Maintainer verification passed; see the checkpoint below.

## Mihomo Hysteria2 QUIC option precision — Steps 241–270 (2026-12-20)

The Mihomo v1.19.34 Hysteria2 importer now validates and preserves cwnd, udp-mtu, and handshake-timeout as signed source int values. The four QUIC receive-window options are validated as unsigned 64-bit values, with zero accepted as the upstream per-field default. Importer-only initial/max ordering checks were removed because the tagged quic-go config does not perform those comparisons. The focused regression also covers integer type failures and source-value preservation.

This is source-schema validation and preservation only. Negative signed values are retained as source data, not certified as useful runtime tuning. The importer does not construct a QUIC client or validate live network behavior. Maintainer verification passed.

Implementation commits: 69c74771, 97415152, 7ee27d1e, 81483d40.


## Maintainer verification checkpoint — Xray RAW/TCP Steps 211–240 (2026-12-20)

The maintainer confirmed the Xray v26.11.9 RAW/TCP header-authenticator batch passed local verification after the Clippy correction. The focused RAW/TCP regression, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy are verified. No TCP camouflage or listener-side proxy-protocol behavior is activated.

## Mihomo TUIC schema precision — Steps 271–300 (2026-12-20)

The Mihomo v1.19.34 TUIC importer now validates the full optional source field set for scalar types, ALPN, TLS material, ECH, and UDP-over-stream version. It accepts zero-valued options that the tagged constructor converts to defaults, including heartbeat, request timeout, packet size, stream count, congestion window, receive windows, and datagram frame size. Authentication remains split between token-based v4 and UUID/password v5. A follow-up fix accepts positive YAML integers represented internally as unsigned values when they fit the tagged signed Go int range; floats, strings, and out-of-range values remain rejected. The maintainer confirmed the focused TUIC regression, Mihomo importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. The ALPN regression exposed and corrected an erroneous overlapping string-only check; ALPN remains validated as a sequence of strings.

This is source-schema validation and preservation only. It does not construct a TUIC client, establish QUIC, or certify unusual signed values as useful runtime tuning. Steps 271–300 are maintainer-verified.

Implementation commits: a8e127e5, ddb8750e, 9efea659.


## Maintainer verification checkpoint — Mihomo Hysteria2 Steps 241–270 (2026-12-20)

The maintainer confirmed formatting, the focused Hysteria2 regression, Mihomo importer tests, full workspace all-target/all-feature tests, and warning-denied Clippy passed. The Hysteria2 QUIC schema correction is verified.


## Maintainer verification checkpoint — sing-box OpenVPN client endpoint Steps 331–360 (2026-12-20)

The maintainer confirmed the focused OpenVPN client endpoint regression, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 331–360 are verified. The endpoint remains archived profile data; it is not flattened or activated.

## sing-box WireGuard endpoint schema — Steps 361–390 (2026-12-20)

The importer now applies nested v1.14.11 WireGuard endpoint validation before archiving the endpoint section. The implementation validates required local address prefixes and private-key material, peer public/pre-shared key encodings, allowed-IP prefixes, peer port/keepalive/reserved-byte shapes, MTU/listen-port/worker/NAT numeric source types, UDP timeout and NAT enums, and the detour/listen-port conflict. Later gso and on_demand fields are rejected as outside the pinned version. The complete endpoint is retained without activating WireGuard or system networking. The maintainer confirmed formatting, the focused WireGuard endpoint regression, structured importer tests, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 361–390 are maintainer-verified. Implementation commits: d1b9d9a6, 1f7fb225, 36b9f2a5; regression test commit: 685055af.


## sing-box Tailscale endpoint schema — Steps 391–420 (2026-12-20)

The importer now validates the v1.14.11 Tailscale endpoint option envelope and nested SSH-server union before archiving the endpoint section. It checks endpoint and shared dialer fields, typed route prefixes and rejects default advertised routes, exit-node advertisement conflicts, listable tags, relay endpoint socket addresses, uint16 ports, uint32 interface MTU, UDPTimeoutCompat integer-seconds/duration-string forms, and boolean/object SSH-server options with strict nested keys. Complete endpoint values remain archived and are not activated. No tailnet authentication, interface setup, route advertisement, SSH service, or Taildrop activity occurs. Local maintainer verification pending. Implementation commits: 68e5ac78, 7bdf9aa2; regression test commit: 1989f4b8.


## Maintainer verification checkpoint — sing-box OpenConnect client endpoint Steps 421–450 (2026-12-20)

The maintainer confirmed the focused OpenConnect endpoint regression, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 421–450 are verified. The v1.14.11 endpoint remains archived profile data; no VPN session, tunnel, external authentication, wrapper execution, or host-network change is activated.


## sing-box OpenVPN server endpoint schema — Steps 451–480 (2026-12-20)

The v1.14.11 `openvpn-server` endpoint now receives strict source-schema validation before archival. Coverage includes listener and UDP NAT fields, TLS/static-key mode ownership, address-pool family limits, static-key peer/remote requirements, TLS certificate and client-verification policy, control-wrap options, data-channel/replay/MSS/timing fields, user records, and pushed routes/DNS. A regression covers representative TLS and static-key profiles plus malformed and conflicting inputs. The full endpoint remains profile data only: no listener, OpenVPN server, tunnel device, route, or host-network setting is started. Maintainer verification passed. The maintainer confirmed formatting, the focused OpenVPN server endpoint regression, structured importer tests, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 451–480 are verified.


## sing-box Cloudflare Origin CA certificate provider — Steps 481–510 (2026-12-20)

The importer now applies strict v1.14.11 validation to Cloudflare Origin CA entries in the top-level `certificate_providers` array. Coverage includes domain list and wildcard/IP rules, API-token versus Origin-CA-key exclusivity, request type and validity enums, shared/inline HTTP client configuration, version-specific HTTP2/QUIC fields, Apple-engine restrictions, dial fields and nested TLS option typing. The full provider object remains archived profile data. No credentials are resolved, no HTTP request or key generation occurs, and no certificate is issued, stored or renewed. Maintainer verification passed. The maintainer confirmed formatting, the focused Cloudflare Origin CA provider regression, structured importer tests, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 481–510 are verified. Implementation commit: 57298894; regression test commit: 56848227.


## sing-box ACME and Tailscale certificate providers — Steps 511–540 (2026-12-20)

Dedicated validation now covers the full v1.14.11 certificate-provider registry: ACME, Tailscale and Cloudflare Origin CA. ACME validation covers domains, account/provider strings, challenge flags and ports, external account binding, DNS-01 common and provider-discriminated options, key type and shared/inline HTTP client compatibility. Tailscale validation requires a non-empty endpoint reference and rejects unknown provider fields. All records remain archived profile data; no ACME challenge, API request, certificate issuance, filesystem mutation, renewal, or Tailscale endpoint initialization occurs. Local maintainer verification pending. Implementation commit: `10d15a06`; dispatch/regression commit: `8cecac10`.


## sing-box shared HTTP-client registry — Steps 541–570 (2026-12-20)

The top-level `http_clients` registry now receives strict v1.14.11 validation, including required/unique tags, HTTP version-specific option ownership, HTTP/3 inherited HTTP/2 fields, Apple-engine restrictions, headers, full nested TLS validation, and common dial options. Certificate-provider references share the corrected validator. The previous version-3 false rejection of HTTP/2 inherited fields is corrected. Complete source objects remain archived. No HTTP transport is constructed and no network request is performed. Local maintainer verification pending. Implementation commits: `9ced4fe7`, `330e1cf7`, `fc05f06f`; tests: `0dc840dd`, `de6312e8`, `098b34f0`.


## sing-box root certificate/log/NTP/network-namespace schemas — Steps 571–600 (2026-12-20)

Added strict validation for the root certificate store and listable certificate sources, log settings, NTP server/port/duration/common dial options, and the default/unshare network-namespace variants with required and unique tags. Complete source sections remain archived. Import does not load certificates, start NTP, open/create namespaces, or write namespace PID files. Local maintainer verification pending. Implementation: `36705b08`; root dispatch and regression: `1f325fbf`.


## sing-box service registry envelope — Steps 601–630 (2026-12-20)

The top-level service array now validates the strict service discriminator/tag envelope against the v1.14.11 registry: API, resolved, SSM API, Hysteria Realm, DERP, OOM killer, and USB/IP server/client. Removed CCM/OCM and unknown types are rejected. Complete nested options remain archived but service-specific schemas are not yet audited. Optional build-tag availability is not inferred. No service is started. Local maintainer verification pending. Implementation: `7d746d82`; Clippy style correction: `cb94ae31`.


## sing-box experimental root schemas — Steps 631–660 (2026-12-20)

Added strict validation for the v1.14.11 experimental root object and cache-file, Clash API, V2Ray API statistics, and debug subsections. Deprecated fields accepted by the tagged option structs remain type-checked and preserved. Import does not start API listeners, create cache files or alter runtime debug settings. Local maintainer verification pending. Implementation: `567325a7`; dispatch/regression: `b76781ba`.


## sing-box DNS root schema — Steps 661–690 (2026-12-20)

Added strict validation for DNS root keys, server/rule array envelopes, transport discriminators, final server, reverse mapping, domain strategy, timeout, cache settings, optimistic mode and client subnet. Recognized transport types are pinned to v1.14.11 registry sources. Nested DNS server options and DNS rule semantics remain explicitly pending; optional build-tag availability is not inferred. No DNS transport or resolver is activated. Local maintainer verification pending. Implementation: `e837373b`; dispatch/regression: `6a44dbdf`.


## sing-box route root schema — Steps 691–720 (2026-12-20)

Added strict validation for route root fields, GeoIP/Geosite object envelopes, rule/rule-set array envelopes, final/default interface/HTTP-client strings, booleans, DHCP paths, uint32/base-prefixed default mark, domain resolver, network strategy/types and fallback delay. The documented default_interface/default_network_strategy conflict is rejected. Individual rule, action and rule-set semantics remain pending. No route/interface behavior is activated. Local maintainer verification pending. Implementation: `ac97b09e`, correction `07bd42d7`; dispatch/tests: `e3c197e5`, `59ff7097`.


## Share-link URI path preservation — Steps 721–750 (2026-12-20)

Generic share-link parsing now preserves non-root URI path segments as a source-native `uri_path` option entry, including percent-encoded path text, instead of silently discarding them. Query parameters, repeated-entry order, fragment/name, userinfo and original URL behavior remain unchanged. Protocol-specific interpretation is not implied. Local maintainer verification pending. Implementation and regression: `605cf9c4`.


## Share-link SOCKS URI semantics — Steps 751–780 (2026-12-20)

SOCKS URI aliases now preserve explicit SOCKS5 version for `socks5://` and `socks5h://`; SOCKS5h additionally records remote DNS. Existing SOCKS4 and SOCKS4a version distinctions remain intact. Semantics were checked against curl's official proxy URI documentation. Local maintainer verification pending. Implementation and regression: `400439e9`.


## NaiveProxy share-link defaults — Steps 781–810 (2026-12-20)

The generic URI parser now applies the documented default port 443 for `naive+https://` and `naive+quic://` when omitted, preserving explicit ports. Query options and fragments remain preserved; protocol-specific padding/header interpretation and chain execution are not claimed. Local maintainer verification pending. Implementation and regression: `15fb7199`.


## Hysteria2 and Realm URI semantics — Steps 811–840 (2026-12-20)

The generic URI parser now applies port 443 defaults for standard Hysteria2/Hy2 and HTTPS Realm links, and port 80 for HTTP Realm links. Realm userinfo is retained as `realm_token`; the Hysteria password comes from query `auth`; realm path and repeated STUN options are preserved. Incomplete Realm URIs are rejected. Multi-port authority syntax remains pending. Local maintainer verification pending. Implementation and regression: `601b2d3f`.


## Hysteria2 multi-port URI support — Steps 841–870 (2026-12-20)

Hysteria2/Hy2 URI authority parsing now accepts comma-separated ports and ascending ranges, including mixed lists and bracketed IPv6. The first port is used for the normalized numeric port; the complete original port list is preserved in `uri_server_ports`. Invalid port members/ranges and Realm multi-port forms are rejected. Import reports a warning that port hopping requires explicit adapter support. Local maintainer verification pending. Parser: `2de66efd`, delimiter correction: `63d9f4e0`; warning: `338edc5a`; tests: `630fe397`.


## Base64 share-link subscriptions — Steps 871–900 (2026-12-20)

The share-link importer now detects and imports Base64-encoded newline-delimited share links using standard or URL-safe alphabets, padded or unpadded, with ASCII whitespace support. Direct text takes precedence; decoded content must be UTF-8 and contain a recognized proxy scheme. Source format distinguishes Base64 subscription from plain share-link list. Input size is checked before decoding and Base64 decoding is capped at 32 MiB. Remote fetching, gzip/deflate, response headers, subscription refresh and merge remain unsupported. Local maintainer verification pending. Implementation: `2e36d5e9`; enum correction: `c46106c7`; bounded decoder: `78e753ea`.


## v2rayN internal share links — Steps 901–930 (2026-12-20)

Added parsing for v2rayN's URL-safe Base64 JSON internal link format, pinned to ConfigVersion 4. Path and numeric ConfigType must agree; Xray/sing-box CoreType only. Common protocol fields, TLS/REALITY, transport values and flattened/object ProtoExtra/TransportExtra are normalized/preserved. Credentials and required VMess/VLESS/SS/Reality fields are checked. Custom, file-backed outbound, policy-group and proxy-chain types are rejected; IndexId graph references are not trusted or imported and no external files are written. Local maintainer verification pending. Parser: `3121aa95`; ownership/nullability fixes: `de3331b4`, `bf52ea44`, `e31d25f6`, `4d3c1fd3`, `aff9d50c`; tests: `4410d2e3`, `467b0302`, `8ee5b5dd`.


## AnyTLS peer-to-SNI alias — Steps 931–960 (2026-12-20)

AnyTLS URI parsing now maps the last non-empty `peer` query value to normalized `sni` only when no non-empty explicit `sni` exists. The original peer entry is retained, and explicit SNI wins without dropping either source option. This is a v2rayN compatibility alias, not an official AnyTLS URI standard. Local maintainer verification pending. Implementation and regression: `21d084c8`.


## WireGuard URI query aliases — Steps 961–990 (2026-12-20)

WireGuard share-link parsing now canonicalizes v2rayN query keys case-insensitively, including public/private/preshared keys, address/localAddress, keepalive/persistentKeepaliveInterval and fm. FinalMask JSON is parsed structurally; public/private keys are moved into secret-safe node fields, while other options remain ordered and preserved. No key cryptographic validation or WireGuard activation is claimed. Local maintainer verification pending. Implementation and regression: `7579c2b3`.


## ShadowsocksR URI semantics — Steps 991–1020 (2026-12-20)

SSR parsing now defaults empty protocol/obfs fields to origin/plain, strips exactly one trailing delimiter, and preserves Base64 passwords ending in slash. Query values are form-decoded once and Base64-decoded for standard SSR fields plus Over-TLS domain/path. Group metadata is decoded but not assigned to a node; additional UDP/UOT/Over-TLS flags remain preserved. Local maintainer verification pending. Implementation: `d973dd32`; trailing-delimiter correction: `bdcc5f3d`.


## Shadowsocks SIP003 plugin parsing — Steps 1021–1050 (2026-12-20)

SS URI query parsing now preserves literal plus, percent-decodes once, retains raw plugin text and adds ordered structured plugin-name/options entries with SIP003 escaping support. Bare plugin flags become boolean true; escaped colon/semicolon/equals/backslash are handled. Malformed escapes and empty option keys are rejected. No plugin executable is loaded. Local maintainer verification pending. Implementation: `d0e1d364`.


## SIP008 custom fields and extensions — Steps 1051–1080 (2026-12-20)

SIP008 root and server custom fields are now retained in the archived profile. Optional bytes_remaining requires bytes_used; duplicate UUID IDs are rejected case-insensitively. Legacy omitted-version documents remain accepted, while explicit unsupported versions and malformed counters are rejected. SIP008ext protocol metadata and non-empty *_servers arrays are preserved; unsupported extension arrays produce skipped diagnostics. Only standard Shadowsocks servers are converted. Local maintainer verification pending. Root/profile implementation: `caf86787`; tests: `58b249f9`, duplicate UUID fixture: `a220376c`; resource-limit correction: `d1777109`.


## Standard VMess URI support — Steps 1081–1110 (2026-12-20)

VMess share-link parsing now accepts standard `vmess://uuid@host:port` URI links alongside legacy Base64 JSON. It preserves query/fragment options, separates VMess encryption from transport security, and applies v2rayN's `auto` fallback for missing/unknown encryption while retaining unknown source values. Local maintainer verification pending. Implementation and regression: `7022ad2d`.


## VLESS URI normalization — Steps 1111–1140 (2026-12-20)

VLESS share links now receive v2rayN-compatible defaults for encryption, network type, raw/KCP header, WS/HTTPUpgrade/XHTTP path and gRPC mode. Transport type aliases and canonical service/authority/KCP/XHTTP options are added while original query entries remain preserved. Unknown network types fall back to raw with source_type retained. Local maintainer verification pending. Implementation: `104ee71a`; borrow-safe normalization correction: `0394b750`.


## Trojan URI normalization — Steps 1141–1170 (2026-12-20)

Trojan share links now use v2rayN BaseFmt transport defaults and canonical transport aliases. `allowInsecure=1` and `insecure=1` map to boolean `insecure=true`, with original query entries retained. TLS/REALITY and transport fields remain source-native; no connection is attempted. Local maintainer verification pending. Implementation and regression: `0bc65c62`.


## TUIC URI normalization — Steps 1171–1200 (2026-12-20)

TUIC share links now preserve UUID/password credentials separately, normalize common TLS/REALITY and BaseFmt fields, and map `allow_insecure=1` to boolean `insecure=true`. Congestion control remains preserved as a source-native option. Local maintainer verification pending. Implementation and regression: `22a6a50c`.


## Hysteria2 URI option aliases — Steps 1201–1230 (2026-12-20)

Hysteria2 URI parsing now normalizes insecure, pinSHA256/pcs precedence, obfs-password, mport and Gecko packet-size aliases. Gecko defaults are 512/1200; pinSHA256 fallback follows v2rayN's insecure behavior while explicit pcs takes precedence. Original query entries remain preserved. Local maintainer verification pending. Implementation and regression: `f8f1c688`.


## Hysteria v1 URI normalization — Steps 1231–1260 (2026-12-20)

Hysteria v1 URI parsing now defaults protocol to udp, normalizes peer/SNI, up/down bandwidth aliases, obfsParam and insecure=1. Import reports warnings for missing/non-positive required bandwidth or undocumented protocol/obfs values. Auth remains in SecretString and Hysteria v1 remains distinct from Hysteria2. Local maintainer verification pending. Parser: `d4faf8e9`; report warning: `7303436a`.


## SOCKS URI compatibility — Steps 1261–1290 (2026-12-20)

Generic `socks://` now records SOCKS5 by default, while explicit SOCKS4/4a/5/5h aliases remain distinct. The importer also supports v2rayN's legacy Base64 SOCKS payload format, preserving username/password, endpoint and fragment; malformed payloads are rejected. Local maintainer verification pending. Legacy parser/tests: `dcff2bcc`; default alias test: `461ab44b`; generic SOCKS5 default: `b5952047`.


## HTTP/HTTPS proxy URI defaults — Steps 1291–1320 (2026-12-20)

HTTP proxy links now default to port 80 with tls=false; HTTPS proxy links default to port 443 with tls=true. An explicit tls query parameter takes precedence. User/password credentials remain in secret-safe fields. Local maintainer verification pending. Implementation and regression: `3ce55cc9`.


## Shadowsocks URI edge cases — Steps 1321–1350 (2026-12-20)

SS parsing now accepts case-insensitive scheme spelling, validates non-empty bounded method/password and rejects control characters. Existing standard/URL-safe Base64, percent encoding, whole-payload form, bracketed IPv6, colon-containing passwords, query plus semantics and SIP003 plugin parsing remain supported. Local maintainer verification pending. Implementation and regression: `539525bf`.


## ShadowsocksR URI validation — Steps 1351–1380 (2026-12-20)

SSR parsing now accepts case-insensitive scheme spelling and enforces non-empty bounded method/password values without control characters. Existing Base64, delimiter, protocol/obfs default, and one-pass query handling remain intact. Local maintainer verification pending. Implementation and regression: `39c5fb9a`.


## Userinfo credentials and AnyTLS defaults — Steps 1381–1410 (2026-12-20)

Trojan, Hysteria2 and AnyTLS now preserve complete URI userinfo, including colon-separated credentials that URL parsing splits into username/password. AnyTLS defaults to port 443 and maps insecure=1 to boolean true. TUIC and HTTP/SOCKS retain their distinct username/password semantics. Local maintainer verification pending. Implementation and regression: `b7bb48ea`.


## NaiveProxy URI normalization — Steps 1411–1440 (2026-12-20)

Naive HTTPS/QUIC links now default to port 443, preserve transport distinction and QUIC flag, and parse userinfo per v2rayN semantics: split before percent decoding, with a single component treated as password-only. Positive insecure-concurrency is retained numerically. Local maintainer verification pending. Implementation: `e63bc8a4`; ordering fix: `34b838a8`.


## Juicity URI normalization — Steps 1441–1470 (2026-12-20)

Juicity links now validate UUID/password and explicit port, default congestion control to bbr, accept bbr/cubic/new_reno, normalize allow_insecure and peer/SNI, and validate Base64/hex certificate-chain pins. Original query values remain preserved; no QUIC or certificate verification occurs. Local maintainer verification pending. Implementation and regression: `bad1f1fe`.


## Share-link list robustness — Steps 1471–1500 (2026-12-20)

BOM handling now applies per line and inside decoded Base64 subscriptions. CRLF/LF, blank lines, comments, standard/URL-safe padded/unpadded Base64 and ASCII whitespace are covered. Original line numbers and source format metadata remain intact. Local maintainer verification pending. Implementation and regression: `6431f009`.


### 2026-12-21 compiler-feedback follow-up

The latest local compiler feedback was addressed without changing format acceptance: legacy SOCKS fragment typing and DetectionResult API usage were corrected in the share-link crate; the sing-box HTTP-client version/engine predicate was grouped correctly and an unused ACME DNS-01 local was removed. Commits: 99bed0eb and 4a50819a. These fixes await maintainer-side formatting, focused tests, workspace tests and warning-denied Clippy; affected format rows are not yet promoted to verified.


### 2026-12-21 URI and Clippy maintainer follow-up

URI regression assertions now distinguish original query entries from appended normalized options, preserving repeated source values and order. Realm alias fixtures include their required path and auth field; explicit Hysteria `insecure=0` remains source-preserved. Shadowsocks repeated-plugin tests now inspect source plugin entries independently of derived plugin metadata. Clippy cleanup covers share-link imports/patterns, sing-box validation expressions and the SIP008 test borrow. Commits: 701da90e, eb7b830e, 90eeee0b, ac88fc11, 22d21716, 3faab92a. Awaiting maintainer verification; this does not change the documented coverage boundary or imply runtime compatibility.


### 2026-12-21 URI path preservation correction

Authority-only URLs were incorrectly treated as carrying a root path because `url::Url::path()` canonicalizes the missing component to `/`. The parser now extracts the source path from the original URI, preserving non-root path spelling and percent-encoding while omitting absent/root paths. Added an explicit-root regression alongside the authority-only assertion. Commits: `7c0fa039` and `c30e37d4`. Awaiting maintainer verification.


## sing-box v1.14.11 root-section fixture and validation follow-up — 2026-12-21

Corrected malformed root-section fixtures without loosening their validators: route defaults no longer conflict; DNS uses the current HTTPS server shape; ACME, HTTP-client, namespace and Tailscale fixtures now include their required fields. Added the documented ACME DNS-01 `propagation_timeout: "-1"` sentinel as a narrow exception, leaving all other duration checks unchanged. Service registry validation now has a first nested-schema slice for API/Resolved listen fields and SSM API server mappings, with strict per-type keys, typed ports, unique tags and rejection of unknown types/fields. Hysteria Realm, DERP, OOM killer and USB/IP remain envelope-only. Commits: `2f3c3320`, `44424060`, `e2d6b5ba`. Local maintainer verification pending.


## HTTP/3 client regression follow-up — 2026-12-21

Maintainer's failing negative case exposed that the shared HTTP client validator accepted HTTP/2 tuning fields with `version: 3`. Upstream defines HTTP/3 as replacing HTTP/2 fields with QUIC fields. Validation now rejects HTTP/2 fields for version 3; the Cloudflare Origin CA fixture was corrected to use QUIC-only fields. Commits: `333117b9`, `7a4ddfbe`. Local focused/workspace verification pending.


## HTTP/3 client fixture correction — 2026-12-21

The maintainer's next workspace run exposed an invalid shared-registry fixture: its `version: 3` client combined HTTP/2 `idle_timeout` / `max_concurrent_streams` with QUIC fields. The fixture now uses QUIC-only fields, asserts the archived QUIC setting, and includes a negative case rejecting HTTP/2 fields for version 3. The upstream notes were corrected to state that HTTP/3 replaces HTTP/2 fields. Commits: `994a2180`, `9bf48d8d`, `22c17606`. Local focused/workspace verification pending.


## NapsternetV NPVS Gen-2 unlock-method diagnostics — 2026-12-21

Gen-2 method byte 0 (recipient-private-key) and method byte 2 (AppKey) now receive distinct unsupported-method diagnostics; only method 1 (creator passphrase) is supported. No password fallback is attempted for unsupported methods. Commit: `4f1669a5`. Focused and workspace verification pending.


## NPVS passphrase KDF work bound — 2026-12-21

A local 2,000,000-iteration PBKDF2 work ceiling is now reported as `ResourceLimitExceeded`, with preflight rejection before password derivation. This is intentionally stricter than the maintained reference inspector's 10,000,000 structural ceiling and is documented as an importer resource policy, not a source-format limit. Synthetic boundary regression: `e2db3da4`, `ae0d480a`. Verification pending.


## NPVS Gen-2 authentication and record framing regressions — 2026-12-21

Tests now require metadata and NPF field AEAD tampering to fail, reject unknown field flags and duplicate sequence IDs, and cover the reference-documented 0/32-byte post-record trailer boundary (31 rejected). Trailer semantics remain unverified. Commits: `abd9824d`, `8013664f`. The maintainer subsequently confirmed focused and full-workspace tests, formatting and warning-denied Clippy passed.


### 2026-12-21 Mihomo CRLF compiler correction

Fixed three invalid Rust character literals in Mihomo's CR/LF compatibility handling for Hysteria auth, VLESS encryption Base64 keys and AmneziaWG v3 header-protection keys. The behavior remains aligned with Go `encoding/base64.DecodeString`, which ignores CR and LF but not arbitrary whitespace. Commit: `bafc42994da62066b648196ff4208ce2c65f40cc`. This does not mark Mihomo batch 1 verified; local focused tests, formatting, workspace tests, warning-denied Clippy and native Mihomo validation are still pending.


## Mihomo AmneziaWG generator parser progress — 2026-12-21

Added separate source-version-aware parsing for legacy I1-I5/J1-J3 generators and v3 I1-I5 obfuscation chains. The implementation covers tag allowlists, legacy contiguous numbering versus v3 sparse slots, static-byte encoding differences, counter/timestamp uniqueness and widths, random/dynamic tags, wait-timeout limits, malformed syntax and bounded generated-size policy. Added a 30-case regression matrix. Commits: `be4bcdd1`, `878680ab`, `1dda899f`, `da637fd8`, `f4e12042`.

The numeric audit of Jc/Jmin/Jmax/S1-S4 remains open. These commits are implementation only; focused tests, formatting, workspace tests, warning-denied Clippy and native Mihomo validation remain pending maintainer execution.


## Mihomo AmneziaWG numeric and platform-boundary progress — 2026-12-21

Completed the Jc/Jmin/Jmax/S1-S4 audit. The importer now bounds Jc to 4,096 packets and each junk packet to the smaller of 4,096 bytes or the target's MaxSegmentSize minus one; checks Jmin <= Jmax; handles the legacy equal-bound/Jc increment edge; enforces uint16 S1-S4 values; applies target-specific effective-message-size ceilings; rejects legacy effective-size collisions; and requires S1-S4 >= 12 when a nonempty v3 header-protection key is configured. The target-specific MaxSegmentSize values are 65,535 (default/Android), 2,016 (Windows) and 1,700 (iOS). Commits: `f5773431`, `2d5f4aea`, `89794c30`, `5b46e128`, `6f9027e1`.

The 4,096 limits are importer resource policy, not upstream protocol maxima. M2 implementation is now complete at the code/documentation level, but local focused tests, formatting, full workspace tests, warning-denied Clippy and native Mihomo validation are still pending.


### Mihomo AmneziaWG safety-boundary follow-up — 2026-12-21

Added a 1 MiB Jc-by-Jmax generation budget (including the legacy equal-range increment), made S1-S4 boundary tests target-aware, and corrected v3 header-protection gating so an all-zero decoded key remains disabled and does not spuriously require 12-byte padding. Commits: `af304ded`, `3d7216ba`, `a7621a19`, `f2bfe5d2`, `e8f77d75`, `7791f283`. M2 is implemented but still awaits local focused tests, formatting, workspace tests, warning-denied Clippy and native Mihomo validation.


## Mihomo TLSMirror embedded traffic generator progress — 2026-12-21

Implemented source-aware validation for TLSMirror primary-key CR/LF decoding, top-level and per-step TimeSpec overflow, the complete embedded traffic generator schema, HTTP hosts/ports/paths/methods/headers, step flags, weighted transitions, target indices, effective carrier ALPN, and VMess security-mode exclusivity. Added valid/invalid regression cases including the upstream host-with-port behavior, OPTIONS asterisk-form, empty-step disablement, unsupported ALPN, timing overflow, candidate-weight overflow and mode conflicts.

Implementation commits: `25fd8763`, `570f7e46`, `51b6d312`, `809a8aba`, `ea097a81`, `dfd82f37`.

The 256-item and string-size ceilings are importer resource policy. Local focused tests, formatting, workspace tests, warning-denied Clippy and native Mihomo validation remain pending maintainer execution.


### Mihomo TLSMirror preservation and VMess mode follow-up — 2026-12-21

Fixed a silent-loss issue: validated `tlsmirror-opts` is now preserved as `tlsmirror_opts` on the imported node, including the embedded traffic generator. Expanded regression coverage for simultaneous header `value` and `values`, empty-step disablement, IPv6/port hosts, OPTIONS `*`, collection/string limits and VMess security-mode conflicts. Enforced mutual exclusivity across the full VMess security-mode set and bounded active-generator ALPN lists to 32 entries. Commits: `2af3d2cb`, `efaad056`, `38f6a83f`, `3b83d2ee`, `25f96f83`, `c9d29219`, `9ebb3e56`, `3701bb56`, `cbabd3da`, `a773837e`, `42a9410f`, `8b1dfae3`.

M3 implementation is complete at code/documentation level. Maintainer-side focused tests, fmt, full workspace tests, warning-denied Clippy and native Mihomo validation are still required.


## Mihomo maintainer verification follow-up — 2026-12-22

The first maintainer pull of batches 4–6 reported 15 failing Mihomo tests and 17 Clippy findings under `-D warnings`. The failures identified several importer regressions and test-fixture problems. Follow-up commits corrected the H2 transport selector collision, the outdated WebSocket fixture (the tagged source requires an explicit network: ws selector), null WebSocket headers, TLS-disabled XHTTP certificate-pair gating, multi-peer WireGuard top-level PSK handling, typed WireGuard numeric projections, SHA-256 fingerprint YAML quoting, AmneziaWG v3 header-protection padding fixtures, and plugin TLS expectations. The Clippy findings were corrected in the same follow-up cycle.

These changes are not maintainer-verified yet. A fresh pull and rerun of focused Mihomo tests, `cargo fmt --all -- --check`, full workspace all-target/all-feature tests, warning-denied Clippy, and native Mihomo validation are still required. Batches 4–6 remain pending verification.

## Mihomo common transport coverage — batch 4 — 2026-12-21

Implemented source-aware HTTP, HTTP/2, WebSocket and gRPC validation/preservation. HTTP now handles empty method/path defaults, token methods, path lists, OPTIONS *, header map/value-list bounds, Host/IDN/port checks, and CR/LF rejection. H2 now preserves its raw host list, applies Mihomo's www.example.com empty-list default, and validates the path/network selector. WebSocket now requires network: ws, preserves full ws_opts, validates Host/headers/path/early-data fields, and reproduces the source query-ed override including duplicate removal, percent decoding, sorted re-encoding, and invalid-value fallback. gRPC now rejects unsupported grpc-mode, preserves all supported fields, and allows max-connections/min-streams/max-streams to coexist according to upstream selection precedence. Unsupported http-upgrade-opts is archived without setting a fake transport. Explicit null fields use source zero/default semantics.

Implementation commits: 342db88d, 303010bf, bca12e39, 2f36aad5, e6d7b5ba, 9cbca7a0, 14b9483b, a943ce5a, 1f62dd4e, 268d463e, 887ec344, 866bd7f1, 739ca3c3, 5ecb4b54, ed56acd9, 414f6546, 23fb5a44, c3ebfa2d, 9a8393a5, 7e1fdcb3, 15c39f77, 6b33d68e, 24e3684a, 87cc6600, 0ce1021f, c2996eb1, 61049626, e1587e9e, 4b10721e, 6a2e253a, 0e403efb.

M4 implementation is complete at code/documentation level. Maintainer-side focused tests, formatting, full workspace tests, warning-denied Clippy and native Mihomo validation remain pending.


## Mihomo TLS identity and certificate coverage — batch 5 — 2026-12-21

Implemented source-compatible certificate pin validation and uTLS client-fingerprint selection. Certificate pins now follow Mihomo's SHA-256 byte decoding contract, including colon removal, outer whitespace trimming, exact 32-byte length and inactive TLS handling. Client fingerprint values now match the exact v1.19.34 registry, including empty/none disabling, random/randomized behavior, lowercase ios, modern profiles, and deprecated-but-still-mapped entries. Numeric 360/360.0 is normalized to the source string.

Activation follows the source contexts: VLESS/VMess only when TLS is enabled; Trojan, Hysteria v1/v2, TUIC, AnyTLS and TrustTunnel as TLS protocols; Snell and Shadowsocks only for their TLS obfs/plugin modes; Hysteria2 realm TLS only when enabled; XHTTP download TLS only when enabled. Client certificate null/empty pairs are treated as unset; one-sided active pairs are rejected. Hysteria2 ca/ca-str are rejected as absent from the tagged option struct.

Implementation commits: d052655c, 64c8dcbe, 6053587a, d54a7397, f6ebef3d, 44985238, 9e8bf0d4, 1cfd009a, 86ad5704, 4475849e, f683e8ed, 0f8e374f, 273dd2ec, ae4ff754, 624363f1, 8e6a125f, 31c7ab57, 4542abb8, 0d398c38, f11eee65, eeeb4c72, 22b6c9e4, 872a92a3, 05b7ee26, a756b69c, 52d11541, ce4126f3, 67df855e, 1d524a33, f7ec233e, 0e658607, 2dfdf80f.

M5 implementation is complete at code/documentation level. Maintainer-side focused tests, formatting, full workspace tests, warning-denied Clippy and native Mihomo validation remain pending.


## Mihomo Shadowsocks v2ray/gost plugin coverage — batch 6 — 2026-12-21

Added source-compatible v2ray-plugin and gost-plugin handling. Both require explicit websocket mode, default Host to bing.com and Mux to true, and activate certificate fingerprint/client-certificate/ECH semantics only when TLS is enabled. v2ray-only HTTP-upgrade flags are validated and rejected on gost-plugin. Header maps are bounded and checked for invalid names and CR/LF. The full source plugin-opts object is now retained as plugin_opts alongside the normalized plugin string.

The source's weak integer/unsigned-to-bool conversion is mirrored for plugin flags and ECH enable. String and float boolean coercion is rejected, matching the tagged structure decoder. Text fields remain canonical strings as a deliberate stricter importer boundary.

Implementation commits: a359e142, 21454592, 81cbca8e, d4c634f3, 6cf1b480, 06141a40, 6cbf70d5, 5cb2d9af.

M6 implementation is complete at code/documentation level. Maintainer-side focused tests, formatting, full workspace tests, warning-denied Clippy and native Mihomo validation remain pending.

**Mihomo AmneziaWG source-contract correction (2026-12-22):** exact `wireguard.go` and pinned legacy `device_v1/uapi.go` review found two importer-only restrictions: versions outside 0–3 were rejected even though only exactly 3 selects the v3 device, and sparse legacy I/J generator fields were rejected despite each nonempty UAPI field being appended independently. The importer now follows exact version dispatch and accepts sparse legacy I1-I5/J1-J3 fields. Regression cases cover version 4, negative non-3 version dispatch, high-index-only and gap-containing legacy generators. Commits: `15c09ad8`, `053098ee`, `927655e5`, `b6071857`, `4f0c505b`, `eca7a39d`. Focused and workspace verification pending.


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
- **M2–M6 maintainer verification passed (2026-12-22).** Pull the current `main`, run formatting, the Mihomo crate tests, full workspace tests and warning-denied Clippy, then run native Mihomo validation. Do not mark M2–M6 passed or begin sing-box until the maintainer reports those results.



XHTTP header Host validation compile correction — 2026-12-22: `valid_xhttp_headers` now binds each mapping key to a local `name` before checking its value. This keeps the case-insensitive Host-specific hostname validation inside the key's lexical scope and removes the unresolved-name compiler error. The regression fixture now includes a valid XHTTP Host override and the invalid-input set includes a Host value containing whitespace. Upstream schema remains pinned to Mihomo v1.19.34 `XHTTPOptions.Headers map[string]string` / `XHTTPDownloadSettings.Headers *map[string]string` in `adapter/outbound/vless.go`. Commits: `1ce1c6a4`, `1170fdda`. Maintainer verification pending.


2026-12-22: Corrected the XHTTP invalid-Host regression fixture's Rust quoting. The YAML scalar is now expressed with a raw Rust string literal, fixing `E0762` without changing the test case or importer behavior. Commit: `010f1e40`. Maintainer verification pending.


2026-12-22: Fixed the final TLSMirror null-ALPN import-path regression: shared VMess ALPN validation now accepts YAML null as the nil `[]string` default, while retaining rejection of scalar ALPN and empty protocol IDs. Also fixed two Rust 1.100 Clippy `collapsible_if` warnings. Commit: `21c3728f`. Maintainer verification pending.


## Mihomo maintainer verification — batches M2–M6 (2026-12-22)

The maintainer reports that the current Mihomo crate tests, full workspace tests, formatting and warning-denied Clippy passed after the final TLSMirror null-ALPN common-validator fix (`21c3728f`). This closes local importer verification for M2–M6. It does not claim that every generated node has been accepted by the native Mihomo `-t` validator or that Proxyctl runtime adapters support every preserved field. The next active work is the 30-check AnyTLS outbound audit in M7; sing-box, Xray and mobile-format work remain blocked.


## Mihomo AnyTLS outbound — M7 implementation progress (2026-12-22)

Pinned to Mihomo v1.19.34 `AnyTLSOption` and its ShadowTLS/ResTLS/JLS constructors, plus `restls-client-go` v0.1.9. The main branch now includes the expanded AnyTLS field validator, preservation of inert REALITY and explicit null nested security options, private-key retention with diagnostic redaction, and source-compatible session/nested-mode semantics. The ResTLS script validator mirrors the pinned dependency parser's record grammar and safety limits. The six initial regression tests cover complete field preservation, inert/active REALITY, ALPN/metadata boundaries, TLS names/fingerprints/client certificates, nested mode boundaries, and signed session/boolean boundaries; a seventh test now covers exact AnyTLS password-byte preservation and redaction.

The maintainer reported that the preceding 102-test Mihomo suite, workspace tests, formatting and warning-denied Clippy passed after the scoped UDP-null correction. The six initial AnyTLS tests plus the seventh whitespace-password regression and subsequent source-parity corrections on this commit have **not yet been run by the maintainer**. The OpenCode branch reported an agent-run 108-test/workspace verification before the seventh test was added; that result is not a substitute for maintainer verification on the integrated main branch. Native Mihomo validation was not run; no Mihomo binary was available in the agent environment. M7 remains active until the maintainer verifies the integrated 108-test suite and records native-validation status. Sing-box, Xray and mobile-format work remain blocked.


### Mihomo AnyTLS password byte-preservation correction — 2026-12-22

The pinned Mihomo v1.19.34 `transport/anytls/client.go` hashes the exact configured password bytes with SHA-256; it does not trim whitespace or reject an empty string in the constructor. The importer retains its explicit non-empty-password policy but now accepts whitespace-only passwords as non-empty source values and preserves them byte-for-byte. Missing, null, wrong-type and exact-empty values remain rejected. A synthetic regression verifies the exact secret and Debug redaction. Commits: `6b8915ac` (validator), `0b662e18` (initial regression), `b2c9e5a7` (exact-empty/null fixture distinction), `e64f60f4` (coverage plan), `4fc18554` and this follow-up (status), and `12c10969` (upstream notes). Focused tests, workspace tests, formatting, Clippy and native Mihomo validation remain pending maintainer execution for this correction.


### Mihomo M7 constructor-parity test correction — 2026-12-22

Maintainer verification of the integrated 109-test Mihomo suite found three failures in regression expectations. Pinned v1.19.34 source confirms: `AnyTLSOption` has inherent TLS and no TLS selector; `tls` is retained opaquely and must not drive TLS-specific activation; `RestlsOptions.Parse` activates when any option is non-empty and delegates an empty password with a valid TLS version hint to `NewRestlsConfig`; `ShadowTLSOptions.Parse` delegates a nonzero version even with an empty password, and `shadowtls.NewConfig` defaults version zero to v2 without requiring a password. Updated the shared TLS activation calculation to exclude AnyTLS, changed the two stale negative fixtures into positive empty-password regressions, and retained the genuinely invalid TLS-disabled/invalid-version/malformed-script cases. The AnyTLS TLS regression now limits the inert case to null and separately covers scalar preservation; Mihomo's pinned AnyTLSOption declares no structured `tls` field, so the importer does not claim support for an undocumented nested TLS mapping. Commits: `95dd351d` (implementation) and `8c785898` (regression fixtures). Maintainer must rerun the focused crate suite and full checks; these commits are not yet verified by execution.


## Mihomo M7 maintainer verification — 2026-12-22

The maintainer confirms the integrated AnyTLS M7 implementation passed the Mihomo crate tests, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy. This closes M7 importer verification. Native Mihomo configuration validation was not reported and remains a separate, unverified acceptance item. AnyTLS TLS is inherent; unknown `tls` data remains opaque because the pinned `AnyTLSOption` has no structured TLS selector. The password is preserved byte-for-byte, including whitespace-only non-empty values, matching the pinned SHA-256 input behavior.

## Mihomo Trojan Shadowsocks fallback — M8 implementation progress — 2026-12-22

Added strict validation for Trojan's nested `ss-opts` fields: `enabled`, `method`, and `password`. The validator follows the v1.19.34 constructor's disabled/default behavior, weak integer-to-bool conversion, exact-empty password check, `AES-128-GCM` default, case-insensitive cipher lookup, and the complete pinned `PickCipher` method/alias registry. Disabled fallback options remain inert and retain their source values; active unsupported ciphers and empty passwords are rejected. The complete nested object remains preserved, and ProxyNode Debug redacts both primary and fallback credentials.

Pinned source: `adapter/outbound/trojan.go` (`TrojanSSOption` / `NewTrojan`), `transport/shadowsocks/core/cipher.go` (`PickCipher`), and `common/structure/structure.go` at Mihomo `v1.19.34`. Implementation commits: `b767facd`, `b7e51263`; regression commit: `56566ed4`, with whitespace-password coverage in `5e1e2e0d`. Focused tests, formatting, workspace tests, warning-denied Clippy and native Mihomo validation are pending maintainer execution.


## Mihomo M7–M8 maintainer verification checkpoint — 2026-12-22

The maintainer confirms the integrated Mihomo focused tests, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy passed after the M7 AnyTLS corrections and M8 Trojan Shadowsocks-fallback implementation. M7 and M8 are closed for importer implementation and local Rust verification. This checkpoint supersedes earlier pending-verification notes for these batches. Native Mihomo configuration validation has not been reported and remains a separate acceptance item.


**Mihomo final-coverage phase opened (2026-12-22):** M1–M8 are treated as completed importer implementation batches, with M7/M8 and M2–M6 maintainer-reported verification recorded in the preceding checkpoints. Native Mihomo validation remains a distinct open gate. The new phase MH-FINAL defines M9–M17: Shadowsocks core, remaining plugin families, SSR, SOCKS/HTTP, remaining protocol schemas, shared BasicOption/dialer fields, TLS/transport consistency, protocol registry disposition, and final native differential validation. M9 is the next active batch. Do not start sing-box/Xray/VPN/mobile stages before M17 acceptance.


### Mihomo M9 implementation progress — Shadowsocks core (2026-12-22)

The first M9 implementation slice is now on main. The importer validates the exact case-sensitive method registry compiled into Mihomo v1.19.34 through github.com/metacubex/sing-shadowsocks2 v0.2.8: classic AEAD, stream, 2022 methods, and the `none` no-encryption passthrough are represented, including the registry's less-common methods. `none` does not require a password. It also checks the YAML scalar types for udp, udp-over-tcp, and udp-over-tcp-version. Passwords are checked for exact emptiness rather than trimmed emptiness, so whitespace-only source passwords are preserved as bytes.

Implementation commit: 3c2dba7f; regression commit: 103d33d6. The regression covers every registered method name, case/unknown-method rejection, malformed optional flag types, and whitespace-password preservation. This is importer-side schema validation only: it does not instantiate cipher methods, derive keys, validate a server, or perform a handshake. The exact UOT version-value/default parity, BasicOption field audit, plugin-specific behavior and native Mihomo validation remain open; they are not claimed complete by this slice. Maintainer local test execution is pending.


## Mihomo M10 — Shadowsocks plugin families implementation progress (2026-12-22)

The first M10 implementation slice is on main. The importer now validates the full ShadowTLS plugin option key set used by the pinned v1.19.34 option struct, including version (default 2; supported 1–3), ALPN, certificate/key pairing, fingerprint/name verification and skip-cert-verify. It also validates kcptun's complete option-key set and scalar categories, preserves its structured plugin options, permits the constructor's zero-value/default path when plugin-opts is absent, and forces normalized udp-over-tcp to true as Mihomo does. Plugin option maps are retained separately; the kcptun key is not flattened into a public plugin string.

Plugin dispatch was audited against adapter/outbound/shadowsocks.go. The importer no longer treats obfs-local/simple-obfs as aliases for obfs, and it requires plugin-opts for constructors that decode required option structs. It deliberately does not reject arbitrary kcptun mode/crypt strings where the pinned constructor itself falls back or proceeds rather than rejecting them.

Implementation commits: fd14d63e, a1ec6e34, 2a278ced, 7caa646e, c788d54e, 4dedbccc, a40617bb. Maintainer local verification is pending. Remaining M10 work includes simple-obfs null/default parity, exact weak decoder conversion boundaries and any cross-plugin/client-fingerprint gaps. Native Mihomo validation is not claimed.


### M10 follow-up — ShadowTLS decoder parity (2026-12-22)

A follow-up corrected two source-parity details found during review: ShadowTLS host is optional in the pinned option struct/constructor and is no longer required by the importer; version accepts absent/null as the constructor default (2), and weakly typed numeric strings are parsed while malformed containers are rejected. Added a regression for omitted host and a quoted numeric version. Commits: adbf4562 (implementation), 702af8d8 (test). These are still pending maintainer execution.


### Mihomo M10 maintainer verification (2026-12-22)

The maintainer reports the Mihomo focused tests, workspace tests, formatting and warning-denied Clippy passed after the M10 ShadowTLS follow-up and the Clippy correction `59b417a5`. This verifies the implementation currently on main; the simple-obfs null/host default audit remains a tracked cross-plugin follow-up, and native Mihomo validation is still unverified.

### Mihomo M11 — ShadowsocksR (in progress)

Pinned to v1.19.34. The importer now validates SSR's exact constructor registries: `none`/dummy and the ten stream ciphers, six protocol names and six obfs names. It validates optional password/parameter scalar shapes and UDP's weak boolean type while preserving constructor zero-value behavior. Empty/absent/null passwords are accepted because the pinned constructor does not reject them. Implementation and regression commits: `09c07ca1`, `9c77a443`, `d8021c14`. Maintainer local verification pending. Native Mihomo validation remains separate.


M11 follow-up — typed preservation correction (2026-12-22): SSR `protocol`, `obfs`, parameter, UDP and opaque `uot` entries now retain their original JSON types. In particular, UDP stays boolean and explicit null parameters stay null rather than being converted to string text. Regressions also cover absent/null/empty/whitespace passwords, weak integer UDP values, malformed auth-parameter fallback, and redaction. Commits: `b510bde0`, `59527d96`, `2457503d`. Maintainer verification pending.


M11 UDP normalization follow-up: non-null SSR UDP values are normalized through the pinned weak-bool helper (including integer zero/nonzero); explicit null remains a null option entry and omitted UDP remains absent/default false. Commit: `4ea93c5a`. Maintainer verification pending.


M11 follow-up commits — 2026-12-22: `aa37a239` fixes the SSR credential match-arm syntax; `4ea93c5a` normalizes non-null weakly decoded UDP values to bool while retaining explicit null; `6ad9be89` and `af65cab1` apply formatting to the validator and regression assertions. These changes are included in the pending maintainer verification set.


M11 null UDP fixture correction (2026-12-22): the maintainer's first run exposed an overbroad test assumption. The pinned SSR field is a Go bool and the importer decoder does not admit explicit YAML null for `udp`; null parameter strings remain accepted as zero-value strings. The fixture now tests null protocol/obfs parameters with UDP omitted, and separately expects `udp: null` to be skipped. This is a decoder admission distinction, not a change to the SSR constructor. Regression correction: `cc702625`. Maintainer rerun pending.


## Mihomo M11 maintainer checkpoint — 2026-12-22

The maintainer reports the corrected SSR focused regression passed after the final fixture corrections. This confirms the targeted regression only; a fresh full Mihomo crate/workspace/formatting/Clippy result was not included in that confirmation and remains unreported. The M11 implementation slice is therefore advanced to M12 at the maintainer's direction, but do not claim a clean full-workspace verification result from the focused test alone. Native Mihomo differential validation remains unverified and is reserved for M17.

## Mihomo M12 — SOCKS5 and HTTP(S) outbound audit opened — 2026-12-22

M12 is pinned to Mihomo v1.19.34. The source baseline is recorded in `IMPORTER_COVERAGE_PLAN.md` and `UPSTREAM_FORMAT_NOTES.md`. The audit distinguishes SOCKS5's username-triggered RFC 1929 authentication and UDP option from HTTP's two-nonempty-credential Basic authentication, HTTP-only SNI and string-map CONNECT headers. Both constructors gate TLS configuration on their tls bool; SOCKS5 defaults TLS ServerName to server, while HTTP allows explicit SNI with server fallback. SOCKS5 UDP ASSOCIATE resolves unresolved destination names locally; HTTP declares no UDP field. Shared BasicOption/dialer behavior remains assigned to M14.

Implementation and regression work are pending. Native Mihomo validation remains separate under M17; no authentication, TLS handshake, UDP relay or DNS operation is performed by the importer.


### Mihomo M12 initial implementation slice — 2026-12-22

Added dedicated SOCKS5 and HTTP outbound validators against the v1.19.34 option structs. The first slice checks optional credential/TLS field shapes, weak bool inputs for TLS/UDP/skip-cert-verify, active TLS name and SHA-256 certificate-pin semantics, active client-certificate/key pairing, and HTTP CONNECT header map/name/value constraints with explicit importer resource limits. Inactive TLS metadata remains preserved without applying active pin/key-pair semantics. SOCKS5 and HTTP remain distinct; HTTP UDP is not promoted into an active capability merely because an opaque source key is retained.

Synthetic regressions cover SOCKS username/password preservation, integer weak-bool TLS/UDP, HTTP Basic credential preservation, custom Host/header preservation, invalid active pins, one-sided client certificates, malformed bool/SNI/header shapes, and inert TLS metadata. Implementation commits: `161e9a8a`, `700e5d1d`; regression commits: `9a0a454f`, `cfa0e803`. Focused tests, formatting, workspace tests and warning-denied Clippy are pending maintainer execution. Native Mihomo validation remains M17.


### M12 source-decoder parity follow-up — 2026-12-22

A review of the integrated shared validator found that the generic option path was stricter than Mihomo's weak decoder for SOCKS5/HTTP bool fields. M12 now admits integer bool values for SOCKS5/HTTP `tls` and `skip-cert-verify`, and for SOCKS5 `udp`, then normalizes them to typed bool/security options. The active certificate-pin gate now includes SOCKS5/HTTP TLS, inactive TLS metadata is not subjected to active pin/client-certificate-pair semantics, and the private key is retained as a sensitive option entry. The existing AnyTLS opaque `tls` retention is unchanged. Regression fixtures now assert normalized integer-to-bool behavior and password-only/username-only authentication data distinctions.

Follow-up commits: `ab2a2ed4`, `d7f7eb4a`, `73c4f15c`, `05fc5e51`, `da94d0f5`, `22ed636e`, `6cbfa287`, `99a42277`. Maintainer verification remains pending.


M12 additional correction: the shared normalized-options path now treats SOCKS5/HTTP TLS activation and certificate pins as active only under their own weakly decoded `tls` bool; it normalizes SOCKS5 integer UDP values and skip-cert-verify values, and retains private-key material in the sensitive option archive. HTTP CONNECT SNI and inactive TLS metadata are covered by explicit preservation assertions. Follow-up commits: `ab2a2ed4`, `d7f7eb4a`, `73c4f15c`, `05fc5e51`, `22ed636e`, `da94d0f5`, `28160c41`, `e8e6d5ad`, `99a42277`, `6cbfa287`. Focused and workspace maintainer verification is still pending.


**Mihomo M13 (2026-12-22):** source audit started against the exact v1.19.34 outbound option structs. Dedicated importer validators/tests already exist for Trojan fallback, Hysteria/Hysteria2, TUIC, Snell, Mieru, SSH, OpenVPN, WireGuard/AmneziaWG, AnyTLS, MASQUE, TrustTunnel, ShadowQUIC and Sudoku. This is an initial inventory only; M13 field-by-field constructor/default/decoder/preservation audit is pending. Work is split into protocol families, beginning with Trojan, Hysteria v1/v2 and TUIC. Shared BasicOption remains M14; native Mihomo validation remains M17.

M13-A initial implementation (2026-12-22): Hysteria v1/v2 permit port-hopping-only source entries when no fixed Port is supplied, but ProxyNode requires one non-zero endpoint port. The importer does not invent a representative port; it now emits a specific skipped-entry explanation for these valid-but-not-flattenable configurations. Synthetic regression added for both Hysteria variants. Commit: 88fabd0890f5987dbd9c1f58e783887bf0652027. Maintainer verification pending.

M13-A regression slice now covers Hysteria v1/v2 and TUIC constructor-facing fields plus protocol-specific diagnostics for port-hopping-only entries. Positive and negative fixtures are on main; maintainer verification pending. Commits: 88fabd0890f5987dbd9c1f58e783887bf0652027, d22a304a6735cef7a4cb5c8c8bea03f036fe237c, a1b9cf9f7deb8e132a8148fa4eba8e5a612bce8.

M13-A TUIC follow-up (2026-12-22): constructor audit found negative values accepted for seven signed integer settings that feed QUIC receive windows, stream limits, request timeouts or packet-size calculations. The importer now rejects negative request-timeout, max-udp-relay-packet-size, max-open-streams, cwnd, recv-window-conn, recv-window and max-datagram-frame-size; zero remains accepted for constructor defaults. Regression fixtures cover all seven. heartbeat-interval intentionally remains distinct because Mihomo maps non-positive values to its default. The maintainer subsequently confirmed the focused constructor-contract regression, formatting check, full Mihomo crate all-feature tests, workspace all-target/all-feature tests, and warning-denied workspace Clippy all passed after reconciling the local branch with `origin/main`. This verifies the implemented M13-A increment only; the full Trojan/Hysteria/TUIC field audit remains open. Commits: 148c48558fed4c938c5d38cd5c87b1b7f15122dd, eba4964af95291bf7831d7746de02a29e01151be, fc925f5987f004cf72b18a00a51ee503b97cc724.

M13-A Hysteria2 hop-interval correction (2026-12-22): exact v1.19.34 source comparison showed `NewUnsignedRange` normalizes reversed endpoints and `NewHysteria2` applies a default when the start is zero. The importer now accepts zero/default, zero-start and reversed single ranges, plus the upstream bracket/space endpoint grammar; malformed and multi-range values remain rejected. Added positive/negative regression coverage. Commits: `a330774e`, `453081a8`, `496fa2e3`. Maintainer verification pending.

M13-A TUIC auth fallback correction (2026-12-22): upstream selects token mode only for a non-empty token; empty/null token falls back to UUID/password. The importer now follows that branch and maps UUID as identity when token is empty, with a regression verifying UUID and password are retained. A non-empty token combined with UUID/password remains rejected as ambiguous. Commits: `9e32b24c`, `f0852ed5`, `48e60822`. Maintainer verification pending.


### M13-A maintainer verification and M14 start — 2026-12-22

The maintainer reports that both focused regressions passed: Hysteria2 hop-interval zero/reversed-range normalization and TUIC empty-token fallback to UUID/password authentication. The full Mihomo all-feature crate suite, workspace all-target/all-feature suite and warning-denied workspace Clippy then passed after removing the stale test expectation that reversed hop ranges must be rejected. This verifies the current M13-A implementation increment only; the full Trojan/Hysteria/TUIC field-by-field audit remains open, as do M13-B through M13-F. Native Mihomo validation remains M17.

M14 has started with the v1.19.34 shared BasicOption/dialer source audit. BasicOption fields are tfo, mptcp, interface-name, routing-mark, ip-version and dialer-proxy; API dialer/tunnel and provider name are internal-only fields excluded from structure decoding. The shared BaseOption additionally receives name, address, adapter type, provider name and UDP. The constructor turns interface, nonzero routing mark, IP preference, TFO and MPTCP into dial options. A non-empty dialer-proxy selects a named proxy dialer; otherwise the regular dialer is built. Current importer tests already cover dialer-proxy string validation/preservation, interface/routing/TFO/MPTCP types and the five accepted IP-version strings, but the full cross-protocol decoder/default/constructor audit is not complete. No proxy-chain resolution or dialer activation is performed by the importer.


M14-B1 finding (2026-12-22): Mihomo v1.19.34 constant.DNSPrefer implements encoding.TextUnmarshaler and lowercases input before looking up dual/ipv4/ipv6/ipv4-prefer/ipv6-prefer. The importer previously admitted only lowercase spellings, rejecting mixed/uppercase spellings that Mihomo accepts. The validator now compares the five recognized values case-insensitively while retaining the original source spelling in the option archive; unknown strings remain rejected rather than inheriting Mihomo's decoder fallback to dual. Added positive regressions for mixed/uppercase spellings and retained the unknown/type negative cases. Commits: 90d985a48e137992e74ccbe8ef26adfd74019b29, 0eb0bd9ddf00caa084b633c5144fc292630d22d1. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.


M14-B2 finding (2026-12-22): Mihomo v1.19.34 common/structure/structure.go returns immediately for nil input before decoding the destination field, so explicit YAML null leaves the struct's existing zero/default value unchanged. The shared outbound importer had rejected null for UDP, dialer-proxy, interface-name, routing-mark, tfo, mptcp and ip-version. Validation now ignores null for these shared fields while retaining the original null in the structured source-option archive; malformed non-null values remain rejected. Added a VLESS regression asserting the node remains importable and all seven source nulls remain archived as null. Commits: 67534ae1b676f72f8074e73ff6659bbc1d7e00cd, b8f7c443928b39886ee74d6e6b2ae13706369a7e. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.


M14-B3 finding (2026-12-22): adapter/parser.go constructs the v1.19.34 structure decoder with WeaklyTypedInput=true for every outbound. Its bool decoder accepts bool values and signed/unsigned integer values (zero=false, nonzero=true), but does not accept strings or floats. The shared UDP, TFO and MPTCP validators now use the same bool conversion contract for all relevant outbound protocols; null remains ignored as recorded in M14-B2. Regression coverage verifies integer 1/0 acceptance and source-type archival, while quoted string booleans and YAML string-like values remain invalid. Commits: 72b8155dea5adfadadaa72e1fd11c2f2d3015010, 94f9af6528665b302a99fb15b9e4fb18c00a105d. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.


M14-B3 fixture correction (2026-12-22): maintainer testing found three stale negative assertions after the shared weak/null decoder parity changes. The pinned structure decoder accepts integer `1` as boolean true and skips explicit null values, leaving zero-value defaults intact. Updated the dialer-proxy null regression to expect a valid node with no active dialer-proxy option, the UDP integer regression to expect normalized `true`, and the ShadowsocksR null-UDP regression to expect a valid node with UDP left at its zero-value false default. Malformed non-null string/container inputs remain negative. Test-only commit: `15e194e499e4a0a8079f567b09ba43bc40a50e98`. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.


M14-B3 assertion correction (2026-12-22): the importer intentionally preserves source-native values in `ProxyNode::option`; Mihomo's weak decoder acceptance is a validation/compatibility rule, not a request to rewrite the archived source YAML. Therefore explicit null remains present as JSON null in the option archive, and integer `1` remains JSON number `1` rather than being rewritten to boolean true. Corrected the three assertions accordingly: dialer-proxy null, UDP integer 1, and ShadowsocksR UDP null. This preserves the distinction between source representation and Mihomo's decoded runtime value. Commit: `3782fcdd07bfefcf15004f66a875b64bfdc677d8`. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.

M14-B4 routing-mark decoder parity (2026-12-22): Mihomo v1.19.34 declares routing-mark as Go int and uses WeaklyTypedInput. The importer now admits signed/unsigned integer scalars, floating-point scalars (integer conversion semantics), and base-0 integer strings, including negative values and values beyond uint32; malformed and non-scalar values remain rejected. The source scalar is preserved unchanged in the option archive. Regression coverage was added and stale uint32/negative rejection expectations removed. Commits: f407e28b, 0cbc30d8, 40530650, 15bd5855, d9376f93. Maintainer verification pending; no kernel or platform routing-mark behavior is claimed. The current parser intentionally does not implement Go's base-0 underscore separators; a quoted `1_000` remains rejected and is covered as a strict-importer divergence.

M14-B5 UDP source-field audit (2026-12-22): the accepted outbound structs were compared with their v1.19.34 Base constructors. UDP is copied from the option for VLESS, VMess, Trojan, SS, SSR, WireGuard, Snell, Mieru, TrustTunnel, MASQUE, AnyTLS and SOCKS5. OpenVPN declares UDP but its constructor always sets Base UDP true. Hysteria, Hysteria2, TUIC, ShadowQUIC and Sudoku hardcode UDP true without a YAML UDP field; SSH hardcodes false without a field; HTTP has no field and defaults false. The importer rejects UDP on field-less outbounds as a stricter protocol allowlist; the pinned native structure decoder ignores unknown keys unless a struct declares a remain field. The HTTP regression covers this importer-specific boundary, not a native decoder error. Commits: 7bf4b3f6, 4a4accad. Maintainer verification pending.

M14-B6 endpoint/name audit (2026-12-22): server and optional proxy name are required to be canonical YAML strings; non-string name values now cause the entry to be skipped rather than silently disappearing. Port admission remains intentionally stricter than Mihomo's weak Go uint16 decoder: positive decimal integers, decimal strings and integral floats in 1..=65535 are accepted; negative, zero, fractional, bool, overflow and base-prefixed strings are rejected. Existing endpoint port tests plus new name/server type regressions cover this policy. OpenVPN omitted port defaults to 1194; Mieru's port-range uses its first port; WireGuard uses its dedicated endpoint parser. Commits: ff4b0c75, cb030e9b, 7827a42c, 5e2c4eda. Maintainer verification pending.

M14-B7 common string fields: the importer retains a deliberate strictness boundary for `interface-name` and `dialer-proxy`. Mihomo weakly converts numeric scalars to strings, and an empty dialer-proxy would select direct dialing; importer admission instead requires non-empty control-free strings (null is still accepted and archived source-native). Added numeric/float rejection regressions. Commit: 7289fe0f. Maintainer verification pending. Numeric IP-version scalars are rejected rather than relying on Mihomo's unknown-text fallback to dual-stack; only the five explicit values (case-insensitive) are admitted.

M14-B8 key normalization: the shared BasicOption/UDP validators now follow Mihomo's case-insensitive key matching and underscore-to-hyphen replacer for `tfo`, `mptcp`, `interface-name`, `routing-mark`, `ip-version`, `dialer-proxy` and `udp`. Duplicate spellings that collide after normalization are rejected instead of depending on Go map iteration order. Source-native keys/values remain archived. Cross-field alias and collision regressions added. Commits: c64f105b, 7c66d509. Maintainer verification pending.

M14-B9 inheritance inventory: source review of the exact v1.19.34 option structs confirms every outbound currently accepted by this importer embeds BasicOption: VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, WireGuard, Snell, SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku, OpenVPN, Hysteria, Hysteria2, TUIC, AnyTLS, SOCKS5 and HTTP. DialerForAPI, TunnelForAPI and ProviderName remain internal-only fields excluded by the `proxy:"-"` tags; no YAML provider-name override is admitted. Shared validation is centralized in normalized_options, which runs for every accepted node. The importer archives the named dialer-proxy reference but does not resolve group/proxy graphs or create a dialer. This inventory closes the source-struct inheritance question; it does not certify native runtime activation. Source pin: Mihomo v1.19.34 adapter/outbound/*.go and adapter/parser.go.

M14-B4 test-fixture correction: the first authored regression fixture had over-escaped Rust newline/quoted-scalar literals; corrected the source literals so YAML receives actual line breaks and quoted base-0 integer strings. Test-only commit: 5cab10ec3f0eb6d27df3cbb269cc7cf8de1bf498. Maintainer verification pending.

M14 maintainer verification update (2026-12-22): maintainer reports the Mihomo test suite (128 tests) and full workspace test suites passed, including the package/integration suites shown in the run. Workspace Clippy then found one `collapsible_if` lint in the shared normalized-key lookup; fixed on main in 476aef047c9863620720ca91126fdcffabcff359. Re-run formatting and warning-denied workspace Clippy after pulling this fix; M14 was subsequently closed after the maintainer reran the full check set successfully; see the M14 acceptance update below.


## Mihomo M15–M17 combined campaign — 2026-12-22

The maintainer requested M15, M16 and M17 together. M15 cross-protocol TLS/transport consistency, M16 exact outbound registry disposition, and M17 native differential validation are being handled as one campaign in that order. The pinned v1.19.34 registry audit found and corrected three importer-only type aliases (`shadowsocks`, `hy2`, `socks`) that the upstream parser does not register; the test suite now covers those and registered-but-non-standalone outbounds. See [the coverage plan](IMPORTER_COVERAGE_PLAN.md), [the registry matrix](IMPORTER_COVERAGE_MATRIX.md), and [the native validation procedure](MIHOMO_NATIVE_VALIDATION.md).

**Verification status:** the new changes are on GitHub main but have not yet been pulled and tested by the maintainer. Native M17 positive/negative config-test results are pending. Mihomo phase closure remains blocked on the focused tests, formatting, workspace all-target/all-feature tests, warning-denied Clippy, and exact v1.19.34 native validator results.


**M14 acceptance update (2026-12-22):** maintainer reports formatting, focused Mihomo tests, full workspace all-target/all-feature tests, and warning-denied workspace Clippy all passed after the final Clippy correction. M14 is complete. M15–M17 remain in progress; M15/M16 local verification and M17 exact-binary native validation are not recorded as complete.

## sing-box nested DNS/schema compiler correction — 2026-12-23

A compile-feedback correction was committed to GitHub main (`8c5caa653d065472901ba1a1bb0f3f5024b2044b`). It fixes the invalid DNS port/list predicate expression, the 1.14/1.15 route-match allowlist array-length mismatch by using a shared slice type, parent-module visibility for `valid_singbox_route_options`, the `singbox_go_duration_is_nonzero` argument type, and the missing comma in the REALITY short-ID match. This does not close the active DNS schema batch or establish test success. Maintainer formatting, isolated 1.14 and 1.15 tests, both-version/all-feature workspace tests, and warning-denied Clippy are pending.


Sing-box SB-2 compiler follow-up (2026-12-23): fixed an ambiguous `HashSet<String>::contains` type in TUN route-address-set reference validation by passing the iterator's `&str` value directly (`*tag`) instead of the ambiguous `tag.as_ref()`. Commit: `ea3b5d45edf1e6e630262988fcf0b1161f2540d0`. This is a compile-feedback correction only; maintainer verification remains pending and SB-2 is not yet closed.


Sing-box SB-2 maintainer test-feedback repair (2026-12-23): restored the missing protocol-specific inbound validators and explicit dispatch for Naive, VLESS, AnyTLS, ShadowTLS, Hysteria, Hysteria2 and TUIC; unknown/unhandled inbound types now fail closed. Restored the 1.14 string-only versus 1.15 string-or-tag-object detour distinction. Code commit: 7b2a914b465829632df33c4f9591750c78397791. UUID parsing was also changed to fixed-size as_chunks::<2>() to satisfy Clippy's chunks_exact_to_as_chunks lint (commit 72128b96e59eca92c3e5da5a314da0505ec9344e). The direct-inbound expanded fixture still needs diagnosis and all focused/workspace checks remain pending; SB-2 remains open.

**SB-2 maintainer feedback correction (2026-12-23):** The latest feature-matrix run identified VMess/Trojan/VLESS/Tailcat test and validation issues plus a direct-inbound profile-reference fixture omission. The validators now require non-empty VMess and Trojan user arrays where the protocol documentation requires them, normalize UUIDs when checking VMess duplicates, and allow repeated Trojan passwords as supported by the upstream user model. Synthetic VLESS IDs are now distinct, the Tailcat key fixture is valid 32-byte Base64, and the direct inbound's netns fixture now has a matching root network_namespaces entry. Clippy completed successfully in the maintainer's reported run, but Rust test verification remains pending; SB-2 is still open.

**SB-2 follow-up fixture corrections (2026-12-23):** Fixed the remaining three reported failures: VMess positive users now have distinct UUIDs while duplicate-normalization cases remain negative tests; the Tailcat positive fixture declares a non-zero DERP region; and shared 1.14/1.15 basic-inbound tests no longer inject a 1.15-only `network_namespaces` root option or use a beta-only namespace reference. Dedicated 1.15 namespace-reference coverage remains. Maintainer verification is still pending.


## sing-box SB-3.3 secondary outbound schemas — 2026-12-23

Implemented and source/diff-audited strict schemas for Snell, SSH, SOCKS, HTTP, ShadowTLS, AnyTLS and Naive on stable v1.14.11 and prerelease v1.15.0-beta.5. Protocol-specific validation is now invoked both for standalone outbound parsing and for profile-level outbounds; the latter also applies the existing VLESS/VMess/Trojan/Shadowsocks validators, so a malformed entry cannot bypass schema checks by appearing only inside a profile.

The audit compared both pinned tags' registry, option structs, constructors and relevant helpers. Snell v4/v6 discriminators and field separation, PSK and user-key bounds, SSH's default port 22 and listable key/algorithm options, SOCKS version/network/UoT, HTTP v1/v2/v3 and receive-window transport options, ShadowTLS TLS/ECH/version rules, AnyTLS TLS/TFO/timer/metadata options, and Naive's TLS restrictions/QUIC/receive-window/HTTP-header behavior are covered. Beta-only HTTP transport and Naive connection receive-window/rotation fields remain rejected by stable 1.14.11.

Naive is registered in both tags through either the real with_naive_outbound implementation or the !with_naive_outbound error stub. The importer validates the source schema regardless of build tag; it does not claim that a specific sing-box binary contains Naive runtime support. Constructor options that would otherwise be silently ignored (SSH private-key source conflicts, ShadowTLS v1 TLS-version overrides, Naive multi-value headers and duplicate certificate/ECH config sources) are rejected.

Synthetic positive/negative tests cover each protocol, stable/beta boundaries, parser and profile-level enforcement, and constructor constraints. Static review found no duplicate top-level functions and confirmed validator wiring and optional value types. Implementation commits: 201edc8, 55747c4, b8030cb, 0eea41a, b762c8e, fd0f97e, ec8a917, 3263af8, 6aa1a10 and b031241. Maintainer Rust verification remains pending: no formatting, Rust tests, workspace tests or Clippy were run by the implementer. SB-3.4 (Hysteria/Hysteria2/TUIC) is next; SB-3 remains open.


### SB-3 maintainer verification follow-up — 2026-12-24

The latest maintainer run reduced the focused structured importer failures to seven assertions and exposed a dead-code warning after strict outbound-schema checks were separated from the production profile-reference path. Commit `21ace60` marks the strict combined validator as test-only (so production Clippy does not report it), tightens the SSH scalar-key/path conflict, and validates cache-file RDRC durations with the sing-box day suffix (`d`) while retaining ordinary Go duration parsing elsewhere. This is a partial correction only: the direct-detour negative fixture, QUIC/Realm validation, profile archival behavior, Snell parsing, and WireGuard endpoint acceptance still require targeted diagnosis and maintainer reruns. SB-3 remains open; no Rust tests or Clippy were run by the implementer.


Additional SB-3 corrections on 2026-12-24: `0ffa317` enforces the minimum 12-character Snell v6 PSK expected by the pinned constructor; `bb140c3` fixes the beta Naive rotation-interval fixture to include required TLS; `c8f900d` rejects a direct outbound detouring through a block sink; and `919d2d2` archives root `outbounds` so profile-only Hysteria2 Realm and port-hopping entries are not lost, while replacing all-zero WireGuard test keys with nonzero 32-byte fixtures. The earlier `21ace60` correction also handles the day suffix for experimental cache RDRC timeouts and removes the production dead-code warning. These changes are source-reviewed but not yet maintainer-verified; remaining QUIC/Realm assertions must be checked on the next local run.


### SB-3 maintainer follow-up — 2026-12-24

The latest maintainer run reported 140/145 tests passing and Clippy clean. Commits e923e74 and f8ea1ac correct the remaining fixtures and import accounting: WireGuard endpoint peer allowed_ips is required and nonempty; an ambiguous unbracketed IPv6-with-port string was replaced by an unambiguously malformed bracketed STUN address; SSH private-key and private-key-path preservation are tested as separate valid configurations; and archived root outbounds no longer inflate rejected_entries when their entries were successfully imported. Static audit found no duplicate top-level functions. These changes are not yet maintainer-verified; SB-3 remains open.


**2026-12-24 SB-3 second maintainer correction pass:** The next maintainer run found beta WireGuard tagged peers rejected because the shared peer validator still required legacy `allowed_ips`; this is now version-aware, with stable 1.14 retaining required nonempty `allowed_ips` and beta 1.15 permitting the tag-based no-AllowedIPs mode. The invalid Hysteria2 STUN fixture used a bare hostname, which is valid by upstream behavior; it now uses a malformed explicit port. The legacy `StructuredJsonImporter` also counted archived root `outbounds` as a skipped section, unlike the versioned importer; the facade now excludes that archive from rejected-entry accounting. The non-mappable outbound test now supplies valid selector/URL-test/Tor fixtures so it tests unsupported-node disposition rather than malformed-profile rejection. Commits: 60bed6e, c1a6d93, 7ccd7bf. Static review only; maintainer reruns are pending.

**2026-12-24 SB-3 Hysteria2 fixture correction:** Commit `5333234` replaces the invalid-case fixture that used a disabled Realm port-mapping object with a valid `10s` timeout. Upstream documents `10s` as the default timeout and permits the mapping object; the negative fixture now uses `not-a-duration` so it tests duration validation rather than rejecting a valid configuration. This is a test-only correction, source-reviewed but not yet maintainer-verified. SB-3 remains open pending focused and full local reruns.

**2026-12-24 SB-3 follow-up:** Commit `e5a131a` removes WireGuard `on_demand` from the unconditional malformed-endpoint fixtures and adds explicit versioned assertions: stable 1.14 rejects it, while 1.15 beta accepts it, matching the pinned endpoint schema. Commit `e9e3485` supplies valid server public/disco keys and a nonzero DERP region in the Tailcat outbound skip fixture; beta profile validation checks those required fields even when the outbound is intentionally not flattened. The selector/urltest fixture now supplies an explicit default and explicit interval/idle timeout so its skip-disposition assertions exercise valid group schemas. Source-reviewed only; maintainer formatting, focused 1.14/1.15 tests, all-features tests and warning-denied Clippy remain pending. SB-3 is not verified.

**SB-4 maintainer verification — CLOSED (2026-12-24):** the maintainer confirms the complete check set passed after commit `b25d5b13723f94ee329619bce29cdc04655f741c`: `cargo fmt --all -- --check`, `cargo test -p proxy-import-structured --all-features -q`, `cargo test --workspace --all-targets --all-features -q`, and `cargo clippy --workspace --all-targets --all-features -- -D warnings`. SB-4.1 through SB-4.6 are maintainer-verified on stable sing-box v1.14.11 and prerelease v1.15.0-beta.5. The phase covers the exact endpoint registry/envelope, existing endpoint differential, IKEv2, SSTP and MASQUE client/server schemas, and cross-endpoint dependency/reference graph. Endpoint records remain archived profile data and are not activated or flattened into standalone nodes. Native exact-binary sing-box validation remains a separate SB-7 requirement.

## sing-box SB-5 progress checkpoint — SB-5.1 through SB-5.7 implemented; SB-5.1–SB-5.4 maintainer-verified (2026-12-24)

SB-5 remains divided into seven sub-phases. SB-5.1 through SB-5.4 are implemented, source/diff-audited and maintainer-verified: the maintainer confirms the stable v1.14, beta5 v1.15, all-features, workspace, formatting and warning-denied Clippy checks all pass. SB-5.5 shared HTTP-client registry/reference closure, SB-5.6 root certificate/NTP/network-namespace differential closure and SB-5.7 final cross-section reference closure are implemented and source/diff-audited; maintainer verification of these final three sub-phases is pending.

**SB-5.1 registry differential (maintainer-verified):** both pinned service registries admit API, Resolved, SSM API, Hysteria Realm, DERP, OOM-killer, USB/IP server and USB/IP client. Removed CCM/OCM stubs remain rejected. Both certificate-provider registries admit ACME, Tailscale and Cloudflare Origin CA. QUIC, Tailscale/DERP, USB/IP and ACME have build-tag stub implementations that preserve typed registration; Resolved also has a platform-specific stub. OOM-killer and Origin CA do not depend on those optional feature stubs.

**SB-5.2 service schemas (maintainer-verified):** the previous type/tag-only checks have been replaced with strict service-specific validation for API, Resolved, SSM API, Hysteria Realm, DERP, OOM-killer and USB/IP client/server. This includes nested dashboard/TLS/HTTP2 options, listener and dialer fields, required SSM server mappings and Hysteria users, DERP TLS/config path and STUN forms, OOM memory/interval constraints, USB/IP provider variants and device matches. DERP verify_client_inbound and verify_client_key are beta-only. SSM API inbound reference resolution is closed in SB-5.7.

**SB-5.3 ACME (maintainer-verified):** provider selection, ZeroSSL account/email constraints, key types, DNS-01 provider variants (AliDNS, Cloudflare and acme-dns), challenge field types, durations and nested HTTP-client options are validated. No challenge, request, certificate issuance or filesystem operation occurs.

**SB-5.4 Tailscale and Origin CA (maintainer-verified):** Tailscale endpoint presence and inline-versus-registry option shape are validated. Cloudflare Origin CA validates domain normalization, IP/wildcard constraints, exclusive nonempty API-token versus Origin-CA-key credentials, request type, validity and nested HTTP-client options. No provider API call, certificate issuance or host-file access occurs.

Positive registry/provider fixtures are exercised on both schema tracks when both feature tracks are enabled; negative fixtures cover unknown/removed types, malformed options and beta-only DERP fields. Exact upstream anchors include both pinned include/registry.go files, their real/stub registration files, option structs/custom decoders, and ACME, Origin CA, DERP, OOM-killer, SSM API, Hysteria Realm and Tailscale constructors.

**SB-5.5 shared HTTP clients:** strict top-level registry definitions require unique nonempty tags. HTTP version 1/2/3 variants, Go/Apple engine constraints, HTTP/1 and HTTP/2 field restrictions, HTTP/3 QUIC fields plus inherited shared HTTP2 tuning fields, headers, TLS, dialer fields, memory windows and beta-only connection rotation are checked. A final audit corrected HTTP/3 to accept the shared HTTP2 fields inherited by upstream QUICOptions and added stable/beta positive and negative regression fixtures. Shared tag references are resolved for route defaults, remote rule sets, ACME/Origin CA, TLS certificate providers, Tailcat/Hysteria2 Realm, API dashboard and DERP verification URL object forms. Inline HTTP-client objects also validate their detour, netns and domain-resolver references; HTTPClientOptions shared references use string tags; ignored tag properties in inline objects are rejected, while DERP's distinct HTTPClient form permits tag-only URL objects and rejects mixed tag-plus-inline options. The redundant second top-level registry-validation pass was removed.

**SB-5.6 root certificate/NTP/network namespaces:** both pinned option sources were re-audited. Certificate store enums and listable certificate, path and directory fields are strict; NTP validates required server, port, interval, write_to_system and dialer options; default/unshare namespace variants enforce their distinct path/pid_file fields. Namespace references are checked from NTP, HTTP clients, services and DERP mesh dialers. NTP and HTTP-client detour/domain-resolver references are resolved. No file is read, system time is changed or namespace is created.

**SB-5.7 cross-section closure:** service listener and DERP STUN detours resolve to inbound tags; USB/IP client service detours resolve to outbound/endpoint tags; DNS and NTP/HTTP-client dialer references resolve to their declared targets; DNS resolver cycles are rejected; DERP mesh detours resolve to outbound/endpoint tags; SSM API server mappings must point to a managed Shadowsocks inbound or a Shadowsocks inbound with users, not an ordinary or unrelated inbound. USB/IP client service dialers are treated as outbound dialers rather than listener detours. Inline HTTP-client references are closed across provider, service, TLS, Tailcat, Hysteria2 Realm and remote-rule-set consumers. API dashboard and DERP verification HTTP-client tags are resolved, alongside existing provider, route, remote-rule-set, endpoint and Tailcat/Realm references. Positive/negative fixtures were added for missing and wrong-type targets. Source/diff audit completed; full maintainer verification of SB-5.5–SB-5.7 is pending.

The final source/diff pass additionally checked DERP single/listable string and object forms, numeric/object STUN forms, Hysteria Realm HTTP/2 settings, OOM-killer default interval bounds, and all three ACME DNS-01 provider variants. Latest service/provider implementation and fixture work is committed through 135784a5dd8ed3958e94249469c7187aa5f7136a. Pinned tracks remain stable sing-box v1.14.11 and prerelease v1.15.0-beta.5. SB-5.1–SB-5.4 are **not maintainer-verified** until the maintainer reports the focused stable/beta tests, formatting, full workspace tests and warning-denied Clippy passed. Native exact-binary acceptance remains SB-7.



**Sing-box SB-5 verification follow-up (2026-12-24):** after the maintainer reported three failing fixtures and one Clippy error, corrected the HTTP/3 negative fixtures to reject malformed numeric types (not valid HTTP/2 options embedded in QUIC), added the required managed Shadowsocks inbound referenced by the SSM API service fixture, and refactored HTTP-client reference arguments into a context struct. Commits: `6386880`, `6ef220e`, `b8aebbc`. Awaiting maintainer rerun; SB-5.5–SB-5.7 remain pending final local verification.


## sing-box SB-6 progress — route, rule-set, references and experimental sections (2026-12-24)

**SB-6.1–SB-6.4:** the maintainer reported the stable-only, prerelease-only, combined-version, all-feature, workspace, formatting and warning-denied Clippy checks passed. These four sub-phases are maintainer-verified against stable v1.14.11 and prerelease v1.15.0-beta.5. The source/diff pass covered route root, rule/action unions, match semantics, stable/beta reference shapes and the TLS spoof method dependency. The beta OutboundReference decoder retains string-tag compatibility and additionally accepts object forms; the importer tests both forms on beta and rejects object forms on stable. Native exact-binary checks are not implied by the Rust test result.

**SB-6.5/SB-6.6:** maintainer-verified on 2026-12-25 after stable v1.14, beta v1.15, combined-feature, all-feature, workspace, formatting and warning-denied Clippy checks passed. Rule-set coverage includes inline/local/remote variants, headless default/logical rules, stable/beta CIDR forms, source/binary format inference, escaped URL paths, dotfiles, inline single-tag enforcement, local/remote multi-tag {tag} placeholder requirements, remote HTTP-client references, exact MemoryBytes units, badoption.Duration day units and detour conflicts. HTTP-client coverage includes versions 0–3, HTTP/2 and HTTP/3 fields, Apple-engine constructor constraints, zero-value IsEmpty semantics and stable/beta detour references. The reference graph closes route/action, DNS, inbound, endpoint, rule-set, preferred-route, HTTP-client and experimental Clash API detour references, including nested logical rules; DNS and inbound Reality custom-duration fields are included.

**SB-6.7 (maintainer-verified 2026-12-25):** experimental cache-file, Clash API, V2Ray API and debug schemas are implemented and source/diff-audited on both pinned tracks. Coverage includes beta-only cache buffer_size/flush_interval, exact MemoryBytes units, badoption.Duration day units, nullable pointers, deprecated Clash API cache fields and V2Ray stats arrays. `debug.oom_killer` is a nullable pointer in the JSON options struct, but the tagged runtime constructor rejects every non-null value (including `false`); only absent/null is accepted. The validator and fixtures match both pinned constructors, and the final positive archive fixture omits the invalid non-null value while a negative fixture asserts rejection. Clash API download detour references are version-aware. Route and experimental profile sections remain archived verbatim and inactive.

The v1.15.0-beta.6 overlay was checked across route/rule-set/experimental options, HTTPClient/Dialer/DomainResolve/TLS/OutboundReference options and their runtime constructors; those files and the pinned sing common dependency are identical to beta.5. The only relevant runtime-file difference is Clash API WebSocket-origin middleware, outside importer schema/activation scope. Beta.5 remains the explicit phase pin.

SB-6.1 through SB-6.8 are implemented, source/diff-audited and maintainer-verified on 2026-12-25 against stable sing-box v1.14.11 and prerelease v1.15.0-beta.5. The maintainer confirmed the stable-only, beta-only, combined-feature, all-feature, workspace all-targets/all-features, formatting and warning-denied Clippy checks passed after the final SB-6.7 archive-fixture correction. SB-6.8 closure confirms route and experimental profile sections are retained verbatim with explicit skipped reasons and remain inactive; no routing, DNS, rule-set fetch/file access, cache I/O, API listener or runtime debug behavior is activated by import. Native exact-binary checks remain separate in SING_BOX_NATIVE_VALIDATION.md. Go RE2 compilation, exact-binary route-action constructor behavior and local/remote rule-set file parsing remain native-only in SING_BOX_NATIVE_VALIDATION.md.


### SB-6.5/SB-6.6 maintainer test feedback correction (2026-12-25)

The first maintainer feature-matrix run exposed six failures. The follow-up source review against sing-box `v1.14.11` and `v1.15.0-beta.5` separated validator defects from incorrect regression expectations: nullable pointer route defaults are accepted; `DebugOptions.oom_killer` is a nullable boolean; Apple HTTP client version 2 is supported; multi-tag remote RuleSets need `{tag}` in `initial_path` only when `initial_path` is non-empty; and `connect_timeout` uses sing-box `badoption.Duration` (day units are valid), unlike Go `time.Duration` fields such as URL-test intervals. The positive experimental fixture also incorrectly enabled deprecated Clash API `store_selected`, which sing-box rejects at startup.

Corrections are committed in `eb62defbac59367e26388281b347da3aa0c6da4b` and `7e42762389553401dbae85ce4293f5309eabbe25`. SB-6.5/SB-6.6 remain implemented/source-audited but **maintainer verification is pending** until the stable, beta, combined-feature, workspace, formatting and warning-denied Clippy checks are rerun successfully.


### SB-6.5/SB-6.6 follow-up nullable-field correction (2026-12-25)

A second maintainer run isolated three remaining failures. Upstream `v1.14.11` and `v1.15.0-beta.5` both declare `DebugOptions.PanicOnFault` and `OOMKiller` as `*bool`, and `RuleSet.RemoteOptions.InitialPath` as a string that accepts JSON null through Go unmarshalling. The validator now accepts null for the two nullable debug booleans and nullable `initial_path`. The experimental archive fixture also now declares the `direct` outbound referenced by its `external_ui_download_detour`; reference closure correctly rejects a dangling detour. Commits: `f7062c8dd741ac5812cd63c828e7cd4e11dd83ce`, `77200177de6ef8cbf1248f5481efe43ec51f9d0d`. SB-6.5/SB-6.6 verification remains pending another maintainer test run.

### SB-6.5/SB-6.6 follow-up HTTP-client version gate (2026-12-25)

The next maintainer feature-matrix run isolated one remaining RuleSet regression: HTTP-client `version: 3` (HTTP/3/QUIC) was accepted by the stable v1.14 validator. The version gate now rejects version 3 on v1.14 while retaining it for the v1.15 beta schema. This matches the pinned schema boundary; v1.15 release notes identify the HTTP/3 client additions. Code commits: `3c62d414a40254f3ae6cb852f6cdfaa33375f03d`, `95720e2f2e8570634de88323b26de46a9ba241c9`. Focused stable/beta/combined/all-feature tests remain pending maintainer rerun; SB-6.5/SB-6.6 are not yet verified.

### SB-6.5/SB-6.6 follow-up HTTP-client schema correction (2026-12-25)

The maintainer's next matrix run showed the previous version-3 gate was incorrect. Rechecking the pinned upstream option/http.go files confirms HTTP client versions 0–3, including HTTP/3, exist in both sing-box v1.14.11 and v1.15.0-beta.5; HTTP/3 embeds the HTTP/2 option fields through QUICOptions. The gate was removed. The related RuleSet fixtures were corrected: badoption.Duration accepts day units for HTTP2/HTTP3 idle and keep-alive durations on both tracks; connection_rotation_interval is beta-only, so the zero-value Apple case is tested on beta rather than stable. Beta Apple rotation accepts zero and rejects nonzero. Upstream references: [v1.14.11 option/http.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/http.go) and [v1.15.0-beta.5 option/http.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/http.go). Regression correction commit: 5dbd162bf2d230678f48864a6de1483d3ac87940. Stable, beta, combined, all-feature, workspace, formatting and Clippy verification remain pending.


### SB-6.5/SB-6.6 maintainer verification and SB-6.7 constructor correction (2026-12-25)

The maintainer confirmed all SB-6.5/SB-6.6 checks passed: stable v1.14, beta v1.15, combined features, all features, workspace, formatting and warning-denied Clippy. SB-6.5 and SB-6.6 are maintainer-verified. The SB-6.7 source audit found a constructor-level nuance missed by the earlier fixture: both pinned sing-box tags declare `DebugOptions.OOMKiller` as `*bool`, but `checkDebugOptions` rejects any non-nil pointer, even when the JSON value is `false`. The validator now accepts only absent or explicit `null` and rejects both boolean values on both tracks. Exact sources: [v1.14.11 debug.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/debug.go), [v1.15.0-beta.5 debug.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/debug.go). Fix commit: `6bda5af1e116873a42c9dfc8cff75be96077d4fa`. SB-6.7 maintainer verification remains pending.


### SB-6.7 experimental archive fixture correction (2026-12-25)

The maintainer's feature-matrix run passed the focused stable/beta validator tests but exposed one archive integration fixture that still supplied `debug.oom_killer: false`. This correctly fails the newly aligned constructor validator because the option must be absent or null. Removed the invalid field from the positive archive fixture and added it to the malformed-import cases, preserving direct coverage of rejection through the full import/archive path. Code commit: `183de5e45f69536cbce3a501754d3f15f940feaf`. SB-6.7 verification remains pending the maintainer rerun.


### SB-6.7/SB-6.8 maintainer verification — CLOSED (2026-12-25)

The maintainer confirmed all SB-6.7 corrections pass the complete stable/beta/combined/all-feature and workspace test matrix, formatting and warning-denied Clippy. The final closure audit found the existing route-only and experimental archive tests assert original profile values, empty node output and the explicit non-activation skipped reasons. The full phase SB-6.1–SB-6.8 is now closed for Rust schema/profile validation. This does not close SB-7 native exact-binary checks.


## Xray v26.11.9 XR-0 reconciliation — 2026-12-25

XR-0 is complete as the historical inventory phase. The original source pin and baseline are in [XRAY_COVERAGE_BASELINE.md](XRAY_COVERAGE_BASELINE.md); the current scoped source-to-parser result is [XRAY_COVERAGE_AUDIT.md](XRAY_COVERAGE_AUDIT.md), pinned to XTLS/Xray-core v26.11.9 commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

Corrections to earlier Xray status prose:
- Hysteria v2 and MASQUE client outbound parser paths are already implemented; older matrix text calling them missing is historical/stale.
- `streamSettings.sockopt` is retained under `xraySockopt` and receives typed/range/enum validation through `valid_xray_sockopt`; it is not merely opaque at the importer boundary. It is still not authorization for runtime application.
- Current stream-method normalization rejects removed `http`/`h2` values; the parser does not provide a current legacy HTTP/H2 transport branch.
- **Superseded by XR-2/XR-5/XR-6:** the current parser implements SplitHTTP/XHTTP, MASQUE and XDrive transport aliases/settings, nested downloadSettings, socket/mux validation and outbound `dialerProxy` graph checks. It still does not project every special-purpose outbound or archive/execute the full Xray profile; see [XRAY_COVERAGE_AUDIT.md](XRAY_COVERAGE_AUDIT.md).
- XR-0 identified a shared protocol-mapper alias leak for `hysteria2`/`hy2`; XR-1 closes it by applying the Xray-specific outbound allowlist, which also rejects `socks5`.

The current Xray parser is intentionally a constrained single-node projection: one endpoint and at most one user; strict root/settings allowlists; WireGuard and special-purpose outbounds are not flattened. TLS/REALITY and FinalMask have substantial schema coverage but retain documented semantic/native gaps. No Cargo commands or native Xray binary validation were run during XR-0; prior Rust verification statements remain maintainer-reported historical evidence, not XR-0 execution.


## Xray XR-1 outbound schema checkpoint — 2026-12-25

The current Xray outbound parser now uses a pinned-registry allowlist rather than accepting every protocol recognized by the shared mapper. It rejects the non-native aliases `hysteria2`, `hy2`, and `socks5`; special-purpose/non-node registry entries and WireGuard remain non-node/rejected.

The first protocol-specific schema pass now has separate flattened and nested field allowlists for VLESS, VMess, Trojan, Shadowsocks, SOCKS and HTTP; validates source integer widths for `level`; enforces Xray's one-server cardinality and protocol-specific user cardinality; checks nested user types; and retains HTTP outbound headers, VMess experiments, email and level metadata. VLESS now requires supported encryption and only accepts the tagged builder's Flow values. Legacy `mux` validates JSON field types and signed-int16 concurrency widths and is retained as `xrayLegacyMux`; the exact tagged outbound builder does call `MuxConfig.Build()`. Full enum/default parity and XDrive mux prerequisites are assigned to XR-6.

Regression tests were added/updated in `xray.rs` and `lib.rs`. This earlier XR-1 checkpoint is superseded: the maintainer subsequently reported all focused Xray-only/all-feature tests, embedded NapsternetV tests, workspace tests, formatting and warning-denied Clippy passed; XR-1 is closed.


XR-1 follow-up: VMess `alterId` is a legacy V2RayN compatibility field, not part of Xray v26.11.9's `VMessAccount`; it is now retained only as `xrayLegacyAlterId`, not generic `aid`. VLESS Encryption is required and constrained to the tagged `none`/ML-KEM forms; Flow is limited to the two tagged accepted values. VLESS `seed`, `reverse`, `testpre`, and `testseed` are validated and retained under source-specific `xrayVless*` keys; runtime support is not implied.

XR-1 VLESS advanced fields: flattened `seed`, `reverse`, `testpre`, and `testseed` now receive type/schema checks and are retained as source-specific `xrayVless*` options. The reverse sniffing subobject is checked against its tagged fields. This is preservation only; runtime/adapter support is not implied.

XR-1.5 audit note: Xray outbound `tag` is type-checked as a string; VLESS Reverse sniffing `destOverride` values are checked against the tagged supported protocol names; legacy VMess `alterId` is preserved source-specifically in flattened and nested user forms. Cardinality regressions now cover multiple VLESS endpoints/users and SOCKS servers/users. Maintainer-local test/fmt/Clippy verification subsequently passed, closing XR-1.

VMess `experiments` is retained under the source-specific `xrayVmessExperiments` option key; it is not emitted as a generic VMess runtime option.

Xray-only feature-build follow-up: Sing-box-specific test cases are now gated behind `sing-box-core` (and an independent Xray config-array test remains active under `xray`). A missing dedicated Hysteria v2 branch from the XR-1 rewrite was restored with optional auth. Legacy outbound mux remains preserved under `xrayLegacyMux`; structured and embedded NapsternetV assertions now check that source-specific key. The `url` dependency is optional and enabled by `sing-box-core` and `xray`; it is used for Sing-box parsing and Xray FinalMask resolver/Realm URL parsing. The optional `idna` dependency is enabled by `xray` for XDNS domain validation. The maintainer subsequently reported the focused Xray-only/all-feature tests, embedded NapsternetV tests, workspace tests, formatting and warning-denied Clippy passed; XR-1 is closed.


**Xray XR-1 closure (2026-12-25):** the maintainer reports that the Xray-only feature tests, all-features structured tests, embedded NapsternetV tests, workspace all-target/all-feature tests, formatting and warning-denied Clippy passed after the XR-1 regression corrections. XR-1 is complete. XR-2 is active; its first increment recognizes case-insensitive transport aliases, the `splithttpSettings` alias, selected transport settings objects, MASQUE/XDrive transport pairings, TLS requirements for Hysteria/MASQUE, REALITY method limits, and XDrive's VLESS encryption/Flow/TestPre constraints. That XR-2 increment is committed but awaits maintainer-local verification. Deep MASQUE/XDrive nested settings remain XR-5; mux defaults/enums and XDrive mux prerequisites remain XR-6. Native Xray validation remains XR-7.


**Xray XR-2 checkpoint (2026-12-25):** The transport registry is pinned to Xray-core v26.11.9 `infra/conf/transport_internet.go`. Parser correction committed: `method` takes precedence over legacy `network` exactly as upstream assigns `c.Network = c.Method`; disagreeing values are not a parser error when the selected method and settings are otherwise valid. Added a regression fixture for `method: splithttp` overriding `network: ws`, plus a legacy-only network fixture. Commits: `65d01158`, `4551a6b4`. Maintainer-local tests/formatting/Clippy are pending. XR-2 remains open.

**Xray XR-2 removed-settings correction (2026-12-25):** removed the obsolete top-level `httpSettings` member from the accepted `streamSettings` allowlist. It had been admitted by the outer allowlist but was not parsed or preserved, allowing a silently ignored legacy field on transport branches that did not explicitly reject it. Added a regression fixture using VLESS/XDrive. Commit: `35c0778f`. Maintainer-local verification pending.

**Xray XR-2 maintainer feedback and regression fix (2026-12-25):** the maintainer ran Rust 1.100.1 checks on commit `7bd913bc` (Xray-only, all-features structured, workspace all-target/all-features tests, and warning-denied Clippy). Three Xray regressions failed in each structured test run (174 passed, 3 failed); other workspace suites and Clippy passed. Findings: (1) two stale negative fixtures (`network: ws, method: mkcp` with `kcpSettings`, and `network: tcp, method: websocket` with `wsSettings`) still expected rejection of disagreeing `network`/`method` even though XR-2's pinned-source precedence rule lets `method` override `network` (upstream `StreamConfig.Build` assigns `c.Network = c.Method`); (2) commit `98d98d3f` made `streamSettings` unconditionally required for MASQUE outbounds (`v.get("streamSettings")?`), rejecting valid MASQUE outbounds that omit it. Correction: `parse_xray` now passes optional `streamSettings` directly to `parse_xray_stream_settings`; the two stale fixtures now assert `method` override success while adding non-selected settings-object cases (`wsSettings` under mkcp, `tcpSettings` under websocket) that remain rejected. Agent-run verification on Rust 1.100.1 passed Xray-only tests (49), structured all-features tests (177), workspace all-target/all-feature tests, `cargo fmt --all -- --check` (which also formatted prior XR-2 lines), warning-denied workspace Clippy, and isolated `sing-box-1-14`/`sing-box-1-15` feature checks. Graphify was not run because `graphify-out/graph.json` and the `graphify` binary are absent. **Maintainer-local rerun on `abc0d952` subsequently reported all checks passed (2026-12-25): Xray-only tests, structured all-features tests, workspace all-target/all-feature tests, formatting check, and warning-denied Clippy. XR-2.1 and this increment are maintainer-verified; XR-2 remains open for XR-2.3–XR-2.5.** Native Xray validation remains XR-7.

**Xray XR-2.3 field-by-field transport audit (2026-12-25, commit `d44abc49`):** reconciled RAW/TCP, WebSocket, HTTPUpgrade, gRPC, and mKCP settings with v26.11.9 `transport_method.go` and `tcpHeaderLoader`. Fixes: case-insensitive `header.type` (`none`/`http`); removed non-source WebSocket `maxEarlyData`/`earlyDataHeaderName` (now rejected by strict source-key allowlist); upstream `?ed=` query extraction into `ed` option and cleaned `path` for WS and HTTPUpgrade; optional `wsSettings`/`httpupgradeSettings`/`grpcSettings` using upstream defaults; gRPC timeout/window generic options clamped like upstream while `xrayGrpcSettings` retains raw values. mKCP defaults and range checks verified unchanged. Agent-run Rust 1.100.1 checks passed (53 Xray-only, 181 structured all-features, full workspace tests, fmt check, warning-denied Clippy). XR-2 remains open for XR-2.4/XR-2.5 and maintainer-local verification. Native validation remains XR-7.

**Xray XR-2.4 transport envelope audit (2026-12-25, commit `ba886c6f`):** `masqueSettings`, `xdriveSettings`, and `xhttpSettings`/`splithttpSettings` are now optional like upstream nil-checked `StreamConfig` fields. Implemented `StreamConfig.Build` XDrive-over-h3 cross-field constraints: Google Drive service (including `"Google Drive"` alias) allows only `noise` UDP masks, and `brutal`/`force-brutal` QUIC congestion is rejected for any XDrive transport when ALPN is `["h3"]`. Added Hysteria cross-protocol/TLS/idle-timeout, MASQUE protocol/TLS binding, and XDrive envelope/h3 regressions. Agent-run Rust 1.100.1 checks passed (56 Xray-only, 184 structured all-features, full workspace tests, fmt check, warning-denied Clippy). Detailed MASQUE/XDrive nested schemas remain XR-5, mux prerequisites XR-6, native acceptance XR-7, and maintainer-local XR-2 verification is still pending.

**Xray XR-2.5 transport matrix and closure-readiness audit (2026-12-25, commit `f05f3dcb44bf77352d37d817a33909a4d2b8fc23`):** fixed XHTTP/xmux `Int32Range` fields to accept upstream integer and range-string forms (`"100-200"`, negative/reversed ranges, `""`) and reject non-source `{from,to}` objects; corrected `scMaxBufferedPosts`/`hKeepAlivePeriod` to unrestricted int64 types; enforced `xmux` `maxConnections` vs `maxConcurrency` mutual exclusion and object-or-null `extra`; accepted `security: ""` alongside `"none"` (case-insensitive). Added comprehensive transport alias, removed-method, method-precedence and security compatibility matrices. Retained documented strict-parser policies (unknown/unselected settings rejection, duplicate alias rejection, `hysteriaSettings.version: 2` requirement, listener-side `acceptProxyProtocol` boundary). Agent-run Rust 1.100.1 checks passed: Xray-only (59), structured all-features (187), workspace all-target/all-feature tests, `cargo fmt --all -- --check`, warning-denied Clippy, and isolated no-default/`sing-box-1-14`/`sing-box-1-15` builds. **Formal XR-2 closure is pending maintainer-local verification on `f05f3dcb44bf77352d37d817a33909a4d2b8fc23`**; deep XHTTP/MASQUE/XDrive nested schemas remain XR-5, XDrive mux prerequisites XR-6, and native validation XR-7.

**Xray XR-2 formal closure (2026-12-25, `f05f3dcb44bf77352d37d817a33909a4d2b8fc23`):** the maintainer ran the full local verification set on `f05f3dcb` (Xray-only tests, structured all-features tests, workspace all-target/all-feature tests, `cargo fmt --all -- --check`, and warning-denied Clippy) and reported `all passed`. XR-2.1 through XR-2.5 are complete and maintainer-verified; XR-2 is formally closed. XR-3 (TLS, REALITY and ECH) is now active. Retained strict-parser policies documented in XR-2.5 remain importer policy rather than upstream Go `json.Unmarshal` behavior. Native Xray validation remains XR-7.

**Xray XR-3.1 TLS schema, fingerprint, ALPN and certificate audit (2026-12-25, commit `dd900daae7c798f2d321e123709e919b0f7df8cb`):** aligned TLS fingerprint admission with the exact `GetFingerprint` registry and `init()` presets (accepting `random`/`randomized`/`randomizednoalpn` and lowercasing emitted `fp`), enforced `StringList` ALPN parsing and case-insensitive `fromMitm` multi-element rejection, and enforced `TLSCertConfig` `readFileOrString` certificate-source presence and strict `[]string` `certificate`/`key` types. Deduplicated stream `tlsSettings` checks into `valid_xray_tls_config` (also used by FinalMask XDNS/Realm `tlsConfig`). Kept `tlsSettings.show` as documented preserved-only legacy compatibility metadata. Agent-run Rust 1.100.1 checks passed (62 Xray-only, 190 all-features lib, workspace all-target/all-feature tests, fmt, warning-denied Clippy, isolated feature checks). XR-3 remains open for XR-3.2–XR-3.5 and maintainer closure verification.

**Xray XR-3.2 REALITY client field audit (2026-12-25, commit `bdf48b8459e0e4768d9d8eb34b173cf818d1d440`):** reconciled `REALITYConfig.Build` client branch. Omitted/empty `fingerprint` now defaults like upstream `GetFingerprint("")` (`HelloChrome_Auto`), `hellogolang` and `unsafe` are rejected alongside unknown fingerprints, and non-empty `fp` is lowercased. Client-used `show` (bool) and `masterKeyLog` (string) are accepted and preserved in `xrayRealitySettings` (no host file writes or debug output). Password/publicKey 32-byte unpadded base64url checks (now `\r`/`
` tolerant), shortId hex bounds, spiderX leading-slash, and 1952-byte mldsa65Verify checks verified. Server-only REALITY fields and conflicting password/publicKey aliases remain rejected by documented strict policy. Agent-run Rust 1.100.1 checks passed (65 Xray-only, 193 all-features lib, workspace tests, fmt, Clippy, isolated sing-box checks). XR-3 remains open for XR-3.3–XR-3.5 and maintainer verification.

**Xray XR-3.3 ECH field and resolver form audit (2026-12-25, commit `fc45866cbcefe36d601c678dd5690655cf3981a5`):** aligned `echServerKeys` and `echConfigList` with `TLSConfig.Build` acceptance: non-empty `echServerKeys` requires standard base64 (CR/LF tolerant like Go), and `echConfigList` requires only string type at Build. Documented runtime-only `ApplyECH` semantics (`ConvertToGoECHKeys` binary framing; `domain+https://`/`h2c://`/`udp://` or bare resolver URLs with domain SNI; direct base64 list; fail-closed dummy ECH on runtime error) — these run in `GetTLSConfig` where errors are logged, not returned by `Build`. Both remain preserved-only in `xrayTlsSettings`; `echSockopt` continues to be checked by `valid_xray_sockopt`. Agent-run Rust 1.100.1 checks passed (68 Xray-only, 196 all-features lib, workspace tests, fmt, Clippy, isolated sing-box checks). XR-3 remains open for XR-3.4/XR-3.5 and maintainer verification.

**Xray XR-3.4 outbound security compatibility audit (2026-12-25, commit `ed191f594cfddce1ac3f8db723f001ea3e07393e`):** implemented upstream `OutboundDetourConfig.Build`'s `validateOutboundTransportSecurity` (`infra/conf/xray.go`): when stream `security` is not `tls`/`reality` (case-insensitive), VLESS with empty/`none` `encryption` and Trojan are rejected unless their endpoint address is a private/loopback/link-local IP or a private/dotless domain in `GetPrivateDomainMatcher` (`lan`, `localdomain`, `example`, `invalid`, `localhost`, `test`, `local`, `home.arpa`, `internal`, or dotless `^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`). Non-empty non-`none` VLESS ML-KEM encryption exempts public addresses; VMess/Shadowsocks/SOCKS/HTTP are not gated by this rule upstream. Agent-run Rust 1.100.1 checks passed (71 Xray-only, 199 all-features lib, workspace tests, fmt, Clippy, isolated sing-box checks). XR-3 remains open for XR-3.5 and maintainer closure verification.

**Xray XR-3 closure-readiness audit (2026-12-25, commit `2b79aa6bb789fbce2aeae191104c802a6ef53253`):** XR-3.1–XR-3.5 are implemented and agent-verified on Rust 1.100.1. Covered exact TLS fingerprint registry (64 names + empty/omitted defaults, `unsafe` TLS-only), lowercase `fp`, `StringList` ALPN and case-insensitive `fromMitm` single-element rule, `TLSCertConfig` cert-source/`[]string` checks, comma-separated SHA-256 pins, REALITY client `password`/`publicKey`/`shortId`/`spiderX`/`mldsa65Verify` plus `show`/`masterKeyLog` metadata and `fingerprint` defaults/`hellogolang` rejection, Build-level ECH `echServerKeys`/`echConfigList` admission (runtime `ApplyECH` forms documented separately), `echSockopt` validation, and outbound `validateOutboundTransportSecurity` for public VLESS/Trojan. Verified zero filesystem/network calls in the parser crate and generic (non-secret-echoing) skip diagnostics. Retained strict-parser policies and Build-vs-runtime distinctions are explicitly listed in `IMPORTER_COVERAGE_PLAN.md` for XR-7 native differential classification. Agent-run checks: 73 Xray-only, 201 all-features lib, full workspace all-target/all-feature tests, `cargo fmt --all -- --check`, warning-denied Clippy, isolated `sing-box-1-14`/`sing-box-1-15` checks — all passed. **Formal XR-3 closure is pending maintainer-local verification on `2b79aa6bb789fbce2aeae191104c802a6ef53253`.**

**Xray XR-3 formal closure (2026-12-25, code commit `2b79aa6bb789fbce2aeae191104c802a6ef53253`):** the maintainer pulled the XR-3 branch (docs HEAD `e32a7066`, code through `2b79aa6b`), ran the full local verification set on Rust (`cargo fmt --all -- --check`, Xray-only tests, structured all-features tests, workspace `--all-targets --all-features` tests, and `cargo clippy --workspace --all-targets --all-features -- -D warnings`) and reported `all passed`. XR-3.1 through XR-3.5 are complete and maintainer-verified; XR-3 is formally closed. Retained strict-parser policies and Build-vs-runtime distinctions documented in XR-3.5 remain importer policy rather than upstream Go `json.Unmarshal`/`Build` behavior and are candidates for XR-8 strict-policy parity classification. **XR-4 (FinalMask completeness) is now active.** Native Xray validation remains XR-7.


**Xray XR-4 FinalMask implementation checkpoint (2026-12-25):** current main contains the complete direction-specific TCP/UDP mask registries and nested settings validators, plus the XR-4 bounded semantic increments. Commit `f53661fb` aligns mask type casing and QUIC enums with upstream loader/Build behavior and corrects binary-unit Brutal bandwidth conversion. Commits `5c03175f`, `00675294`, `6f2a452f`, and `e98d76f3` add Xray byte-slice decoding parity, recursive custom-transform byte checks and noise-expression grammar validation. Commits `1bc094a3`, `5aa9668e`, `b4c3004f`, `4824973a`, `7d4d092f`, and `63c36a61` add filter IP/CIDR/external-reference syntax checks, XDNS IDNA/DNS-name capacity/EDNS0/resolver URL checks, Realm URL parsing, and boundary tests. Lua compilation and external GeoIP asset/code lookup are intentionally not performed by the importer; XMC texture signature verification is not a Build requirement in the pinned source (Xray only requires non-empty texture value/signature strings). **XR-4 maintainer-local verification is pending**; no local tests, fmt or Clippy are claimed from these remote commits. Native Xray validation remains XR-7.


**Xray XR-4.5 builder edge-case follow-up (2026-12-25):** final source review added parity for custom-item/transform kind counts (empty reuse/metadata do not count as a selected kind), omitted packet defaults for `array` byte decoding, Lua-only noise configurations, reversed PortList range admission, Go `net.SplitHostPort` STUN parsing (separator validation rather than numeric-port validation), scoped IPv6 accepted by `netip.ParseAddr` fields, and Filter's bracket/whitespace address handling. Commits: `1b77c0fc`, `7ce389b9`, `2a84be18`, `d7403b99`, `69baaba0`, `298748f5`, `226f878f`, `65e3a5df`, and `e3ac9932`. These corrections are committed but **not locally verified by the maintainer yet**. XR-4.6 final differential/maintainer verification remains open; native Xray validation remains XR-7.


**Xray XR-4.5 final address-parser parity addendum (2026-12-25):** verified the pinned Go `net.SplitHostPort` implementation and corrected bracket/empty-host/empty-or-nonnumeric-port handling for Realm STUN servers; verified Go `netip.ParseAddr` accepts any non-empty scoped-IPv6 zone text and `netip.ParsePrefix` rejects zones, leading-zero multi-digit prefixes and signed prefixes. The importer now matches those distinctions for Xicmp/UDPHop, while Filter remains on its separate `net.ParseIP`-based parser. Commits: `fb2bd105`, `6cdd9e77`, `aeec7c27`, and `f10a702f`. Maintainer-local tests, formatting and Clippy remain pending.


**Xray XR-4.4 IDNA parser refinement (2026-12-25):** replaced URL-host parsing as the XDNS domain validator with the direct `idna::domain_to_ascii` API, because WHATWG URL host parsing also applies special IPv4 normalization that Go's `idna.ToASCII` does not. Added regression coverage for numeric-looking domain labels (for example `127.1` and `1.2.3.999`). The Xray feature now enables the optional workspace `idna 1.1.0` dependency; lockfile updated. Commits: `1f4080c7`, `8ff0da1e`, `f4b5303f`, `865e14de`, and `adb91f04`. Maintainer-local verification remains pending.


**Xray XR-4.4 XDNS Build-boundary correction (2026-12-25):** final source review established that Xray's `dnsmessage.NewName` stores the raw `domain + "."` string; Build checks total raw name length and the base32 capacity calculation but does not validate individual DNS label lengths or reject a single leading/trailing dot. The importer now mirrors the explicit consecutive-dot rejection, permissive IDNA conversion, raw name length and capacity checks. Regression tests cover trailing-dot and 64-byte-label acceptance. Commit: `e6c41291`. The IDNA profile can still differ at unusual Unicode code points; native differential validation remains XR-7.


**Xray XR-4.4 XDNS conditional builder validation (2026-12-25):** the importer now applies `lenLimit`/`labelLimit`/EDNS0 semantic checks only when a domain's `names` array is non-empty, matching `XDNS.Build` (which calls `NewDomain` only inside that loop), while still enforcing JSON `int32` widths regardless. Added positive/negative fixtures for unused out-of-range values versus a configured name. Commit: `c6b097c4`. Maintainer-local verification remains pending.


**Xray XR-4.4 XDNS EDNS0 width correction (2026-12-25):** the source field is an `int32` before its uint16 cast. The importer now rejects values outside signed 32-bit JSON unmarshalling range, then applies the source's uint16 wrapping and accepted-value check. It also distinguishes unused domain configuration (no names, where only int32 widths apply) from configured names (where NewDomain applies range/capacity checks). Commits: `18fe47d6`, `6204dbcd`, `6aaf754c`, and `c6b097c4`.

## Xray XR-4 closure and XR-5 implementation status (2026-12-25)

The maintainer reports that the full local XR-4 verification set passed after fixes to the FinalMask noise-expression helper, XDNS/Realm URL validation and Clippy's even-length check. XR-4.1–XR-4.6 are closed and maintainer-verified; latest correction commit: 7b9d9f808176844bf8629ab130a081a1e31470f7. This records Rust importer verification only; native Xray binary validation remains XR-7.

XR-5 is complete and maintainer-verified. The seven sub-phases cover SplitHTTP/XHTTP schema and merge behavior, builder constraints/ranges/xmux/h2Params, recursive downloadSettings StreamConfig, MASQUE, XDrive, cross-field integration, and final differential/call-site audit. Existing XR-2.5 field-type/range checks remain baseline. Mux activation/default policy, XDrive's mux prerequisite, sockopt and outbound graph references remain XR-6.

### XR-5.1–XR-5.3 implementation checkpoint (2026-12-25; maintainer-verified)

Implemented and source-audited SplitHTTP/XHTTP field validation, source enum/default/Build constraints, extra merge precedence, raw h2Params preservation, recursive downloadSettings StreamConfig validation, stream-one pointer handling, nested StreamConfig address/port types, and nested XDrive H3 constraints. Code/test commits: c8c7a5ed, b9f8ae49, 9e116c35, 40c4e841, 543f618d, 1e533046, 0959646c, a5f14b4f, 5c83a07a, d05d8219, 4cb08535, 16853b71, f2308e03, 51d76f8c, 4f59130c. Complete XHTTP source object is retained; top-level StreamConfig address/port are retained under source-specific keys. XR-5.1–XR-5.3 are maintainer-verified; the maintainer reported all focused Xray-only, structured all-features, workspace, formatting and warning-denied Clippy checks passed after commit `6cd033c`. The `sessionIDLength` field was added to the XHTTP allowlist after a regression exposed its omission.

XR-5.1–XR-5.3 follow-up audit added StreamConfig address/port preservation, optional nested Hysteria settings, nested XDrive H3 FinalMask validation, and exact one-level SplitHTTP Extra decoding semantics (inner json.RawMessage remains opaque). Commits: 4cb08535, 16853b71, f2308e03, 51d76f8c, 4f59130c, 99400ac9, 64277b14, b47e1cab. Maintainer-local verification passed for XR-5.1–XR-5.3.

Final XR-5.1–XR-5.3 audit correction committed as b2f6932c: inner SplitHTTP Extra remains opaque json.RawMessage; the outer Extra object/null is the only decoded layer. Maintainer verification passed for XR-5.1–XR-5.3.

XR-5.3 strict nested-pointer correction: original outer downloadSettings is schema-validated even when Extra replaces it, matching the initial typed JSON decode boundary; stream-one rejection applies only to the effective merged pointer. This importer remains stricter for unsupported nested methods/unknown fields. Commits: 5f550c0b, b09d0a14. Maintainer verification passed for XR-5.1–XR-5.3.

XR-5.3 avoids duplicate validation of the same nested downloadSettings object while retaining separate validation for original and Extra-replaced pointers. Commit: da994073. Maintainer verification passed for XR-5.1–XR-5.3.

Added exhaustive SplitHTTP malformed-field-type regression coverage and completed nested download pointer recursion optimization/protocol-context comments. Commits: f027d9f9, da994073, 4ef7587d. Maintainer verification passed for XR-5.1–XR-5.3.

Fixed SplitHTTP effective config handling after maintainer tests: absent Extra retains all outer fields; object Extra replaces the config with outer Host/Path/Mode copied back; JSON null Extra decodes to a zero-value config before those three fields are copied. Added regression tests. Commits: f719e604, 0c22350f, 54d368ff. Maintainer verification passed for XR-5.1–XR-5.3.


### XR-5.4–XR-5.5 implementation checkpoint (2026-12-25; maintainer-verified)


### XR-5.6–XR-5.7 integration and final audit checkpoint (2026-12-25)

Integration tests cover top-level MASQUE/XDrive protocol pairings, method-selected settings, nested MASQUE/XDrive downloadSettings, stream-one prohibition, nested XDrive schema enforcement without outbound-only mux prerequisites, Google Drive H3/non-H3 default preservation, exact ALPN forms, and the existing top-level/nested H3 FinalMask restrictions. Final field-by-field source and validator-call-site audit is complete. XR-5.4–XR-5.7 are implementation-complete, source/call-site audited and maintainer-verified after the complete local check set passed.

MASQUE transport validation now checks host authority, supported path-template expansion, header names/values and reserved headers, Basic-auth conflicts, WARP exclusivity and PEM/Base64 key encodings (PKCS#8/SEC1 P-256 private keys and PKIX public-key structure), WARP IP/prefix cardinality, and xmux ranges/conflicts. The original source object remains in `xrayMasqueSettings`; secrets and key material are not emitted in diagnostics.

XDrive transport validation now checks all declared fields and uint32 widths, nullable string slices, the local/google-drive/deprecated Google Drive/template/S3 service registry, Google Drive secret cardinality, template RawMessage presence, S3 endpoint/region/bucket/path-style/remoteFolder/secrets constraints, and xmux types/conflicts. Template JSON is intentionally kept raw because the pinned Build path checks only RawMessage presence; template operations are parsed later during dialing. No filesystem, provider, storage or network operation is performed.

Source pins reviewed: `infra/conf/transport_method.go`, `infra/conf/transport_internet.go`, `infra/conf/xray.go`, `infra/conf/masque.go`, `transport/internet/masque/config.go`, `transport/internet/masque/warp.go`, `transport/internet/xdrive/s3.go`, `transport/internet/xdrive/params.go`, `transport/internet/xdrive/template.go`, and `transport/internet/xdrive/local.go`, all at v26.11.9 commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`. Implementation and edge-audit commits include `ec69eb0`, `234fe6f`, `bc580e8`, `789a4ad`, `dcb1a4d`, `9c068e1`, `cc8161b`, `0b043e0`, `b612632`, `50b23e6`, `9569405`, `872c19d`, `0b3e0eb`, `89938c31`, `56f38e25`, `355b8bb1`, `9fa552d5`, `303f6e6c`, `b72d7436`, `dc274602`, `3953164f`, `4f9c7ef1`, `fb354278`, `098319b9`, `a2c1e4b5`, `4e1ffbf5`, `d3827f8d`, `ab015988`, `ed6d24fc`, `1c4b616f`, `99794f95`, `dfda1b5e`, and `273a0144`. The maintainer reported the Xray-only tests (111), structured all-features tests (239), workspace all-target/all-feature tests, formatting and warning-denied Clippy all passed. Final Clippy corrections are commits `190fcd7e8153b8a53e9472d47c48fa31c13654bf` and `bc26cc534b9fbf4a7b853c2a3563adc3873a7d29`.

XR-5.6 integration fixtures now cover top-level MASQUE/XDrive protocol pairings, method-selected settings, nested MASQUE/XDrive downloadSettings, stream-one prohibition, and nested XDrive schema enforcement without outbound-only mux checks. XR-5.6 includes the H3/ALPN/default preservation cross-product and top-level/nested transport integration fixtures. XR-5.7 source differential and validator-call-site audit is complete. **XR-5.1–XR-5.7 are formally closed and maintainer-verified (2026-12-25).** XDrive mux prerequisites/defaults and socket/dialer graph behavior remain XR-6.


**XR-5 maintainer-verified closure (2026-12-25):** the maintainer confirmed `cargo test -p proxy-import-structured --no-default-features --features xray -q` (111 passed), `cargo test -p proxy-import-structured --all-features -q` (239 passed), `cargo test --workspace --all-targets --all-features -q`, `cargo fmt --all -- --check`, and `cargo clippy --workspace --all-targets --all-features -- -D warnings` all passed. The final manual character-comparison Clippy finding was fixed in `bc26cc534b9fbf4a7b853c2a3563adc3873a7d29`. XR-5 is closed for Rust importer validation; XR-7 native Xray acceptance remains separate.

## Xray v26.11.9 XR-6.1–XR-6.4 implementation status (2026-12-25; maintainer-verified)

Pinned source: XTLS/Xray-core `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

- **XR-6.1 sockopt:** closed top-level JSON field allowlist and exact typed validation for signed int32 fields, TCP Fast Open bool/number conversion, strategy strings, Happy Eyeballs nested uint64/uint32 values, customSockopt string members, trustedXForwardedFor and remaining booleans/strings. `tproxy` accepts arbitrary strings because upstream silently maps unknown values to Off. `acceptProxyProtocol` remains source-accepted. Unknown protobuf-only `receiveOriginalDestAddress` is rejected. Top-level, TLS `echSockopt`, and nested XHTTP downloadSettings validation are covered; original values are preserved and never applied.
- **XR-6.2 mux:** outbound `mux` now validates `enabled`, signed int16 `concurrency`/`xudpConcurrency`, and the exact case-sensitive `xudpProxyUDP443` enum (empty/default, reject, allow, skip). The tagged outbound builder does call MuxConfig.Build; the prior contrary note is superseded. No runtime mux defaults are materialized and transport xmux remains separate.
- **XR-6.3 XDrive:** top-level XDrive requires VLESS, valid non-`none` encryption, empty Flow, zero TestPre and enabled mux with nonnegative concurrency fields and no `skip` UDP/443 policy. Simplified VLESS Reverse accounts retain the source exception and do not require mux. Flattened and nested user TestPre are both checked; vnext-user Reverse remains rejected as upstream does. Nested XHTTP downloadSettings XDrive remains exempt from outbound-only mux requirements.
- **XR-6.4 dialerProxy:** profile-level reference resolution checks forward references, missing targets, duplicate nonempty outbound tags, self-references and cycles. It follows DNS-backed TLS ECH socket settings only when `echConfigList` selects a DNS URI, plus effective nested XHTTP downloadSettings after SplitHTTP Extra replacement; static/base64 ECH sockopt is not an active dialer reference. Empty tags remain untagged, matching the outbound manager. Missing references are source-native dial-time failures; duplicate tags are source-native manager errors; cycle rejection is an explicit fail-closed importer safety policy. A standalone outbound with nonempty `dialerProxy` and no profile outbound namespace is rejected. The importer does not instantiate handlers or execute chains. `sendThrough`, `targetStrategy` and removed `proxySettings` were deferred to XR-6.5 and are now covered by the XR-6.5 implementation checkpoint.

Code and regression commits: `8ddbea9`, `865bdfc`, `b49c720`, `dca2fd0`, `2d3f7a7`, `7b21251`, `1f1950f`, `516b0e8`, `b047ff1`, `67b48ef`, `5582719`, `053be4c`, `3ab0944`, `2d0c7ac`, `b859c04`, `d37fa2c`, `5ceeb71`, `ed866d4`, `7dfbdda`, `39ac5e9`, `66bb90b`, `903c626`, `107e607`, and `647f136`. Maintainer confirmed the latest Xray-only, structured all-features, full workspace, formatting and warning-denied Clippy checks passed after the final regression corrections. XR-6.1–XR-6.4 are closed as maintainer-verified importer/schema coverage. XR-6.5–XR-6.7 implementation/source audits and XR-7 native acceptance are maintainer-verified and closed (2026-12-27).


## Xray v26.11.9 XR-6.5 outbound envelope checkpoint (2026-12-25; maintainer-verified 2026-12-27)

The first implementation increment adds typed validation for top-level `sendThrough` and `targetStrategy`, rejects removed `proxySettings`, validates the common outbound envelope per outbound during node projection, and preserves `sendThrough`/`targetStrategy` as inert `xraySendThrough`/`xrayTargetStrategy` options on imported nodes. The earlier profile graph pass remains limited to dependency/tag extraction. Domain strategies use the pinned case-insensitive enum. `sendThrough` accepts IP addresses and the `origin`/`srcip` special tokens without a CIDR suffix; with a CIDR suffix, the pinned parser does not validate the suffix and the importer preserves that source permissiveness while requiring a nonempty address prefix.

Freedom/direct outbound settings type-check both `targetStrategy` and `domainStrategy`, then validate the effective strategy selected by `FreedomConfig.Build()` (nonempty `targetStrategy`, otherwise `domainStrategy`). The pinned migration rule is: top-level outbound `targetStrategy` wins when non-AS_IS; otherwise the built Freedom config's `DomainStrategy` is migrated into `streamSettings.sockopt.domainStrategy`. `FreedomConfig.Build()` computes that value from `settings.targetStrategy` when nonempty, otherwise `settings.domainStrategy`; an explicit settings-level `targetStrategy: "asis"` suppresses a non-AS_IS `domainStrategy`. The selected migration overwrites an existing socket `domainStrategy`. These special-purpose outbounds remain skipped rather than becoming ProxyNodes.

Per-outbound parsing validates the common envelope and skips malformed entries individually. The separate profile graph validator checks the outbound-only tag namespace, preserves case-sensitive nonempty tags, permits repeated empty tags, rejects malformed tag types, and does not resolve references against inbound/routing tags. No socket/interface operation or strategy application occurs. This is not complete profile archival.

Implementation/test commits: `9ef2411`, `97ba2ae`, `19c14f4`, `c32cfad`, `c7b2123`, `855239e`, `d1e0a16`, `aeca22d`, `d7438d7`, `0a86b37`, `7a0b310`, `278cacf`, `8e08990`, `0d7df15`, `02fd36b`, `211ea8d`, `7d4e26e`, `88dd402`, `0cd7e8f`, `4452023`, `474d139`, `74e071a`, `4ca48ea`, `dd0b824`, `b3ce910`, `3d464c8`, `44534f2`, `2be6f5e`, `4b626b9`, `a4200c0`, `b666c69`. Source-specific skip diagnostics now distinguish removed `proxySettings`, Freedom/direct, WireGuard, MASQUE and DNS outbounds. The maintainer subsequently confirmed focused Xray tests, structured all-features tests, workspace tests, formatting and warning-denied Clippy all passed.


## Xray v26.11.9 XR-6.6 call-site audit checkpoint (2026-12-25; maintainer-verified 2026-12-27)

The call-site review covers standalone Xray parsing, profile parsing before outbound flattening, top-level and nested XHTTP/SplitHTTP `downloadSettings`, TLS ECH `echSockopt` only when `security: tls` is selected with a DNS-backed ECH config, outbound `mux`, and XDrive mux prerequisites. The graph extractor is now schema-neutral: it extracts edges only from socket objects accepted by the same `valid_xray_sockopt` validator used by parsing, and ignores malformed stream/TLS/socket containers so the affected outbound is skipped locally. `extra: null` correctly leaves outer `downloadSettings` effective; object-valued `extra` replaces the outer settings. The nested parser and graph traversal both enforce recursion bounds.

The graph extractor and parser now share the stream-settings envelope validator, effective transport-name normalization, socket schema and active TLS-config validator, avoiding divergent alias/type rules. Duplicate mux validation was removed, and the same domain-strategy enum helper serves top-level target strategy and socket/Freedom strategy checks. Preservation remains inert source data only; the graph is validation-only rather than a linked dependency model, and each `dialerProxy` string remains inside `xraySockopt`. Diagnostics are static and do not include source values. XR-6.6 audit regressions cover malformed schemas, ECH/socket call sites, nested aliases/Extra and special outbound branches. The maintainer subsequently confirmed the complete Xray local check set passed; XR-6.6 is closed.


## Xray v26.11.9 XR-6.7 final differential audit (2026-12-25; maintainer-verified 2026-12-27)

The final source pass covers `OutboundDetourConfig.Build`, `FreedomConfig.Build`, `SocketConfig.Build`, `MuxConfig.Build`, `JSONConfigLoader.LoadWithID`, `outbound.Manager`, `DialSystem` and `Handler.SetOutboundGateway` at pinned Xray commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

Confirmed semantics: protocol IDs are lowercased; `sendThrough` accepts IP/special-token values without CIDR and preserves the source's permissive slash/CIDR split; `dialerProxy` takes precedence over send-through gateway application; top-level `targetStrategy` wins Freedom migration, otherwise the built Freedom strategy (settings `targetStrategy` if nonempty, else `domainStrategy`) is migrated to and overwrites `sockopt.domainStrategy`. The outbound manager rejects duplicate nonempty tags, stores empty tags as untagged handlers, and resolves exact tag names. Missing `dialerProxy` handlers fail at runtime; importer validation rejects missing tags earlier, and cycle rejection remains importer safety policy.

Intentional differences are documented: unknown fields and explicit nulls are stricter in the importer than Go JSON decoding; `proxySettings` is rejected even when explicitly null; malformed outbound envelopes are skipped locally; unsupported special-purpose outbounds are not materialized; full source-profile archival and runtime activation are not claimed. Source-specific metadata remains inert.

XR-6.5–XR-6.7 implementation/source audits are complete and maintainer-verified. The maintainer confirmed formatting, focused Xray tests, structured all-features tests, full workspace tests and warning-denied Clippy passed.


Null `streamSettings` is treated as absent for generic and MASQUE parsing; the Hysteria node projection still requires its transport settings to recover the Hysteria v2 auth/transport fields. Null `mux` is treated as absent.

## Xray v26.11.9 XR-7 native validation and XR-8 reconciliation — 2026-12-27

Pinned target: XTLS/Xray-core `v26.11.9`, commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`. Exact binary provenance, build command, version, SHA-256, and the 39-fixture ledger are in [`XRAY_NATIVE_VALIDATION.md`](XRAY_NATIVE_VALIDATION.md).

- Built the exact pinned binary locally (`Xray 26.11.9`, commit `676eaf6`, Go `go1.27.5-X:nodwarf5 linux/amd64`, SHA-256 `05a0fa5ff956ec534fe8be50831410fc994bdf02f0cb7074bb384e2af4e3b55a`) and ran configuration-only `xray run -test` validation on synthetic `.invalid` fixtures. No service startup or network traffic was performed.
- 5/5 positive fixtures were accepted by both native Xray and the importer (core protocol/transport/TLS/ECH/REALITY/sockopt/mux/dialer graph, all FinalMask masks, actual Lua noise script, null pointer cases, XDNS edge cases). Native emitted non-fatal deprecation warnings for gRPC, WebSocket, VMess, Trojan without Flow, and Shadowsocks without FS.
- 13/13 native strict-policy accept cases remain intentionally stricter in the importer: unknown fields, explicit nulls (including `proxySettings: null`), removed `proxySettings`, unselected TLS settings, differing REALITY `password`/`publicKey`, and missing/cyclic `dialerProxy`. These are documented importer policies/safety rules, not native schema rejections.
- 21/21 native rejects matched importer reject/skip behavior except invalid Lua noise script compilation, which is classified as a native-only check because the importer does not embed a Lua VM. The native VLESS short/padding-only suffix panic (`infra/conf/vless.go:370`, exit 2) is now safely rejected by the importer; valid padded-then-key, key-only, and two-key forms remain accepted.
- Code commit `3e7d32e2` updates VLESS encryption suffix validation to mirror pinned Xray parsing and keeps malformed Xray outbound entries outbound-local under all-features profile parsing instead of rejecting them via sing-box root validation.
- Agent-run 2026-12-27 checks passed: `cargo fmt --all -- --check`; Xray-only tests (138); structured all-features tests (266); workspace `--all-targets --all-features` tests; warning-denied workspace Clippy. The maintainer confirmed the focused Xray tests, structured all-features tests, full workspace tests, formatting and warning-denied Clippy all passed; runtime adapter support is not implied.

## Xray v26.11.9 final coverage audit — 2026-12-27

The exact-tag source-to-parser review is consolidated in [`XRAY_COVERAGE_AUDIT.md`](XRAY_COVERAGE_AUDIT.md). Coverage is complete within the declared constrained outbound-to-`ProxyNode` projection: eight pinned outbound IDs are parsed; seven special-purpose registry IDs are explicitly skipped; the complete declared StreamConfig JSON envelope and supported transport registry are audited; TLS/REALITY/ECH, all registered TCP/UDP FinalMask types, SocketConfig, outbound mux/envelope and profile outbound-tag references have explicit validation/preservation/rejection dispositions.

Documentation correction: the pinned v26.11.9 `StreamConfig` does not declare `httpSettings`; the current parser rejects it. Hysteria v2 is imported under the `hysteria` outbound ID with `version: 2` and a separate `network: hysteria` transport. `hysteria2` is not a separate Xray outbound ID. MASQUE has a dedicated outbound and transport path. Older matrix/baseline statements saying Hysteria/MASQUE were missing or that `httpSettings` was accepted are superseded.

This is not full Xray profile support and does not establish Proxyctl runtime-adapter compatibility. Full inbounds/routing/DNS/policy/services/observatory/reverse/API/geodata, WireGuard tunnel/peer graphs, multi-server/user flattening, certificate file/crypto checks, external geodata lookup, Lua compilation, and runtime activation remain outside the importer contract. XR-7's 39-fixture exact-binary evidence is recorded; agent-run Rust checks are documented, and the maintainer has confirmed the focused Xray tests, structured all-features tests, full workspace tests, formatting and warning-denied Clippy all passed.