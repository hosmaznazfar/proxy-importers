# sing-box dual-version schema audit

**Status:** Historical initial schema audit; current version pins and acceptance state are maintained in `IMPORTER_COVERAGE_PLAN.md`, `IMPORTER_COVERAGE_MATRIX.md` and `SING_BOX_NATIVE_VALIDATION.md`.  
**Original review:** 2026-12-22  
**Original stable baseline:** sing-box v1.14.10  
**Original prerelease comparison:** sing-box v1.15.0-beta.4 (commit `cabe4b2`)  
**Current pins:** stable v1.14.11 and prerelease v1.15.0-beta.5. The version-specific findings below are historical audit notes; use the current coverage matrix and plan for current status.  
**Scope:** source JSON schema accepted by the structured importer. This does not imply Proxyctl runtime support.

## Version policy

- v1.14.10 is the stable compatibility baseline.
- v1.15.0-beta.4 is a prerelease audit target. It is not stable and is not described as LTS.
- Existing APIs and the existing `sing-box` feature must remain backward compatible.
- `sing-box-core` is the shared implementation feature; `sing-box-1-14` and `sing-box-1-15` are independent schema feature tracks.
- A caller must be able to select the schema version explicitly when both tracks are compiled.
- Version-specific importer instances have distinct registry IDs and may coexist in one registry. Version-only builds must not auto-register a schema-defaulted importer.
- A field accepted only by 1.15 must fail closed under the 1.14.10 schema. Do not silently downgrade, ignore, or reinterpret it.
- Shared fields should have one implementation only when the two tagged source definitions and validation behavior agree. Differences belong in version-specific validation/normalization paths.

## Authoritative pinned source evidence

- [v1.14.10 release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10)
- [v1.15.0-beta.4 release](https://github.com/SagerNet/sing-box/releases/tag/v1.15.0-beta.4)
- [v1.14.10 `option/tls.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/tls.go)
- [v1.15.0-beta.4 `option/tls.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.4/option/tls.go)
- [v1.14.10 `option/outbound.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/outbound.go)
- [v1.15.0-beta.4 `option/outbound.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.4/option/outbound.go)
- [Official changelog](https://sing-box.sagernet.org/changelog/)

Pinned source blob IDs observed during this audit:
- v1.14.10 `option/tls.go`: `5c807d6763354cd7bf4f3ecb33ebb021aad31e07`
- v1.15.0-beta.4 `option/tls.go`: `0d52e84c5e369c8577570bf70837c415ed5c62a8`
- v1.14.10 `option/outbound.go`: `5780929aa65b7e7e11c91ee108b8726eba25677d`
- v1.15.0-beta.4 `option/outbound.go`: `ec5fda1aab98dff31bb49ad841a8e87af619b2b8`

## Confirmed schema differences to gate

### TLS outbound options

| Field / behavior | v1.14.10 | v1.15.0-beta.4 | Importer requirement |
|---|---|---|---|
| `certificate_public_key_sha256` | Present | Present | Accept in both; retain existing strict Base64/32-byte validation. |
| `certificate_sha256` | Absent | Present | Reject in 1.14; accept only in 1.15 after strict listable SHA-256 validation. |
| `client_certificate_sha256` | Absent from inbound TLS options | Present in inbound TLS options; confirm outbound semantics separately | Do not assume it is a client-side outbound field. |
| `fragment` | Boolean | `TLSFragment` enum (`segment`, `disorder`, `record`, or empty); custom unmarshal also accepts legacy booleans (`true` maps to `segment`) | Version-specific type and enum validation; preserve the beta's documented legacy boolean behavior without accepting strings in 1.14. |
| `record_fragment` | Boolean | Accepted by custom unmarshal as a deprecated legacy field and merged into `fragment = record` | Accept in both versions. Under 1.15, reject the conflicting combination when `fragment` is already non-empty and `record_fragment` is true. |
| TLS field structure | `OutboundTLSOptions` | `_OutboundTLSOptions` plus wrapper/merge logic | Audit the complete tagged struct and custom unmarshal behavior, not only JSON tags. |

The initial audit found a regression test accepting `certificate_sha256` through the unversioned parser. The parser now defaults to 1.14.10 when the legacy feature is used, and the pin regression is split across explicit 1.14 and 1.15 parser paths. The new tests and feature combinations still await maintainer execution.

### Shared dialer options

- v1.14.10 uses `*badoption.Addr` for `inet4_bind_address` and `inet6_bind_address`.
- v1.15.0-beta.4 uses a new `BindAddress` type that accepts either an IP address or a CIDR prefix, normalizing a single-IP prefix to an address and masking non-single prefixes.
- Add a version-gated parser rule and positive/negative tests for host-address and prefix forms. Do not widen 1.14 acceptance just because 1.15 accepts prefixes.
- The 1.15 TLS custom unmarshaller retains legacy `record_fragment` input and merges it into `fragment = record`; it rejects simultaneous active `fragment` and `record_fragment` values. It also accepts legacy boolean `fragment` values, mapping true to `segment`.

### HTTP client connection rotation option

The pinned v1.15.0-beta.4 `option/naive.go` and `option/http.go` add `connection_rotation_interval` to Naive outbound options and shared HTTP client transport options. The same field is absent from the corresponding v1.14.10 structs. The importer now rejects the field under 1.14.10, validates it as a duration under beta4, and preserves it in the imported option data. Regression cases cover both Naive outbounds and shared HTTP clients under each isolated schema track. Maintainer verification is pending.

### Shared dialer options: bind-address schema split

The pinned `option/outbound.go` definitions confirm a concrete version difference:
- v1.14.10 declares `inet4_bind_address` and `inet6_bind_address` as `*badoption.Addr`. The pinned `badoption.Addr.UnmarshalJSON` parses a JSON string with `netip.ParseAddr`, so CIDR prefixes are rejected.
- v1.15.0-beta.4 changes both fields to `*BindAddress`. Its text decoder accepts either an IP address or a CIDR prefix; single-IP prefixes normalize to an address and wider prefixes are masked.

The importer now applies version-sensitive recursive validation to these two keys throughout profile objects: 1.14 accepts IP-address strings only; 1.15 accepts IP-address or valid CIDR strings. Non-string and malformed values fail closed, and explicit JSON null remains valid for the optional pointer fields. Added positive/negative version-boundary regression coverage. Maintainer verification is pending.
### Exact outbound and endpoint registries

The tagged `include/registry.go` files provide the authoritative compiled registry inventory; this is more precise than protocol names in the documentation or the shared model. The QUIC outbound registrations are in `include/quic.go` and are guarded by the upstream `with_quic` build tag.

| Registry family | v1.14.10 | v1.15.0-beta.4 | Importer disposition |
|---|---|---|---|
| Ordinary proxy outbounds | direct, bridge, block, selector, urltest, socks, http, shadowsocks, snell, vmess, trojan, naive, tor, ssh, shadowtls, vless, anytls | Same, plus Tailcat | Map only representable standalone endpoint/credential types; groups, internal actions, Tor and Tailcat must not be flattened. |
| QUIC outbounds (`with_quic`) | Hysteria, Hysteria2, TUIC | Same | Keep versioned fixtures and explicit QUIC build-profile note. |
| Removed outbound stubs | ShadowsocksR and WireGuard | ShadowsocksR and WireGuard | These names remain registered only as stubs that return errors; do not treat them as usable proxy outbounds. |
| Endpoints | WireGuard, OpenConnect, OpenVPN client/server, Tailscale | Same, plus IKEv2, SSTP and MASQUE | Archive endpoint graphs as profile data; validate each endpoint schema independently; do not flatten into `ProxyNode`. |
| Inbounds | TUN, redirect, TProxy, direct, SOCKS, HTTP, mixed, Shadowsocks, Snell, VMess, Trojan, Naive, ShadowTLS, VLESS, AnyTLS, plus build-tagged QUIC/Cloudflared | Same, plus Tailcat inbound | Archive profile configuration only; no listener activation. |
| Services | API, resolved, SSM API, QUIC/DERP/OOM-killer/USBIP and removed-service stubs | Same registry additions in the pinned beta | Validate/archive service objects; no service activation. |
| DNS transports | TCP, UDP, TLS, HTTPS, hosts, local, mDNS, fakeip, resolved, plus optional QUIC/DHCP/Tailscale/OpenConnect/OpenVPN | Same, plus IKEv2 and SSTP transports | Root DNS data remains profile data; nested transport validation must match each tagged registry. |

Implementation correction: the importer previously shared a broad protocol-name mapper that included importer-only aliases and types not registered as usable sing-box proxy outbounds (including `hy2`, `socks5`, Juicity, MASQUE and the removed WireGuard outbound). The parser now has an explicit native/mappable outbound admission list, and a regression ensures these non-native, endpoint-only, removed-stub, or non-standalone types are skipped instead of becoming `ProxyNode` values. Tailcat is registered only in the beta outbound registry but remains outside the standalone node mapping.

Primary source pins: [v1.14.10 include/registry.go](https://github.com/SagerNet/sing-box/blob/v1.14.10/include/registry.go), [v1.15.0-beta.4 include/registry.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.4/include/registry.go), [v1.14.10 include/quic.go](https://github.com/SagerNet/sing-box/blob/v1.14.10/include/quic.go), [v1.15.0-beta.4 include/quic.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.4/include/quic.go).

### Endpoint and profile-level additions

- v1.14.10 already has endpoint-oriented OpenVPN, OpenConnect, WireGuard and Tailscale schemas in the audited source files. Endpoint objects are profile data, not standalone `ProxyNode` records.
- v1.15.0-beta.4 adds a MASQUE endpoint schema; it remains endpoint/profile data and must not be flattened into a normal proxy node.
- The beta-only endpoint registry names are now version-gated at the root envelope: `ikev2-client`, `ikev2-server`, `sstp-client`, `sstp-server`, `masque-client`, and `masque-server` are accepted only by the 1.15.0-beta.4 track. The complete endpoint objects are preserved as profile data and are not flattened into standalone nodes. This is registry/type-envelope coverage, not complete nested IKEv2/SSTP/MASQUE field validation; the nested client/server option schemas and native endpoint lifecycle remain explicit follow-up work. Regression coverage confirms 1.14 rejects the beta-only endpoint names and 1.15 archives all six without node conversion.

The importer currently archives selected root sections. Each endpoint type and nested schema must be independently audited before the importer claims validation; archival alone is not schema validation.

- Changelog additions in the beta series include MASQUE, Tailcat, SSTP and other profile/service features. Classify them by exact tag and endpoint/service semantics; do not promote them into the 1.14 stable baseline.

### Inbound registry audit — SB-2 (2026-12-23)

The exact tagged `include/registry.go` registries and their helper files were compared. Both versions register the same stable inbound families: `tun`, `redirect`, `tproxy`, `direct`, `socks`, `http`, `mixed`, `shadowsocks`, `snell`, `vmess`, `trojan`, `naive`, `shadowtls`, `vless`, and `anytls`. `include/quic.go` or `include/quic_stub.go` registers `hysteria`, `tuic`, and `hysteria2`; `include/cloudflared.go` or its stub registers `cloudflared`. The beta registry additionally registers `tailcat` through `include/tailscale.go` or `include/tailscale_stub.go`. Both registries also register `shadowsocksr` as a removed/deprecated stub that returns an error, not a usable inbound.

Build-profile distinctions are material: QUIC protocol inbounds are registered in both builds, but `include/quic_stub.go` returns `ErrQUICNotIncluded` when built without `with_quic`; Cloudflared is a build stub without `with_cloudflared`; beta Tailcat is a build stub without `with_tailscale`. A registry name therefore proves JSON option-type registration, not that the binary contains the feature implementation.

Common `option.ListenOptions` in both tags contains `listen`, `listen_port`, `bind_interface`, `routing_mark`, `reuse_addr`, `netns`, TCP keepalive/fast-open/multipath settings, `udp_fragment`, `udp_timeout`, and `detour`. `proxy_protocol` and `proxy_protocol_accept_no_header` are retained only as deprecated removed fields; legacy inbound `sniff`, `sniff_override_destination`, `sniff_timeout`, `domain_strategy`, and `udp_disable_domain_unmapping` are rejected when non-zero. The tagged source uses `badoption.Addr`, `FwMark`, duration and UDP-timeout custom types; the Rust validator must follow their actual accepted JSON forms rather than assuming ordinary strings/integers.

Primary source pins: [v1.14.10 `include/registry.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/include/registry.go), [v1.15.0-beta.4 `include/registry.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.4/include/registry.go), [v1.14.10 `option/inbound.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/inbound.go), [v1.15.0-beta.4 `option/inbound.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.4/option/inbound.go), [v1.14.10 `option/direct.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/direct.go), [v1.14.10 `protocol/direct/inbound.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/direct/inbound.go), [v1.14.10 `include/quic_stub.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/include/quic_stub.go), [v1.14.10 `include/cloudflared_stub.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/include/cloudflared_stub.go), and [v1.15.0-beta.4 `include/tailscale_stub.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.4/include/tailscale_stub.go).

**Initial implementation gap found:** the current Rust inbound dispatcher has a catch-all success branch for several registered types without dedicated schema validators, so unknown protocol-specific fields can be accepted silently. It also returns success early for `tun`, `cloudflared`, and `tailcat` without validating their nested option schemas. SB-2 will remove these permissive paths type-by-type; this audit finding is not yet fixed or closed.

#### SB-2.1 source reconciliation — shared listener and basic inbounds

Sub-phase SB-2.1 covers `direct`, `redirect`, `tproxy`, and `socks`, plus their shared listener options. The exact option structs and constructors were checked in both pinned tags. `option/direct.go`, `option/redir.go`, `protocol/direct/inbound.go`, `protocol/redirect/redirect.go`, `protocol/redirect/tproxy.go`, the `SocksInboundOptions` struct in `option/simple.go`, and `protocol/socks/inbound.go` are identical between v1.14.10 and beta4 for these types. The `option/simple.go` file as a whole does differ because beta4 adds HTTP inbound option structures; those belong to SB-2.2. The shared `ListenOptions` fields are structurally unchanged; only the migration URL text differs between `option/inbound.go` versions.

Schema-specific findings:

- `direct` adds `network` (`NetworkList`), `override_address`, and `override_port`. `NetworkList` accepts a single `tcp`/`udp` string or an array of those values. `override_port` is a standard `uint16`; explicit JSON null leaves the zero value and is accepted by Go's decoder.
- `redirect` adds no fields beyond `ListenOptions`; extra `network` or protocol fields must not be admitted.
- `tproxy` adds `network`, `udp_mapping`, `udp_filtering`, and `udp_nat_max`. The first three custom types accept their documented string/list forms; `UDPNATBehavior` uses the empty string as its default enum value. Explicit null for the custom NAT enum is decoded as the empty/default value, while `udp_nat_max` is a standard `uint32` and null leaves zero.
- `socks` adds `users` (`[]auth.User`) and `domain_resolver` (`*DomainResolveOptions`). It does not expose a `network` field; TCP is fixed by the constructor.
- `listen` is `*badoption.Addr`, backed by `netip.Addr`, not a hostname or host:port string. The tagged `badoption.Addr.UnmarshalJSON` parses an IP address with `netip.ParseAddr`; scoped IPv6 is supported by the underlying address parser.
- `routing_mark` is custom `FwMark`. Its `UnmarshalJSON` parses a string with `strconv.ParseUint(..., 0, 32)` or a JSON uint32. Unlike the standard integer fields, explicit null is **not** accepted: null unmarshals to an empty string, then fails `ParseUint`. The Rust validator and regression now preserve that distinction.
- Standard bool/integer fields use Go `encoding/json` behavior; custom duration/address/enum types must be checked independently rather than applying a blanket null rule.
- `proxy_protocol` and `proxy_protocol_accept_no_header` are still represented in the Go struct with deprecated/removed comments and hidden schema tags. The importer deliberately rejects `true` because the setting has no active behavior to preserve; false/null are inert. Legacy inbound sniff/domain fields are accepted only at their zero value by the tagged custom inbound decoder.

Implementation in this sub-phase aligns the Rust allowlists and scalar/null handling for the four basic types, including negative unknown-field/type tests, common listener option type and legacy-field rejection, IP and scoped-IPv6 listen address/port boundaries, network enum rejection, fwmark base-0 parsing (including Go underscore rules), SOCKS domain-resolver prefix validation, and TProxy NAT enum/range validation. The tests exercise both schema tracks independently and include a declared local DNS server for the inbound resolver reference. The importer continues to archive inbound objects as profile data only; no listener, transparent proxy socket, or system configuration is created.

Relevant source pins: [v1.14.10 `option/direct.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/direct.go), [v1.14.10 `option/redir.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/redir.go), [v1.14.10 `option/simple.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/simple.go), [v1.14.10 `option/types.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/types.go), [v1.14.10 `option/tun.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/option/tun.go), [v1.14.10 `protocol/direct/inbound.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/direct/inbound.go), [v1.14.10 `protocol/redirect/redirect.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/redirect/redirect.go), [v1.14.10 `protocol/redirect/tproxy.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/redirect/tproxy.go), [v1.14.10 `protocol/socks/inbound.go`](https://github.com/SagerNet/sing-box/blob/v1.14.10/protocol/socks/inbound.go), and the shared [sing `badoption/netip.go`](https://github.com/SagerNet/sing/blob/36ef201ba83372f2b3da4c424476d817f0c6074b/common/json/badoption/netip.go).


SB-2.1 follow-up audit: the SOCKS `domain_resolver` shares `option.DomainResolveOptions` with other dialer contexts. Its `client_subnet` is `*badoption.Prefixable`, so it accepts an IP address or IP prefix (not an arbitrary string); `rewrite_ttl` is `*uint32`, so explicit null is accepted as an absent pointer. The validator now checks the prefixable syntax and null semantics, with positive/negative regressions. The shared `FwMark` parser now mirrors Go `strconv.ParseUint(text, 0, 32)`, including binary/octal/hex prefixes, legacy leading-zero octal, and correctly positioned base-0 underscores; malformed underscore placement remains rejected. The pinned Go 1.24 `strconv.ParseUint` implementation was checked directly at [`src/strconv/atoi.go`](https://github.com/golang/go/blob/go1.24.0/src/strconv/atoi.go).

**SB-2.1 status:** implementation and synthetic positive/negative regressions are committed; static review is complete. Maintainer formatting, focused tests, isolated 1.14/1.15 tests, workspace tests and warning-denied Clippy are still pending. Native behavior remains outside this sub-phase and is not claimed.


## Implementation sequence

1. **Version API and feature topology**
   - Preserve existing `parse_profile` and `parse_profile_detailed` behavior as v1.14.10.
   - Add an explicit version enum and version-selecting parse entry points.
   - Add shared `sing-box-core` plus independent v1.14 and v1.15 Cargo feature tracks while retaining the legacy `sing-box` feature as a compatibility facade.
   - Give each explicitly versioned importer a stable, distinct registry ID so multiple target cores can be registered together.
   - Keep version-only facade builds explicit: do not auto-register a default-version importer in `default_registry()`.
   - Test default, legacy, each version alone, both versions, and no-default-feature combinations; test facade feature forwarding in `proxy-import`.
2. **TLS schema split**
   - Separate v1.14 and v1.15 field allowlists and value checks.
   - Gate `certificate_sha256`, `fragment`, and `record_fragment` according to the tagged source.
   - Preserve normalized and opaque options without silent loss.
3. **Dialer and endpoint differences**
   - Audit bind-address changes and every endpoint/profile schema difference between the two tags.
   - Keep endpoint objects archived and diagnosable; do not convert endpoint-only types into proxy nodes.
4. **Outbound registry and per-protocol fields**
   - Compare registered outbound types, option structs, nested transport/TLS structures, defaults, deprecated fields, and builder-level constraints for each version.
   - Maintain a source inventory with explicit standalone-node, endpoint, service, and unsupported dispositions.
5. **Fixtures and acceptance**
   - Separate positive and negative fixtures by version.
   - Include cross-version rejection tests for every version-only field discovered.
   - Run focused structured importer tests, feature-combination tests, formatting, full workspace tests, and warning-denied Clippy.
   - Validate representative generated source fixtures with the exact native binaries for v1.14.10 and v1.15.0-beta.4. Native validation is a separate acceptance gate from Rust parser tests.

## Initial repository findings

- The structured crate now has shared `sing-box-core` and independent `sing-box-1-14` / `sing-box-1-15` feature tracks, an explicit `SingBoxVersion` parse API, and a `SingBoxJsonImporter` adapter for version-selected `ImportDocument` creation. The 1.14 and 1.15 importer instances use distinct IDs and can coexist. The facade's version-only builds require explicit registration; the legacy `sing-box` feature and `StructuredJsonImporter` remain backward-compatible.
- The TLS validator now receives the selected schema version: outbound `certificate_sha256` is rejected under 1.14.10 and accepted under beta4; legacy boolean `fragment` and `record_fragment` handling follows each tagged core's behavior.
- Version-specific bind-address validation now distinguishes 1.14 IP-only strings from beta4 IP-or-prefix strings. The generic dial-field validator remains shared; the versioned address check is applied to sing-box profile trees and direct outbound parsing.
- The beta-only `connection_rotation_interval` field is now gated for Naive outbound and shared HTTP-client options. Further protocol-specific field and nested option audits remain open.
- Root `endpoints` are archived as profile metadata, but the current root endpoint checks are shallow and do not constitute full schema validation.
- Existing parser coverage for ShadowTLS, SSH, Snell, TLS, OpenVPN and WireGuard is a starting point for the version-by-version audit, not a declaration of full parity.

## Acceptance state

- [x] Shared/version-specific feature topology, explicit versioned parse API, importer adapter and distinct per-version registry IDs (maintainer verification pending).
- [ ] 1.14.10 TLS schema independently validated (initial certificate pin and fragment version gates implemented; maintainer verification pending).
- [ ] 1.15.0-beta.4 TLS schema independently validated (initial certificate pin and fragment version gates implemented; maintainer verification pending).
- [x] Version-gated dialer bind-address schema (implementation and regression committed; maintainer verification pending).
- [ ] Complete nested endpoint/profile schema validation (beta-only endpoint registry names are version-gated and full objects archived; nested IKEv2/SSTP/MASQUE schema checks remain open).
- [x] Compare exact tagged outbound/endpoint/inbound/service/DNS registries and reject unsupported/non-mappable outbound names (implementation and regression committed; maintainer verification pending).
- [x] Add positive/negative native fixture instructions for both exact versions in [SING_BOX_NATIVE_VALIDATION.md](SING_BOX_NATIVE_VALIDATION.md); execution remains pending.
- [ ] Maintainer Rust validation across isolated 1.14, isolated 1.15, both-version and all-feature builds.
- [ ] Native v1.14.10 validation.
- [ ] Native v1.15.0-beta.4 validation.


## 2026-12-23 implementation batch — nested DNS transport baseline

The first nested DNS batch now validates the common transport schemas against the pinned option/dns.go definitions for both tracks:

- TCP and UDP remote transports: strict type/tag/server/port/dialer field admission.
- TLS transport: remote dialer fields plus the version-aware outbound TLS schema.
- HTTPS transport: TLS plus path, method and HTTP-header shape checks.
- Hosts transport: listable hosts paths and predefined domain-to-IP mappings.
- Local transport: dialer options, prefer_go, and listable neighbor_domain.
- mDNS transport: local fields plus listable interface selectors.
- FakeIP transport: IPv4/IPv6 prefix validation.
- Nested DNS transport bind addresses use the selected version's 1.14 IP-only versus 1.15 IP-or-prefix rule.

DNS root fields and optimistic cache are still validated as before. DNS rule entries remain object-shape-only in this batch. The platform/build-integrated transports (resolved, QUIC, DHCP, Tailscale, OpenConnect, OpenVPN) currently have explicit registry-name admission but still need dedicated nested schema validators. The 1.15-only IKEv2 and SSTP DNS transport registrations are not yet enabled by the importer. These are open follow-up items, not complete DNS parity.

Regression tests now exercise valid and invalid TCP, UDP, TLS, HTTPS, hosts, local, mDNS and FakeIP transport shapes, plus version-specific bind-address behavior. Commits: 5ab3a1ab, cde5759e, 1dfcfad1, 2c53413c. Maintainer verification pending.

### 2026-12-23 compiler-feedback correction

The active nested-DNS/schema implementation received a compile-correction commit on main (`8c5caa653d065472901ba1a1bb0f3f5024b2044b`). It repairs the invalid DNS port/list predicate, the route-match versioned allowlist's mismatched fixed-array lengths, parent-module visibility for the route-options validator, the Go-duration helper argument, and a missing comma in the REALITY short-ID match. This is not a schema-completion or verification milestone. The nested DNS transport batch and subsequent SB-2 work remain in progress; maintainer feature-matrix tests, workspace checks, Clippy, and native checks remain pending.
