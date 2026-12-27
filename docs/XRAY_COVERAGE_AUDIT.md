# Xray v26.11.9 importer coverage audit

**Audit date:** 2026-12-27  
**Upstream pin:** XTLS/Xray-core `v26.11.9`, peeled commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`  
**Importer code:** `crates/proxy-import-structured/src/xray.rs` and Xray integration in `crates/proxy-import-structured/src/lib.rs`  
**Latest implementation/evidence commits:** `3e7d32e2` (code/tests), `b5f14f70` (XR-7/XR-8 evidence docs).

## Audit conclusion

The implementation has complete source-field coverage **within its declared constrained outbound-to-`ProxyNode` projection** for the supported Xray v26.11.9 outbound, stream, TLS/REALITY, FinalMask, socket-option, and outbound-envelope surfaces. The audit found no missing registered field in those accepted schemas that is silently dropped: values are normalized, retained under source-specific keys, rejected by an explicit allowlist/constraint, or explicitly classified as native-only/environment-dependent.

This is **not complete Xray configuration support**. The importer does not execute or archive the complete Xray profile, does not import inbounds/routing/DNS/policy/services/observatory/reverse/API/geodata sections, and deliberately does not flatten special-purpose outbounds or multi-endpoint graphs into a single proxy node. It also does not imply Proxyctl runtime-adapter support for retained source-specific values.

## 1. Exact outbound registry reconciliation

The pinned `outboundConfigLoader` in `infra/conf/xray.go` registers 15 identifiers:

| Pinned outbound identifier(s) | Importer disposition | Reason / behavior |
|---|---|---|
| `vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http` | Parsed as `ProxyNode` | Dedicated protocol-specific field allowlists, required-field/type checks, endpoint/user cardinality checks, and source-specific preservation. |
| `hysteria` | Parsed as `ProxyNode` | Only version 2; requires address/port and the separate `hysteria` stream transport; transport auth becomes the node secret. |
| `masque` | Parsed as `ProxyNode` | Dedicated address/port and IP-literal `remoteDNS` validation; paired MASQUE transport settings are separately validated. |
| `direct`, `freedom` | Skipped | Same Freedom config; validates relevant envelope/strategy semantics but is not a remote proxy node. |
| `block`, `blackhole` | Skipped | Same blackhole config; special-purpose outbound. |
| `loopback` | Skipped | Special-purpose outbound, not a remote proxy node. |
| `dns` | Skipped | DNS outbound semantics are not represented by `ProxyNode`. |
| `wireguard` | Skipped | Device/tunnel, interface-address, peer, routing and DNS semantics cannot be faithfully represented by one server/port node. |

The eight parsed identifiers are exactly the parser allowlist. The seven skipped identifiers remain visible through static skipped-outbound diagnostics. `hysteria2`, `hy2`, `socks5`, SSR, TUIC, AnyTLS, Naive and other shared-mapper aliases are not Xray outbound registry entries and are not admitted by the Xray-specific parser. Xray Hysteria v2 is the `hysteria` outbound identifier with `version: 2`, not a separate `hysteria2` identifier.

Supported nested `vnext`/`servers` forms are intentionally constrained to one endpoint. VLESS and VMess require exactly one nested user; SOCKS/HTTP allow at most one; other supported server forms do not accept a nested users array. Multiple servers/users are rejected rather than silently selecting the first. Selected flattened legacy forms are supported where implemented.

## 2. StreamConfig and transport registry

The parser's `valid_xray_stream_settings_envelope` allowlist matches the pinned `StreamConfig` JSON members: `address`, `port`, `network`, `method`, `security`, `finalmask`, `tcpSettings`, `rawSettings`, `kcpSettings`, `tlsSettings`, `realitySettings`, `wsSettings`, `grpcSettings`, `httpupgradeSettings`, `xhttpSettings`, `splithttpSettings`, `hysteriaSettings`, `masqueSettings`, `xdriveSettings`, and `sockopt`. The pinned struct has no `httpSettings` member; that name is rejected and older documentation listing it as accepted was stale.

| Pinned transport name / aliases | Importer handling |
|---|---|
| RAW/TCP: `raw`, `tcp` | Accepted; `rawSettings`/`tcpSettings` alias and TCP header schema validated. |
| WebSocket: `ws`, `websocket` | Accepted; headers, path/host and source fields validated/preserved. |
| mKCP: `kcp`, `mkcp` | Accepted; typed settings, ranges, header and seed validated/preserved. |
| gRPC: `grpc` | Accepted; typed fields, integer bounds and upstream clamping/default behavior reconciled. |
| HTTPUpgrade: `httpupgrade` | Accepted; typed settings and headers validated/preserved. |
| XHTTP/SplitHTTP: `xhttp`, `splithttp` | Accepted; aliases, selected settings, `Extra` merge/precedence, `Int32Range`, xmux, h2Params, builder constraints and recursive `downloadSettings` StreamConfig are validated. |
| Hysteria: `hysteria` | Accepted only for the Hysteria v2 outbound path; transport version/auth/UDP idle timeout/masquerade and TLS requirements are checked. |
| MASQUE: `masque` | Accepted only with MASQUE outbound; host/path/header/auth/WARP/xmux structure and TLS pairing are checked. |
| XDrive: `xdrive` | Accepted only with VLESS outbound; service/S3/template fields, XDrive-specific cross-fields, H3/ALPN/FinalMask constraints and outbound mux prerequisites are checked. |
| Removed/unknown: `http`, `h2`, `h3`, `quic`, `xtls`, unknown names | Rejected. `method` takes precedence over legacy `network`, matching `StreamConfig.Build`. |

Selected transport settings only are accepted. Unknown fields, malformed selected settings, simultaneous XHTTP aliases, and settings objects belonging to a non-selected transport fail closed. Nested `downloadSettings` is recursively validated with bounded depth; effective SplitHTTP `Extra` replacement semantics are followed.

## 3. TLS, REALITY, and ECH

- TLS field allowlists and Build-facing types cover certificate entries, certificate/key strings and paths, server name, ALPN and `fromMitm` constraints, fingerprint registry/default behavior, min/max version strings, cipher suites, curve preferences, session/root/SNI flags, pin/name-verification strings, ECH server-key Base64, ECH config-list string admission, and `echSockopt`.
- The legacy/debug TLS `show` key is an intentional compatibility extension for embedded client exports: it is not a field in the pinned `TLSConfig` struct, but is type-checked and retained source-specifically. `allowInsecure: true` is rejected because the pinned TLS builder treats it as a removed feature.
- REALITY is restricted to the outbound/client field subset. Fingerprint defaults/registry, password/publicKey alias behavior, 32-byte public key, short-ID hex, SpiderX path, ML-DSA-65 verification material, and transport compatibility are checked. Conflicting nonempty aliases are an intentional stricter importer policy; native Xray gives `password` precedence.
- Common TLS fields that map safely are normalized. Advanced TLS and REALITY objects remain in source-specific metadata; parser retention is not adapter support.
- Certificate/key files are not opened; PEM/X.509 chains and key correspondence are not cryptographically validated; ECH DNS is not queried; no TLS or REALITY connection is made.

## 4. FinalMask registry and schemas

The pinned TCP registry has five types: `filter`, `header-custom`, `fragment`, `sudoku`, `xmc`. The UDP registry has ten: `filter`, `header-custom`, `mkcp-legacy`, `noise`, `salamander`, `sudoku`, `xdns`, `xicmp`, `realm`, `udphop`. All 12 unique registered types are present in the direction-aware validator and are checked against the selected settings shape. The `quicParams` object has its own typed/range/enum/bandwidth validation.

Semantic coverage includes bounded byte decoding, custom-transform/noise-expression grammar, filter IP/CIDR and external-reference syntax, XDNS IDNA/name-capacity/EDNS0/resolver parsing, Realm URL/userinfo/STUN parsing, netip-backed address rules, and UDP hop port/range parsing. The complete `finalmask` source object is retained.

Explicit native/environment boundaries: Lua scripts are not compiled by the importer; GeoIP/GeoSite assets and external codes are not loaded; no FinalMask is activated. Native Xray's `xray run -test` matrix covers a valid Lua script and records malformed Lua compilation as a native-only check. XMC texture signature non-emptiness is checked, but the pinned `XMCProfile.Build` does not cryptographically verify that signature.

## 5. Socket options, mux, outbound envelope, and graph

- `sockopt` matches the complete declared `SocketConfig` JSON field allowlist, including signed int32 fields, TCP Fast Open bool/number behavior, strategy enums, nested Happy Eyeballs uint64/uint32 fields, custom socket-option string members, forwarded-address arrays and all remaining declared bool/string fields. It is applied consistently to top-level stream settings, TLS `echSockopt`, and recursive XHTTP download settings. `tproxy` intentionally accepts arbitrary strings because the pinned builder maps unknown values to Off.
- Outbound `mux` validates `enabled`, signed int16 concurrency fields and the case-sensitive `xudpProxyUDP443` values. It remains distinct from transport-level `xmux`; neither is activated.
- Outbound envelope fields `tag`, `sendThrough`, `targetStrategy`, `proxySettings`, `streamSettings` and `mux` are audited. Removed `proxySettings` is rejected. `sendThrough` and `targetStrategy` are preserved as `xraySendThrough` and `xrayTargetStrategy`; Freedom strategy migration/precedence is validated without applying it.
- Profile `dialerProxy` references are resolved against the outbound-only, case-sensitive tag namespace, including forward references and effective nested XHTTP download settings. Duplicate nonempty tags and missing/self references reject; cycles are rejected as an explicit fail-closed importer safety policy (not a claim that native Xray statically rejects cycles). DNS-backed TLS ECH `echSockopt` edges are followed only when the ECH URI path is active.
- `xraySockopt`, `xrayLegacyMux`, `xraySendThrough`, `xrayTargetStrategy`, `xrayTlsSettings`, `xrayRealitySettings`, `xrayXhttpSettings`, `xrayMasqueSettings`, `xrayXdriveSettings`, `finalmask`, and related source-only fields remain inert metadata. No interface binding, socket option, route, DNS, handler, dialer chain, mux, provider or transport is activated.

## 6. Native differential and Rust evidence

`XRAY_NATIVE_VALIDATION.md` records exact binary provenance and 39 synthetic fixtures against the pinned v26.11.9 executable: 5 positive accepts, 13 native-accept/importer-stricter policy comparisons, and 21 native rejects. All 5 positive fixtures were accepted by both native Xray and the importer. Twenty native rejects align with importer reject/skip behavior; invalid Lua script compilation is intentionally native-only. The native VLESS short/padding-only encryption panic is safely rejected by the importer.

Code/test commit `3e7d32e2` has agent-run evidence recorded in the repository: Xray-only tests (138), structured all-features tests (266), workspace all-target/all-feature tests, `cargo fmt --all -- --check`, and warning-denied workspace Clippy passed. On 2026-12-27, the maintainer confirmed the focused Xray tests, structured all-features tests, full workspace tests, formatting check, and warning-denied workspace Clippy all passed locally. XR-6.5–XR-6.7, XR-7 and XR-8 are therefore closed for importer acceptance. This verification does not establish Proxyctl runtime-adapter compatibility or activation.

## 7. Remaining explicit exclusions

- Full Xray root/profile import: inbounds, routing rules, DNS configuration, policy, API, metrics/stats, reverse, observatory/burst observatory, geodata, environment and service lifecycle are not imported as executable configuration.
- Multi-server/multi-user proxy semantics, full endpoint/dependency archival, and Xray WireGuard device/peer/tunnel semantics are not represented by one `ProxyNode`.
- SSR is not registered in the pinned Xray outbound registry.
- Importer unknown-field and explicit-null handling is intentionally stricter than Go JSON decoding in documented cases. Native acceptance does not imply importer acceptance, and importer acceptance does not guarantee native acceptance for native-only checks such as Lua compilation.
- Proxyctl adapter/runtime compatibility is a separate gate. Advanced source-specific options must not be described as runnable merely because they are parsed or retained.

The six deferred capabilities and their proposed ownership/acceptance boundaries are tracked in [`FEATURES.md`](FEATURES.md); they are future roadmap items, not unimplemented fields inside the current constrained importer contract.

## Exact pinned upstream sources

- [Outbound registry and `OutboundDetourConfig`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go)
- [Outbound protocol schemas](https://github.com/XTLS/Xray-core/tree/v26.11.9/infra/conf)
- [StreamConfig and transport registry](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go)
- [Transport schemas/builders](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go)
- [TLS and REALITY schemas/builders](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_security.go)
- [SocketConfig schema/builder](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_sockopt.go)
- [FinalMask registries/builders](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_finalmask.go)
- [Native differential evidence](XRAY_NATIVE_VALIDATION.md)