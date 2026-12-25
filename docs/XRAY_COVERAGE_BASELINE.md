# Xray v26.11.9 coverage baseline — XR-0

**Audit date:** 2026-12-25  
**XR-0 status:** Complete — source pin, parser inventory, stale-status reconciliation, and implementation checklist recorded.  
**Repository snapshot audited:** `hosmaznazfar/proxy-importers` main at `0645b85fec37e4608b0d74b617f29dd72248734a`.  
**Pinned upstream:** `XTLS/Xray-core` tag `v26.11.9`, peeled commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

This document is the current XR-0 baseline. It supersedes earlier Xray statements in the coverage plan, status page, and matrix wherever those historical entries describe work as missing that is now present, or describe parser behavior inaccurately. Historical implementation notes remain useful as history, not as the current inventory.

## 1. Scope and architecture boundary

The importer reads Xray outbound JSON and projects only a constrained standalone proxy-node subset into the core-neutral model. The current Xray path returns parsed nodes and skipped-outbound diagnostics; it does not archive or execute Xray inbounds, routing, DNS, policy, observatory, balancers, services, reverse settings, or multi-object dependencies.

A parsed node, a retained source object, and an Xray-native-valid configuration are three different claims. A source-specific `OptionEntry` is not proof that Proxyctl's adapter can emit or run the setting. No Xray native-binary acceptance is recorded by XR-0.

## 2. Pinned upstream evidence

The Xray tag resolves to commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`. The following exact-tag files were fetched for this baseline:

- `infra/conf/xray.go` — `outboundConfigLoader`, outbound configuration envelope and mux type.
- `infra/conf/transport_internet.go` — `TransportProtocol.Build`, `StreamConfig`, security/transport construction, aliases and cross-field behavior.
- `infra/conf/transport_method.go` — RAW, XHTTP, mKCP, gRPC, WebSocket, HTTPUpgrade, Hysteria, MASQUE and XDrive setting structs/builders.
- `infra/conf/transport_security.go` — TLS and REALITY fields, fingerprint checks, pin handling and security constraints.
- `infra/conf/transport_sockopt.go` — exact socket-option fields and builder behavior.
- `infra/conf/transport_finalmask.go` — TCP/UDP mask registries, nested builders, byte decoding, Lua/noise expression compilation and QUIC parameters.
- `infra/conf/vless.go`, `infra/conf/masque.go`, `infra/conf/hysteria.go` — protocol-specific outbound builders.

Primary source links:
- [Xray v26.11.9 outbound registry](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go)
- [Xray v26.11.9 stream configuration](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go)
- [Xray v26.11.9 transport schemas](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_method.go)
- [Xray v26.11.9 TLS/REALITY](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_security.go)
- [Xray v26.11.9 socket options](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_sockopt.go)
- [Xray v26.11.9 FinalMask](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_finalmask.go)

## 3. Current importer inventory

Implementation files:
- `crates/proxy-import-structured/src/common.rs` — shared protocol-name mapping and credential policy.
- `crates/proxy-import-structured/src/xray.rs` — Xray outbound parser, transport/TLS/REALITY/socket/FinalMask validation and inline regression modules.
- `crates/proxy-import-structured/src/lib.rs` — structured profile traversal, skipped-outbound diagnostics and Xray integration regressions.

### Outbound envelope and cardinality

The current Xray node parser accepts only the root outbound keys `protocol`, `tag`, `settings`, `streamSettings`, and `mux`. It rejects unrecognized root fields, including Xray fields such as `sendThrough`, `proxySettings`, and `targetStrategy`; these are not currently normalized or retained by this path.

For the conventional `vnext` or `servers` form, the parser accepts one server record and at most one user. Multiple endpoints/users are rejected rather than silently selecting the first. A flattened address/port settings form is also accepted for selected protocol cases. Full Xray profile graphs and multi-server semantics are not represented by one `ProxyNode`.

### Xray outbound registry versus importer disposition

The pinned Xray outbound registry contains:
- Standalone proxy/client candidates: `http`, `shadowsocks`, `socks`, `vless`, `vmess`, `trojan`, `hysteria`, and `masque`.
- Non-node or special-purpose entries: `direct`/`freedom`, `block`/`blackhole`, `loopback`, `dns`, and `wireguard`.

Current parser mapping/disposition:
- Implemented parser paths exist for VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, Hysteria v2, and MASQUE client outbounds.
- Trojan non-empty `flow` is rejected to match the pinned builder.
- Shadowsocks method validation covers the documented AEAD and Shadowsocks 2022 names in the current allowlist.
- Hysteria requires outbound `version: 2`, address and port; its separate `hysteriaSettings` requires version 2 and carries authentication, UDP idle timeout and masquerade settings.
- MASQUE client settings require address and port; optional `remoteDNS` is checked as an array of IP literals and retained under `xrayRemoteDNS`. This does not imply MASQUE adapter support.
- WireGuard is deliberately rejected as a standalone node: its interface and peer model cannot be represented faithfully by one endpoint/credential tuple.
- `tuic`, `anytls`, `naive`, `wireguard`, and `juicity` are explicitly rejected by the parser.
- SSR has no Xray outbound registry entry and no dedicated Xray mapping in the current shared protocol mapper.
- **XR-1 closed the alias bug found in XR-0:** `common::proto` still maps `hysteria2`/`hy2` for other formats, but the Xray parser now applies its own outbound allowlist and rejects those aliases (as well as `socks5`).

### Current transport handling

The current `parse_xray_stream_settings` allowlist includes `network`, `method`, `security`, `finalmask`, `tcpSettings`, `rawSettings`, `kcpSettings`, `tlsSettings`, `realitySettings`, `wsSettings`, `grpcSettings`, `httpSettings`, `httpupgradeSettings`, `xhttpSettings`, `hysteriaSettings`, and `sockopt`.

Current method normalization accepts:
- `tcp` / `raw` → RAW
- `ws` / `websocket` → WebSocket
- `kcp` / `mkcp` → mKCP
- `grpc`
- `httpupgrade`
- `xhttp`
- `hysteria`

Both `method` and legacy `network` are accepted when equal; conflicting aliases reject. Current code does **not** admit the pinned source's `splithttp`, `masque`, or `xdrive` method spellings. It also does not admit the source's `splithttpSettings`, `masqueSettings`, or `xdriveSettings` fields.

The pinned source additionally recognizes `xhttp`/`splithttp`, `xdrive`, and `masque`; its `StreamConfig` includes both `xhttpSettings` and legacy `splithttpSettings`, plus `masqueSettings` and `xdriveSettings`. Xray's current source also treats `http`, `h2`, and `h3` as removed transport names and `quic` as removed. The old status wording that calls legacy HTTP/H2 a supported current importer transport is stale: the current parser's method normalizer rejects those values. `httpSettings` remains in the parser's field allowlist but there is no accepted `http` method branch.

Current implemented transport subsets:
- RAW/TCP: current `rawSettings` and legacy `tcpSettings` are mutually exclusive; typed header-authenticator validation and full source-object preservation exist.
- WebSocket: host/path/headers/proxy-protocol/heartbeat plus compatibility early-data fields are checked and the source object is retained.
- gRPC: service/authority/user-agent, booleans and signed-int32 settings are checked and the source object is retained.
- HTTPUpgrade: host/path/header/proxy-protocol subset is checked and retained.
- mKCP: selected tuning values, bounds/default relationships and source object are checked/preserved; removed legacy fields are rejected.
- XHTTP: documented direct fields, ranges, selected nested xmux fields and source-object preservation exist. `downloadSettings` currently receives only an object-shape check; nested download transport semantics are not yet recursively validated. `extra` and other opaque source fields remain archival data, not normalized runtime support.
- Hysteria: separate v2 transport settings are validated and retained for the Hysteria outbound.
- No current MASQUE transport or XDrive transport parser branch exists.

### Security, socket and FinalMask

- TLS and REALITY have substantial v26.11.9-pinned validation. Current TLS pin/name fields are scalar comma-separated strings; `allowInsecure: true` is rejected as removed by the Xray builder. Advanced TLS settings are retained in `xrayTlsSettings` after the current allowlist/type checks. REALITY client password/publicKey alias handling, fingerprint, short ID, SpiderX and ML-DSA verification checks are implemented. Certificate files/PEM chains are not loaded or cryptographically checked.
- `sockopt` is **not wholly opaque at the parser boundary**: current `valid_xray_sockopt` validates the documented selected field types, signed-int32 bounds, domain/address-port strategy enums, Happy Eyeballs nested fields, custom socket-option string members and trusted-X-Forwarded-For string arrays. The complete object is retained as `xraySockopt`. This is not authorization to apply privileged/network-mutating settings and does not establish adapter support.
- FinalMask validates the v26.11.9 TCP/UDP registries and selected nested schemas for `filter`, `header-custom`, `fragment`, `sudoku`, `xmc`, `mkcp-legacy`, `noise`, `salamander`, `xdns`, `xicmp`, `realm`, and `udphop`, plus QUIC parameter structure and selected builder constraints. It retains the full object. Remaining gaps include Lua compilation, noise expression parsing, custom byte-payload decoding, full XDNS IDNA/domain/resolver URL semantics and XMC texture signature verification. Structural importer validation is not full native builder validation or runtime support.

## 4. XR-0 reconciliation corrections

The following earlier statements are superseded by this baseline:
1. Earlier coverage matrix prose said Xray Hysteria and MASQUE were missing. Both client paths now exist in `xray.rs`; Hysteria v2 is split between outbound and transport settings, and MASQUE is a dedicated address/port outbound.
2. Earlier status prose described Xray `sockopt` as wholly opaque. It is preserved source-specifically, but the current parser performs a meaningful typed/enum/range validation subset.
3. Earlier status prose described legacy HTTP/H2 transport as accepted. Current method normalization rejects `http` and `h2`; upstream also rejects `h3` and `quic`.
4. The current importer remains deliberately narrower than the Xray outbound registry and `StreamConfig`. In particular, MASQUE transport, XDrive, SplitHTTP aliases/settings, outbound reference/dial fields, and full profile graph semantics are not implemented.
5. XR-1 closes the shared-mapper `hysteria2`/`hy2` alias leak with an Xray-specific allowlist; `socks5` is rejected as a non-native Xray alias as well.

## 5. Remaining implementation and acceptance checklist

| Phase | Scope | XR-0 baseline decision |
|---|---|---|
| XR-1 | Outbound registry and per-protocol schemas | Reconcile every pinned outbound registry entry, reject non-native aliases (especially `hysteria2`/`hy2`), audit required/optional fields, credentials, aliases, defaults, one-server/one-user limits and mux. |
| XR-2 | Transport registry and schemas | Close every current/legacy method alias and transport object against `StreamConfig`; audit RAW/TCP, WS, gRPC, HTTPUpgrade, mKCP, XHTTP, SplitHTTP alias, Hysteria, MASQUE and XDrive. |
| XR-3 | TLS, REALITY and ECH | Re-audit all TLS/REALITY fields and builder cross-field constraints, fingerprints, pins, cert sources, ECH and security/method compatibility. |
| XR-4 | FinalMask completeness | Compare every registered TCP/UDP mask and nested builder; implement semantic parsers where safe or classify them as preserved-only with explicit limits. |
| XR-5 | Advanced stream settings | Add/audit `splithttpSettings`, `masqueSettings`, `xdriveSettings`, nested download settings, h2 parameters and unknown/malformed object behavior. |
| XR-6 | Socket options and cross-references | Audit `sockopt`, ECH socket options, `mux`, `dialerProxy`, `sendThrough`, `proxySettings`, `targetStrategy`, and references/graph boundaries. |
| XR-7 | Native Xray validation | Add a separate exact-binary procedure and run positive/negative fixtures with the pinned v26.11.9 executable; record binary hash/provenance and native-only semantics. |
| XR-8 | Final differential acceptance | Reconcile source, Rust tests, native results, diagnostics, docs and matrix; close only when all classifications and evidence agree. |

XR-0 is an inventory/documentation phase only. It does not waive the separate sing-box SB-7.8 acceptance gate, and it does not authorize implementation claims or Xray native-validation claims. XR-1 implementation should begin after XR-0 review and the existing Sing-box native acceptance gate is closed.

## 6. Verification state

The repository history/status records maintainer-reported focused Xray tests, formatting, full workspace tests and warning-denied Clippy for the existing batches. XR-0 did not run Cargo commands and does not independently verify those reports. No exact Xray native binary, binary digest, or native `xray run -test` result has been recorded in this baseline.


## 7. XR-1 implementation checkpoint — outbound registry and first protocol schemas

**Status:** COMPLETE — maintainer reported the Xray-only feature tests, all-features structured tests, embedded NapsternetV tests, workspace tests, formatting and warning-denied Clippy passed.

The parser now admits only the pinned Xray client outbound identifiers `vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http`, `hysteria`, and `masque`. The shared mapper aliases `hysteria2`, `hy2`, and `socks5` are rejected on the Xray path. Non-node entries `direct`, `freedom`, `block`, `blackhole`, `loopback`, `dns`, and device-level `wireguard` are not converted into ProxyNode records.

The six conventional outbound families now use per-protocol root/server/user allowlists, enforce single-server cardinality, enforce one VLESS/VMess user and at most one optional SOCKS/HTTP user, reject malformed nested users, and type-check `level` against source integer widths. VLESS requires supported Encryption (`none` or tagged ML-KEM form), validates the v26.11.9 Flow allowlist and follows Xray's UUID parser behavior. VMess `experiments` is retained. HTTP outbound `headers` is validated as a string map and retained as `xrayHttpHeaders`. Source `email` and `level` metadata are retained as `xrayEmail` and `xrayLevel`.

Legacy root `mux` validates JSON field types and signed-int16 concurrency values and is retained as `xrayLegacyMux` for the adapter boundary. The pinned outbound builder does invoke `MuxConfig.Build`; full defaulting and `xudpProxyUDP443` enum parity, plus XDrive mux constraints, remain XR-6. Existing VLESS integration fixtures were corrected to include required `encryption: "none"` where their assertions exercise transport/security or other independent fields.

Regression tests cover the alias leak, special-purpose/non-node outbound rejection, VLESS ID/Encryption/Flow, protocol-specific key/user validation, metadata, VMess experiments, HTTP headers and mux. This earlier pending statement is superseded: the maintainer subsequently reported all XR-1 focused and workspace checks passed. VLESS advanced fields are now schema-checked and preserved; native Xray validation remains XR-7. Legacy VMess `alterId` is now retained as `xrayLegacyAlterId`, not normalized as active `aid`. Native Xray validation remains XR-7.


**XR-1 follow-up:** the VMess `alterId` compatibility field is retained as `xrayLegacyAlterId` only; it is not emitted as generic `aid`, because the pinned Xray VMess account struct does not define it. VLESS now requires supported Encryption and validates the tagged Flow values. The remaining VLESS advanced fields `seed`, `reverse`, `testpre`, and `testseed` are not accepted by this standalone projection.

**XR-1 VLESS advanced-field follow-up:** flattened `seed`, `reverse`, `testpre`, and `testseed` are now validated and retained as `xrayVlessSeed`, `xrayVlessReverse`, `xrayVlessTestPre`, and `xrayVlessTestSeed`. Reverse sniffing uses a strict tagged field/type allowlist. These are source-specific preservation entries; no runtime adapter support is implied.

**XR-1.5 follow-up:** root `tag` type is checked; VLESS Reverse sniffing `destOverride` values are validated against the pinned protocol-name enum; legacy VMess `alterId` is preserved source-specifically in flattened and nested user forms; VLESS/SOCKS server/user cardinality regressions are present. Maintainer-local test/fmt/Clippy verification subsequently passed, closing XR-1.

VMess `experiments` is retained as `xrayVmessExperiments` to avoid treating this Xray-specific account field as a generic runtime option.

**Local-test correction (2026-12-25):** the Xray-only test run revealed un-gated Sing-box tests and a Hysteria v2 regression introduced during XR-1 refactoring. Sing-box-only tests are now gated by `sing-box-core`, Hysteria v2 parsing is restored (auth remains optional), and legacy mux assertions now use `xrayLegacyMux`. The Xray-only dependency graph also makes `url` optional under the Sing-box feature. The maintainer must rerun the focused and workspace checks; the maintainer subsequently reported the focused and workspace checks passed, closing XR-1.


## XR-1 closure and XR-2 transport update — 2026-12-25

XR-1 is now maintainer-verified: the maintainer reported the Xray-only feature tests, all-features structured tests, embedded NapsternetV tests, workspace tests, formatting and warning-denied Clippy passed after the follow-up fixes.

The first XR-2 increment is committed and awaits maintainer verification. It adds case-insensitive transport normalization, the full registered method alias set, `splithttpSettings` alias handling, selected settings-object checks, MASQUE/XDrive transport pairing, Hysteria/MASQUE TLS requirements, REALITY transport restrictions, and XDrive VLESS encryption/Flow/TestPre checks. MASQUE/XDrive settings are preserved under source-specific keys; deep nested schemas remain XR-5. The previous XR-0 statement that these transport methods/settings were wholly missing is superseded by this checkpoint.

**Mux source correction:** the exact v26.11.9 outbound builder does consume `MuxSettings` and calls `MuxConfig.Build()`; the earlier statement that outbound mux is ignored was incorrect. The importer currently preserves mux source-specifically and checks integer widths, but exact enum/defaulting and XDrive mux constraints remain XR-6.
