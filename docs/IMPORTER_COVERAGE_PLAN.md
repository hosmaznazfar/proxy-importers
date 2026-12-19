# Importer coverage completion plan

**Status:** Audit and coverage planning in progress  
**Last reviewed:** 2026-12-19  
**Scope:** `proxy-importers` format parsing, core-neutral normalization, diagnostics, fixtures, and published crate releases. Proxyctl owns runtime-core compatibility, native configuration, validation, activation, and lifecycle.

This document is the working plan for completing and accurately documenting importer coverage across the source formats and runtime ecosystems relevant to Proxyctl. It supplements the existing importer implementation/status documents; it does not replace their history or declare every listed protocol universally supported.

## 1. Architecture boundaries — fixed decisions

- `proxy-importers` owns source-format detection, decoding where licensed and documented, parsing, normalized core-neutral protocol/node/profile data, import reports, and importer tests.
- Importers must not depend on Proxyctl, Concord, sing-box, Xray, Mihomo, or any other destination runtime. Source-format parsers may understand a source application's schema, but must not make destination-core compatibility decisions.
- Proxyctl owns per-core adapters, capability profiles, compatibility outcomes, native config generation and validation, launch arguments, core installation/version lifecycle, activation, stop, and recovery.
- Adding a runtime core must not create a core-specific importer. Add or extend a source importer only when a source format requires it.
- A protocol being recognized, parsed, or represented in the shared model does not mean every field is normalized or every runtime supports it.
- Never silently discard a meaningful source setting. Preserve it in a typed normalized field, a structured/repeated `OptionEntry`, or profile-level data; otherwise report a specific loss/unsupported diagnostic or reject the affected entry.
- Keep secrets out of diagnostics, fixtures, progress documents, and logs. Regression fixtures must be redacted or synthetic and must not weaken authentication/lock protections.
- Preserve the existing static importer registry and Cargo feature gates. No dynamic plugin system is planned.

See also Proxyctl's [Multi-core expansion plan](https://github.com/hosmaznazfar/proxyctl/blob/main/docs/CORE_EXPANSION_PLAN.md) for runtime-core sequencing and acceptance.

## 2. Baseline: existing implementation and known limits

The following is an inventory baseline, not a claim that the work is finished. The detailed, evolving source of implementation facts remains [FORMAT_STATUS.md](FORMAT_STATUS.md); architecture boundaries are described in [ARCHITECTURE.md](ARCHITECTURE.md).

### Existing importer families

- Share links and subscriptions, including common VLESS, VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, TUIC, AnyTLS, SOCKS, HTTP, NaiveProxy, WireGuard, and Mieru paths. Generic URL-shaped preservation exists for several less common schemes, but generic preservation is not a dedicated protocol schema.
- Structured sing-box JSON, Xray JSON, and SIP008 JSON importers.
- Mihomo/Clash YAML proxy-list importer.
- OpenVPN client-profile parser and WireGuard/AmneziaWG configuration parsers.
- Mobile-format importers with format-specific partial/broad support and explicit unsupported generations/lock states.

### Existing shared-model properties

- The model already has a broad protocol enum and structured `OptionEntry` values capable of retaining repeated keys and nested JSON values.
- `ProxyNode.options` is a convenience map and can be lossy for repeated keys or structured values; new work must preserve the richer option-entry representation.
- `ImportDocument` can carry both nodes and an optional `ImportedProfile`; Proxyctl currently persists normalized node records only and reports profile-level data it does not persist. Full profile execution/persistence is not implied by importer parsing.
- Existing importers deliberately reject unknown or unrepresentable fields in many paths. Keep this fail-closed behavior while widening explicitly understood schemas.

### Known pending items carried forward

These are retained from the current format status and prior implementation notes; they are not silently closed by this plan:

- NapsternetV: NPVTSUB1 framing/generation remains unsupported; NPVS Gen-2 key method 2 is diagnosed but not decoded; AppKey and recipient-private-key unlock paths remain unsupported; producer-signature and optional content-digest verification remain outstanding; genuine device-produced fixture confirmation remains outstanding for the implemented NPVT1 legacy layout.
- NPV Tunnel `.npv4`/`.inpv`: detection only; no verified/licensed decoder or authorized fixture.
- HA Tunnel Plus: partial user-passphrase decoder; active lock metadata and app-specific SSH/payload settings are not mapped; genuine device-produced fixture is outstanding.
- HTTP Injector: partial support for the documented/unlocked embedded JSON/share-link subset; locked/device-bound exports and SSH/custom settings remain unsupported; genuine fixture is outstanding.
- HTTP Custom: broad practical support for tested formats, but uncommon payload/server settings and some legacy slot semantics remain unresolved; protected profiles must remain rejected.
- TLS Tunnel, DARK TUNNEL VPN, and ZIVPN: generic cleartext/detection paths only where documented; encrypted formats remain unresolved because version/key semantics or licensing/fixtures are insufficient.
- OpenVPN: continue real-world `.ovpn` verification and preserve explicit conversion limits.
- Mobile importer sample failures: preserve each newly supplied, secret-redacted failure as a regression fixture with the exact skipped-entry/error reason. Previously reported success percentages are sample-specific observations, not compatibility guarantees.
- Full source-profile preservation and consumer persistence (groups, routing, DNS, providers, inbounds/listeners, and profile dependencies) remain a separate capability; do not flatten them into standalone nodes.
- Generic URI support for Snell, ShadowTLS, SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku, OpenVPN/OpenConnect, DNSTT, VayDNS, MasterDNS, ping-tunnel, and chain labels must not be described as complete dedicated protocol import support unless a schema and fixtures prove it.

## 3. Coverage audit and implementation sequence

### Step 0 — Establish a versioned evidence baseline

- [x] Record the initial source applications/formats and upstream runtime versions in scope, with checked date and authoritative documentation/release links; mobile-exporter generation versions remain explicitly unknown/pending.
- [x] Treat sing-box 1.14.10 as the current stable version audited on 2026-12-19. Do not label it LTS unless the upstream project explicitly does so.
- [x] Keep sing-box 1.15 prerelease features in a separate forward-looking column; do not mark them stable 1.14 capabilities.
- [x] Record Xray v26.11.9 and distinguish Xray JSON from v2rayN share-link/source-format behavior. Do not use “V2Ray” as a synonym for every Xray or v2rayN feature.
- [x] Record Mihomo v1.19.34 and v1.19.29 version-specific evidence separately; never infer one version's acceptance from another.
- [ ] For each source format, complete the distinction between official schema support, parser implementation, fixture coverage, and successful native validation; the preliminary matrix identifies where evidence is still missing.

**Deliverable:** [IMPORTER_COVERAGE_MATRIX.md](IMPORTER_COVERAGE_MATRIX.md) contains the dated source/version evidence table, upstream links, preliminary protocol classifications, and field-level audit checklist. This is a draft for maintainer review; it is not final acceptance.

### Step 1 — Build the protocol and field coverage matrix

- [x] Inventory every protocol in the shared `Protocol` enum and the recognized share-link aliases in a preliminary matrix.
- [x] Add preliminary per-protocol classifications for sing-box JSON, Xray JSON, Mihomo YAML, and share links.
- [ ] Complete equivalent field/generation classifications for SIP008, OpenVPN, WireGuard/AmneziaWG, and each mobile format.
- [ ] Track field-level coverage separately from protocol-level presence: credentials, TLS/REALITY/ECH, transports, mux, obfuscation, plugins, UDP behavior, port hopping, peer/profile sections, and protocol-specific extension objects.
- [ ] Record source-version gates and native-core-version gates separately.
- [ ] Include importer diagnostics and fixture/native-validation evidence for every claimed supported or unsupported case.
- [x] Identify where a field is currently lost, flattened, ambiguously typed, or preserved only in a profile archive that Proxyctl does not yet apply to active runtime behavior.

**Deliverable:** initial draft created at [IMPORTER_COVERAGE_MATRIX.md](IMPORTER_COVERAGE_MATRIX.md). It is not yet complete: per-source field classifications, fixtures, and native-validator evidence remain pending. No “full coverage” label without field-level evidence.

### Step 2 — Audit and improve the shared normalized model

- [x] Perform the structural comparison against `proxy-import-model` types, `Transport`, `OptionEntry`, `ImportedProfile`, and `SecretString`.
- [x] Trace Proxyctl import integration: non-empty profile sections and provenance are archived separately; active runtime behavior still uses normalized node entries.
- [x] Record that `Transport` is not embedded in `ProxyNode` and does not currently derive serde serialization/deserialization.
- [x] Record that `SecretString` redacts `Debug` output but transparent serde does not encrypt serialized values.
- [ ] Add missing normalized fields only when they are genuinely core-neutral and needed by more than one source format or consumer.
- [ ] Preserve nested objects, arrays, repeated parameters, ordering where semantically meaningful, and profile-level sections without forcing them into the flat options map.
- [ ] Define normalization rules for aliases, defaults, booleans/numbers/strings, endpoint/port semantics, and conflicting duplicate fields.
- [ ] Keep protocol-specific data namespaced where a universal field would be misleading; document provenance and whether a value is normalized or source-native.
- [ ] Add serialization/backward-compatibility tests before changing public model contracts. If a published public crate needs a breaking change, plan a semver-compatible release strategy rather than silently changing the contract.

**Acceptance:** no source setting is silently lost by model conversion; consumers can distinguish normalized values from preserved source-specific extensions.

### Step 3 — Close structured importer gaps

Work from the coverage matrix, in small format-specific increments:

- [ ] **sing-box JSON:** verify the complete stable 1.14.10 outbound schema against the parser. A narrow standalone ShadowTLS outbound path is implemented and maintainer-verified for versions 1–3, optional v2/v3 password and nested TLS; remaining dial-field/outer-proxy variants are not claimed. A dedicated SSH parser path is implemented and maintainer-verified for password/private-key authentication, host-key and algorithm preferences, with strict root-field validation; targeted tests, workspace tests and Clippy passed. The next focused gap is Snell: strict v4/v6 schema validation and preservation of userkey/reuse/network/obfuscation/shaping fields are implemented; the maintainer reports the targeted Snell test, full workspace tests and Clippy all passed. Continue auditing OpenVPN, OpenConnect, dial fields and other stable protocol/config fields against upstream docs. The sing-box 1.14.10 outbound TLS audit found that client `certificate_sha256` pins were preserved opaquely without a dedicated type check; they are now validated as a string or string array while remaining preserved as `tls_certificate_sha256`, with focused positive/negative tests pending maintainer verification. Keep MASQUE and Tailcat/other prerelease-only capabilities out of the 1.14.10 stable claim unless the version evidence changes. Treat Tor/internal/service outbounds separately if they do not fit the standalone-node model.
- [ ] **Xray JSON:** compare all documented outbound protocols and stream settings with the parser. Audit Hysteria, WireGuard, and MASQUE gaps identified in the initial review; confirm Trojan and Shadowsocks handling; explicitly classify unsupported protocols such as SSR rather than inferring them from other clients. Audit RAW/TCP, XHTTP, mKCP, gRPC, WebSocket, HTTPUpgrade, Hysteria/MASQUE transports, TLS, REALITY, FinalMask, and socket options field by field. The TLS/REALITY audit against Xray v26.11.9 is now complete for the implemented subset: comma-separated scalar pin/name fields, removed `allowInsecure: true`, opaque advanced TLS fields, and compatibility-only opaque `show`; the maintainer reports the focused regressions, embedded NapsternetV import, structured tests, formatting, full workspace tests and warning-denied Clippy passed. The XHTTP and FinalMask audit is pinned to the exact v26.11.9 source schema. `xhttpSettings` normalizes host/path/mode and accepts the documented direct fields (headers, XPadding, uplink HTTP/data placement and chunking, session/sequence placement, no-GRPC/no-SSE flags, stream-up limits, server header limits, xmux, nested downloadSettings and h2Params), validating their supported types/ranges and retaining the complete object as `xrayXhttpSettings`. The maintainer reports focused, structured, formatting, workspace and warning-denied Clippy checks passed. FinalMask validates root keys, TCP/UDP arrays, direction-specific registered mask types, and QUIC parameter keys/types, congestion/BBR enums, decimal bandwidth units/minimums, and source-defined numeric ranges. Nested settings schemas now cover every registered v26.11.9 mask type with field allowlists, structural types and selected builder constraints; remaining semantic gaps are explicitly tracked (Lua/noise-expression compilation, custom packet/transform decoding, full XDNS IDNA/domain/resolver URL parsing, and XMC texture-signature verification). The complete source object remains preserved. This is not runtime support. The source audit is pinned to `infra/conf/transport_finalmask.go`, `infra/conf/common.go`, `infra/conf/transport_security.go`, and the relevant FinalMask package schemas at tag `v26.11.9`. No Proxyctl runtime support is implied. The FinalMask envelope and QUIC numeric-bound regressions are maintainer-verified; the focused test, formatting, full workspace tests and warning-denied Clippy passed. The bandwidth parser/boundary regressions are maintainer-verified; the maintainer reports the focused regression, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Nested per-mask settings validation for all registered types is maintainer-verified: the focused FinalMask regression, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. A follow-up Clippy-only correction (`1982bc5c`) replaced manual prefix slicing and `map(...).flatten()`; the maintainer reran the full check set successfully.

| 2026-12-19 | Step 3 | Added Xray FinalMask QUIC receive-window, idle-timeout, keepalive and incoming-stream numeric bounds from the v26.11.9 `QuicParamsConfig.Build()` implementation, plus force-brutal's required-up check and boundary regressions | `36cbeea4` | Maintainer reports the focused FinalMask regression, formatting, full workspace tests and warning-denied Clippy passed. Bandwidth grammar/minimums and nested mask settings remain open. |
| 2026-12-19 | Step 3 | Added Xray-compatible FinalMask QUIC bandwidth parsing for decimal values and documented units (`b`, `bps`, `k`, `kb`, `kbps`, `m`, `mb`, `mbps`, `g`, `gb`, `gbps`, `t`, `tb`, `tbps`), enforcing the 65,536-byte/s nonzero minimum and nonzero `brutalUp` for `force-brutal`; added lower-bound and invalid-unit regressions | `7cd1e45d`, `bb4fc6fd`, `72411b6d` | Maintainer reports the focused FinalMask regression, formatting, full workspace tests and warning-denied Clippy passed. Verified nested coverage: `filter`, `salamander`, `xicmp`; remaining mask settings still need individual source-backed schema work. Individual mask settings remain open. | Current TLS parser allowlist covers `serverName`, `alpn`, `fingerprint`, `allowInsecure`, `pinnedPeerCertSha256`, and `verifyPeerCertByName`; legacy/debug `show` is retained only inside opaque `xrayTlsSettings` (not normalized or activated), preserving mobile-client exports. upstream additionally documents TLS version bounds, cipher suites, CA controls, session resumption, curve preferences, ECH, certificate/key material and other lifecycle fields. REALITY client password/fingerprint requiredness also needs explicit v26.11.9 confirmation. Xray v26.11.9 uses comma-separated scalar strings for both pin and certificate-name verification fields; the importer rejects JSON pin arrays and `allowInsecure: true` because the current builder rejects that removed option. The importer regression is verified; Proxyctl's shared TLS adapter still consumes only one scalar pin. See the expanded TLS/REALITY row in the coverage matrix. A focused REALITY client-schema hardening change accepts the current `password` name and legacy `publicKey` alias, rejects conflicting aliases and inbound-only `show`/`allowInsecure`, and validates short-ID hexadecimal length. TLS `show` is not a supported current outbound TLS setting, but some mobile-client embedded V2Ray exports include it; it is therefore retained opaquely rather than normalized or rejected. The retention regression and embedded NapsternetV V2Ray import regression are maintainer-verified. The maintainer reports both focused REALITY tests, the full workspace all-target/all-feature test suite, formatting, and workspace Clippy passed. A dedicated Xray Hysteria v2 parser path handles the split outbound/transport schema (version/address/port plus `network: hysteria`, transport auth, UDP idle timeout and typed masquerade data). The maintainer reports both focused Hysteria tests, workspace-wide all-target/all-feature tests, formatting, and all-feature Clippy passed. The Xray current `method` plus legacy `network` aliases, conflict rejection, constrained mKCP `kcpSettings` validation, and RAW settings aliases are implemented; the maintainer reports focused tests, all 33 structured importer tests, full workspace tests and Clippy passed, followed by a formatting-only correction. Object-valued Xray `streamSettings.sockopt` is now retained intact under the source-specific `xraySockopt` key; this is opaque preservation only, and Proxyctl's current generic option allowlists reject it rather than applying it. The maintainer reports focused sockopt tests, full workspace tests, formatting and Clippy passed.
- [ ] **Mihomo YAML:** continue field-level audits for Hysteria/Hysteria2, VLESS/VMess XHTTP and REALITY options, ECH/JLS/ShadowTLS combinations, UDP behavior, Shadowsocks plugins, WireGuard peers/profile data, and all currently accepted less-common protocol schemas. The first Hysteria2 hardening increment validates obfuscation and BBR profile enums, packet-size constraints, port-hop interval shape, and QUIC receive-window types/order while preserving the supported fields. The shared exclusion list initially dropped `obfs`, `up`, and `down`; protocol-scoped restoration now preserves all three for Hysteria2 only. The maintainer reports the focused regression test, workspace-wide all-target/all-feature Clippy, and complete workspace all-target/all-feature tests passed. Preserve version-specific native validator evidence.
- [ ] **SIP008:** verify plugin strings, credential encoding, optional fields, duplicate behavior, and per-core downstream preservation.
- [ ] Add one focused parser/test change at a time; update format documentation in the same logical change.

**Acceptance:** each parser's claims match the exact upstream schema/version tested, with typed validation and explicit diagnostics for unsupported fields.

### Step 4 — Complete share-link and client-format coverage

- [ ] Audit common client URI schemes and aliases against current v2rayN, Throne, sing-box, Xray, Mihomo, and other relevant documented exporters.
- [ ] For every scheme, distinguish parseable URL envelope from a dedicated protocol-specific field parser.
- [ ] Preserve repeated query parameters, literal plus signs, percent encoding, IPv6 authorities, credentials, fragments, and protocol-specific defaults without ambiguous coercion.
- [ ] Add dedicated schemas only where the URI format is documented or backed by reliable user-owned fixtures.
- [ ] Keep chained/detour protocols and overlays out of standalone `ProxyNode` conversion unless the shared profile model can represent their dependency/lifecycle semantics.
- [ ] Maintain clear diagnostics for unknown scheme, malformed URL, missing endpoint, invalid credentials/encoding, unsupported protocol generation, and unsupported nested settings.

**Acceptance:** supported links round-trip all meaningful fields; generic preservation is visibly labelled as such; unsupported structures are never guessed into a different protocol.

### Step 5 — Finish mobile and VPN format backlog

- [ ] Continue only with documented/licensed formats and user-authorized fixtures.
- [ ] Resolve or explicitly close each pending NapsternetV generation/unlock/signature item listed in Section 2.
- [ ] Improve OpenVPN, WireGuard, and AmneziaWG coverage using real-world fixtures while preserving strict handling of hooks, external files, keys, peers, and profile-level data.
- [ ] Keep protected/device-bound/expiry/provider locks fail-closed. Do not bypass locks or recover secrets.
- [ ] Keep encrypted proprietary formats deferred when reliable specifications, compatible licenses, or authorized fixtures are absent.
- [ ] Update `FORMAT_STATUS.md` for every changed support level and explain remaining limitations.

**Acceptance:** every mobile/VPN format has a precise generation/version support statement, evidence, and regression fixtures; no partial implementation is described as complete.

### Step 6 — Cross-format model and regression validation

- [ ] Build sanitized fixtures for each protocol/field family across each applicable importer.
- [ ] Test equivalent source configurations normalize to equivalent core-neutral data where their semantics genuinely match.
- [ ] Test repeated options, unknown fields, malformed nested types, duplicate/conflicting aliases, size/depth/count limits, and secret redaction.
- [ ] Add property/fuzz tests only where they materially improve parser safety; preserve bounded resource use.
- [ ] Verify facade feature combinations and direct crate usage so optional importers remain independently consumable.
- [ ] Re-run targeted tests for each small change; run the importer workspace full test/Clippy/release checks at phase boundaries and final regression, not after every small edit.

**Acceptance:** all importer crates compile under supported feature combinations, fixtures prove documented claims, and resource/security limits remain enforced.

### Step 7 — Proxyctl integration and per-core adapter coverage

This step coordinates with, but does not replace, Proxyctl's existing core-expansion plan.

- [x] Verified the Mihomo Hysteria v1 importer-to-adapter path end to end: source `hop-interval` spelling is accepted, bandwidth remains correctly typed for Mihomo, focused regressions pass, and the maintainer reports the complete Proxyctl all-target/all-feature test suite plus warning-denied Clippy pass. This closes this Hysteria v1 adapter slice only; broader per-field and native-validator coverage remains open.
- [ ] Keep Proxyctl consuming published importer crates; any temporary local `[patch.crates-io]` override remains local/uncommitted and must not leak into repository commits.
- [ ] Confirm Proxyctl persists every normalized node field it claims to support; keep explicit warnings for profile-level data it does not persist.
- [ ] For every core adapter, maintain a separate protocol/field compatibility matrix with `supported`, `unsupported`, and `invalid` outcomes.
- [ ] Add a core-neutral importer fixture first, then adapter-specific native config and compatibility tests. Do not put Concord or other core-specific compatibility in importer crates.
- [ ] Expand Concord protocol groups incrementally from upstream evidence and exact-release native validation. The upstream T0/T1 type inventory is a candidate list only; it is not blanket feature support.
- [ ] Preserve the existing sing-box, Xray, and Mihomo behavior while adapters are expanded. Do not copy one core's capabilities into another.
- [ ] Keep Concord TUN disabled until its independent process/device/readiness/stop/cleanup/recovery safety audit and host validation are accepted.

**Acceptance:** importing a source format is independent of selected runtime; each core's actual compatibility is accurately evaluated by Proxyctl and native validation.

### Step 8 — Release, documentation, and final acceptance

Follow the [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) before publishing any changed importer crate. Current parser edits are not release-ready until the maintainer runs local tests and package inspection.

- [ ] Update crate-level docs, `FORMAT_STATUS.md`, architecture docs, this plan, and Proxyctl's status/compatibility docs from the same verified evidence.
- [ ] Publish updated crates only after local tests, API review, licensing review, and release notes are complete. Do not publish intermediate work merely to make Proxyctl consume it.
- [ ] Remove temporary local dependency patches only when the intended importer versions are published and available; verify Cargo resolves registry packages before committing lockfile changes.
- [ ] Run the full importer workspace regression and Proxyctl cross-core regression at the agreed phase boundary.
- [ ] Record known unsupported formats/options and all remaining deferred work explicitly.
- [ ] Obtain maintainer review/acceptance before marking broad coverage complete.

**Acceptance:** published importer crates, Proxyctl integration, documentation, and evidence matrices agree; no unsupported option is silently dropped; all known pending work is either completed with evidence or retained as an explicit deferral.

| 2026-12-19 | Step 3 | Audited five Xray v26.11.9 outbound protocol cases: reject removed Trojan Flow; validate supported Shadowsocks AEAD/2022 cipher names; add explicit Hysteria v1 rejection regression while retaining the v2-only split transport path; regression-test explicit WireGuard rejection because device/peer configuration cannot be flattened into `ProxyNode`; add MASQUE client parsing with strict address/port and IP-only `remoteDNS` validation plus namespaced preservation | `a18f6384`, `5db5ca52`, `d2eb637f`, `2b652bb9` | Source-backed implementation and positive/negative regressions maintainer-verified: focused regression, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy passed. MASQUE importer parsing does not imply Proxyctl Xray adapter support. |

| 2026-12-19 | Step 3 | Added sing-box 1.14.10 outbound TLS validation for engine, min/max TLS versions and ordering, curve-preference enums, spoof-method enum, ECH nested schema, and the canonical `certificate_public_key_sha256` field; preserve ECH and typed certificate pin data in namespaced options | `bf63e51f`, `ea8efa6e` | Source-backed implementation and positive/negative regressions maintainer-verified: focused regression, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy passed. |
## 4. Runtime protocol inventory — candidates, not promises

The initial Concord upstream audit found these T0/T1 protocol types as candidates: VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, Hysteria, Hysteria2, SOCKS5, HTTP, NaiveProxy, WireGuard, TUIC, AnyTLS, Snell, SSH, Mieru, MASQUE, ShadowQUIC, and OpenVPN. Juicity was absent; TrustTunnel and Sudoku were T2-only in the audited default profile. This inventory must be rechecked against the current upstream release before implementation.

Sing-box 1.14.10 stable and Xray have different protocol/transport surfaces. Their upstream outbound lists are evidence for source parser coverage, not a universal shared runtime capability set. Prerelease features must be recorded separately. Mihomo's accepted schemas are also version-specific and must not be copied to Concord or other cores.

The detailed matrix produced by Steps 0–1 should be the authoritative field-level table. This section intentionally avoids presenting a type inventory as a compatibility guarantee.

## 5. Coordination with the existing Proxyctl plan

The following existing Proxyctl work remains preserved and independently tracked in [CORE_EXPANSION_PLAN.md](https://github.com/hosmaznazfar/proxyctl/blob/main/docs/CORE_EXPANSION_PLAN.md) and [PLAN.md](https://github.com/hosmaznazfar/proxyctl/blob/main/docs/PLAN.md):

- Phase 5 Concord evaluation/integration: initial adapter and digest-backed release lifecycle exist; exact-release native checks and real-node loopback evidence, resource/RAM measurements, and final acceptance remain tracked there. TUN remains disabled pending separate safety review.
- Phase 6 meow-rs: evaluate source, license, releases, platform support, runtime interface, and actual additional value; integrate only if justified.
- Phase 7 ClashRS: same evaluation/no-go discipline; avoid duplicating existing cores without meaningful benefit.
- Deferred core-priority/adaptive selection: custom ordered priority and opt-in evidence-based ranking remain deferred; explicit selection remains authoritative, compatibility/installation are hard gates, and no silent switching/fallback is allowed.
- Phase 9 cross-core regression/operational validation: conformance, installation/update, lifecycle, loopback safety, real-hardware benchmarking, and regression validation remain pending.
- Test-suite reorganization remains deferred until all planned core-expansion phases and selected integrations are complete and operationally validated.
- The separate `proxyctl-ui` application remains deferred until backend/core work is complete and accepted.

Importer completion does not automatically close any Proxyctl core phase, TUN validation, benchmark, or UI gate.

## 6. Progress log

Append one entry for each meaningful implementation commit. Record the repository/commit, the specific coverage change, and the maintainer verification state. Do not mark checks complete until the maintainer reports their results.

| Date | Step | Change | Commit | Verification / remaining work |
|---|---|---|---|---|
| 2026-12-19 | Planning | Added this coverage-completion plan after the cross-importer/upstream audit; preserved the existing format status and Proxyctl core-expansion roadmap | `02dd8efbdb9330301db651639efb6f2d74d76ea8` | Plan created; audit matrix and implementation work not yet started |
| 2026-12-19 | Step 0–1 | Created the initial versioned evidence baseline and protocol/field matrix; distinguished sing-box 1.14.10 stable from 1.15 prerelease, documented Xray v26.11.9 and Mihomo 1.19.29/1.19.34, and corrected endpoint-vs-outbound classification for sing-box OpenVPN/OpenConnect/WireGuard | `8eaba618`, `c661a9d3` | Preliminary matrix only; maintainer review, per-field source audit, fixtures, and native-validator checks remain pending | Audit matrix and implementation work not yet started |
| 2026-12-19 | Step 0–1 | Audited structured sing-box/Xray parser paths and shared model representation; documented strict nested allowlists, Xray single-server/user limits, XHTTP/FinalMask retention, `OptionEntry` vs legacy-map semantics, and the endpoint/profile model boundary | `c1fa5c6f` | Structural model audit started; per-field upstream schema comparison, fixtures, native validation, and maintainer review remain open; no implementation changes |
| 2026-12-19 | Step 0–1 | Added a field-level structured-format audit for sing-box TLS/REALITY/ECH/transports/Hysteria/WireGuard/Shadowsocks plugins and Xray transport/XHTTP/FinalMask/REALITY; documented Mihomo common TLS/transports/plugins/Hysteria/WireGuard boundaries and opaque-vs-normalized preservation | `f38a14f5` | First-pass field audit documented; upstream source/schema verification, missing fixture/native-validator evidence, share-link/mobile coverage and full model/consumer tracing remain open; no implementation changes |
| 2026-12-19 | Step 2 | Audited Protocol, ProxyNode, OptionEntry, Transport, ImportedProfile, ImportDocument and SecretString; traced Proxyctl import storage and corrected profile archive behavior; recorded serialization and endpoint-model boundaries | `4764a218`, `ed6b1be6` | Structural model audit documented; design decisions and semver-safe model changes remain deferred until full field matrix and consumer tracing are complete |
| 2026-12-19 | Step 3 | First focused structured-importer fixes: preserve and validate sing-box Hysteria2 Gecko packet sizing; preserve SIP008 plugin_opts; archive SIP008 server IDs/version/usage counters as profile metadata (not node options); add synthetic regression tests | `6d583a82`, `762ebc23`, `5858b63e`, `c71a07d4`, `e02c878c`, `d8e2d1fb`, `f8356a89`, `bdd87547`, `309ac2db`, `19018f25`, `0ea2775a`, `46ae13dd` | Code and tests committed but not executed locally; SIP008 version validation, full Hysteria/Hysteria2 fields, Xray and Mihomo gaps remain open |
| 2026-12-19 | Step 3 | Verified Mihomo Hysteria2 advanced option validation and preservation (`up`, `down`, `obfs`, Gecko packet sizes, port hopping, BBR and QUIC receive windows); maintainer reports focused test, workspace Clippy and full workspace tests passed | `8089f186`, `cef5f422` | Parser regression verified; broader Hysteria v1/Hysteria2 field audit and exact-version native validator coverage remain open |
| 2026-12-19 | Step 3 | Audited Mihomo Hysteria v1 against the official proxy schema and current upstream outbound implementation; added strict field types/enums and explicit preservation for `protocol`, `fast-open` and `hop-interval`, alongside existing bandwidth/window/auth/obfs mapping | `a3f7ebcd`, `4a1282ab` | Code and focused regression committed; maintainer test/Clippy/native `mihomo -t` verification pending. `ports`, TLS/CA and advanced ECH semantics still need consumer-level verification |
| 2026-12-19 | Step 3 | Added rejection for conflicting `auth`/`auth-str` aliases and regression coverage; fixed Mihomo adapter loss/type mismatches for auth alias, bandwidth strings, ports, protocol, fast-open and hop interval; added adapter JSON assertions plus an opt-in installed-Mihomo native validation test | Importer: `ae2a7791`, `554f8016`; Proxyctl: `a428ccce`, `7d025da9`, `8fba6aec` | Code/tests committed; user verification pending, including native `mihomo -t`. Full CA/certificate/ECH propagation remains open |
| 2026-12-19 | Step 3 | Verified Xray v26.11.9 Hysteria v2, Hysteria transport, WireGuard device/peer and MASQUE client/transport shapes against upstream implementation; documented why these cannot be safely admitted as simple flat nodes yet | `ae9096d9` | Evidence documented; parser work for these protocols remains open pending transport/profile representation and fixtures |
| 2026-12-19 | Step 4 | Audited generic URI parsing, FinalMask and Hysteria aliases, Realm/Naive/SOCKS scheme metadata, WireGuard URI mapping, Shadowsocks/SSR dedicated parsers, and VMess JSON preservation; documented form-query plus-decoding discrepancy | `cf24ae08` | First-pass URI audit documented; per-client fixtures, scheme warning completeness, plugin/auth edge cases and URI round-trip tests remain open |
| 2026-12-19 | Step 5 | Consolidated generation-level mobile/VPN evidence for NapsternetV, HA Tunnel Plus, HTTP Injector, HTTP Custom, TLS Tunnel, DARK TUNNEL VPN, ZIVPN, OpenVPN, WireGuard and AmneziaWG; recorded real-fixture and licensing gates | `5bb3c890`, `fb1ef474` | Research/status audit only; unresolved proprietary/encrypted generations remain fail-closed and no new decoder or lock-bypass behavior was added |
| 2026-12-19 | Step 3 | Tightened Xray REALITY client validation to require non-empty `password` (or legacy `publicKey`) and non-empty `fingerprint`, matching the documented client requirements; updated previously incomplete synthetic REALITY fixtures and added missing-required-field regressions | `e91deb1b`, `9ccfa46f`, `0ad5a714`, `a7325b16` | Code and regression cases committed; maintainer focused, workspace, formatting and Clippy verification pending. Existing REALITY support remains a constrained subset. |
| 2026-12-19 | Step 3 / Step 7 | Maintainer confirmed the Xray `sockopt` preservation test, full workspace all-target/all-feature tests, formatting and Clippy passed; updated format status and marked the opaque-retention boundary verified | `48b9fb41`, `26f1db47` | Import-time retention is verified; nested sockopt semantics remain opaque and Proxyctl intentionally rejects `xraySockopt`. No runtime activation or adapter support is implied. |
| 2026-12-19 | Step 3 / Step 7 | Added Xray `streamSettings.sockopt` object retention as opaque source-specific `xraySockopt` data, with fail-closed non-object handling and regression coverage; documented the distinction between import preservation and runtime activation, including privileged/network-affecting fields | `fcae77e7`, `b460e619`, `efecc1e8`, `7efdb3cf`, `ffdb7fc8`, `e0a3a710`, `48b9fb41` | Official Xray sockopt docs audited. Maintainer reports focused preservation test, full workspace all-target/all-feature tests, formatting and Clippy passed. Proxyctl generic option allowlists currently reject `xraySockopt`; no adapter emits or activates it. |
| 2026-12-19 | Step 3 | Added Xray current `method` / legacy `network` transport alias normalization, current `rawSettings` / legacy `tcpSettings` alias handling, and strict mKCP settings preservation with documented MTU, TTI and sending-window checks; added positive and fail-closed regressions | `d2319be9`, `2084384f`, `182d707b`, `b7a92088`, `ccfb3dc5`, `e60962b0`, `9efade22`, `6573fcf`, `4e57a17e`, `f27eb4b2` | Maintainer reports both focused Xray tests, all 33 structured importer tests, full workspace all-target/all-feature tests and Clippy passed; formatting-only correction was then confirmed. Native Xray validator coverage and remaining transport fields remain open. |
| 2026-12-19 | Step 6 | Inventoried committed fixture files and existing inline synthetic test coverage; documented cross-format equivalence, fixture provenance, native-validator evidence and fuzz/resource-testing gaps | `0a17fa23`, `4bc2a858` | Regression readiness audit only; no tests executed in this session and no shared fixture corpus/equivalence harness added yet |
| 2026-12-19 | Step 7 | Traced Proxyctl option_entries consumption, strict adapter allowlists, per-core compatibility diagnostics, profile archive persistence, FinalMask warnings and Hysteria2 Gecko packet-size mappings; corrected importer output to the adapter's string-option contract | `f8356a89`, `bdd87547`, `9d7d2be8`, `6fb36fd1` | Integration audit documented; full per-field adapter matrix and local runtime/native-validation evidence remain pending |
| 2026-12-19 | Step 7 | Added a high-priority per-core capability snapshot covering Hysteria, Hysteria2, WireGuard, XHTTP, FinalMask, REALITY, VLESS Encryption, Shadowsocks plugins, SSR, OpenVPN, Naive and MASQUE | `7e8e41fb` | Snapshot is based on current Proxyctl adapter declarations; full protocol/field compatibility matrix and local generated-config/native validation remain pending |
| 2026-12-19 | Step 8 | Added a release checklist covering local verification, patch versioning, package inspection, local Proxyctl overrides, registry lockfile resolution and post-publish evidence; linked it from the coverage plan and development guide | `7e4c4150`, `0b2d5383`, `231e449a` | Release preparation documented; no package version was bumped and nothing was published; local tests and package dry-runs remain required |
| 2026-12-19 | Step 3 / Step 7 | Added Xray TLS verification and REALITY ML-DSA regression coverage; traced `verifyPeerCertByName` and `mldsa65Verify` through Proxyctl, and documented that Xray `pinnedPeerCertSha256` arrays are preserved by import but not consumed by the current scalar-only adapter path | `7d4f98cd`, `af5e1ed8` | Test added but not yet run locally; certificate-pin array support remains a cross-repository model/adapter gap and is not claimed as runtime support |
| 2026-12-19 | Step 3 / Step 8 | Updated the public format-status page to reflect SIP008 plugin_opts and source-profile metadata preservation without treating IDs as runtime options | `86579a49` | Documentation updated; SIP008 root-version validation and custom-field round-trip remain open |
| 2026-12-19 | Step 3 | Added a strict standalone sing-box ShadowTLS outbound path for versions 1–3, optional v2/v3 password, and nested TLS; added positive/negative regression cases and updated the evidence/status matrix | `11a8a505`, `86f993d9`, `6fa3e271`, `02c3be91`, `5c311ee8`, `342ab997`, `ed4ce377`, `8a2eaab3` | Upstream schema checked against official sing-box docs; maintainer reports the targeted test, workspace tests and Clippy all passed. Dial fields, outer-proxy combinations, share-link dedicated schema, and destination-core adapter support remain out of scope. |
| 2026-12-19 | Step 3 | Added a dedicated sing-box SSH outbound parser for password/private-key authentication, default user/port, private-key path/passphrase, host-key pins/algorithms, client version and cipher/MAC/KEX arrays; strict root allowlist rejects unsupported dial fields; added synthetic positive/negative tests | `67c3f5cf`, `803464ff`, `f0526bfb`, `3ba2f8c0`, `8af477a7`, `585abf8a`, `4f45ca9d`, `2664f3c4`, `adcf04e`, `e753d15`, `c1d1178`, `3f8995f` | Official sing-box SSH schema checked; maintainer reports targeted SSH test, full workspace tests and Clippy all passed. No destination-core SSH adapter support is implied. |

- SSH test corrections were verified by the maintainer: targeted SSH test, full workspace tests and Clippy all passed after the fixture corrections (`adcf04e`, `c1d1178`, `3f8995f`).

| 2026-12-19 | Step 3 | Added strict sing-box Snell v4/v6 validation; preserved userkey for the Proxyctl adapter, normalized reuse, validated version-specific obfuscation/shaping and v6 PSK length; added positive/negative synthetic tests; updated format status and coverage matrix | `9b47ebe`, `360b206`, `27f08ad`, `26b7918` | Based on official sing-box 1.14.10 Snell outbound schema. Initial test run exposed a test-only type mismatch (`ProxyNode::option` returns `Option<&Value>`); assertions now use `Value::as_str()` in commit `28021c2`. The maintainer reports the targeted Snell test, full workspace tests and Clippy all passed after the assertion correction; Xray has no corresponding schema and destination-core compatibility remains separate. |

- Snell test assertion correction: the model's `ProxyNode::option()` API returns JSON values, not strings. Updated the new assertions to call `Value::as_str()`; parser behavior unchanged. Commit: `28021c2ecf717dbe6115d36b7439001c498eba78`. The maintainer reran the targeted Snell test, full workspace tests and Clippy successfully.

| 2026-12-19 | Step 3 | Hardened Xray REALITY client-side parsing: support current `password` and legacy `publicKey` alias, reject conflicting aliases and server-only/unsupported fields, validate shortId as even-length hexadecimal up to 16 characters, and add positive/negative regression cases | `adb9b28`, `3c55948` | Based on official Xray REALITY client documentation. Targeted parser tests, workspace tests and Clippy are pending maintainer verification. |

- Xray REALITY Clippy correction: collapsed the nested conflicting-alias check into a let-chain as required by `clippy::collapsible-if`. Commit: `89c78b025ab9d067a44c8215b3a26be17de1c5b5`. Parser behavior is unchanged.

| 2026-12-19 | Step 3 | Added opaque preservation for documented advanced Xray TLS fields under `xrayTlsSettings`, with strict known-field/type checks including nested certificate metadata; added positive preservation and invalid-type/unknown-field regressions | `2fa548fe`, `fe85e6bb` | Cross-checked against Xray v26.11.9 `transport/internet/tls/config.proto` (upstream blob `b30418c82f2d4c7f534fb513d7d7ddc82953d1a6`) and the official TLS documentation. Maintainer reports both focused advanced-TLS tests, `cargo fmt --all -- --check`, full workspace all-target/all-feature tests and warning-denied Clippy passed. This is source-specific retention only; Proxyctl does not consume the option. Certificate/key material and master-key-log paths are sensitive; ECH socket options remain unactivated. |

| 2026-12-19 | Step 3 | Initial rejection of legacy/debug Xray TLS `show` exposed a real NapsternetV embedded-V2Ray compatibility regression; changed policy to retain the boolean only inside opaque `xrayTlsSettings`, with a positive preservation regression | `999e9204`, `c739367d`, `adf409d8` | Maintainer reports the focused TLS pin/show regressions, NapsternetV embedded-V2Ray import regression, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. This is source retention only, not current Xray runtime support. |
| 2026-12-19 | Step 3 | Expanded Xray v26.11.9 XHTTP parsing to accept documented direct settings, validate scalar/range/header/xmux types, and retain the complete source object under `xrayXhttpSettings` while normalizing host/path/mode | `99ebebee`, `8f355a85` | Code and regression committed; maintainer verification pending. Opaque preservation is not destination-core support. FinalMask field-level validation remains next. |
| 2026-12-19 | Step 3 / Step 7 | Aligned Xray TLS pin parsing with v26.11.9 JSON: `pinnedPeerCertSha256` is a comma-separated scalar string, not an array; reject arrays and `allowInsecure: true` (removed by the current builder); add positive multi-pin-string and negative regressions | `7198faba`, `3e53a3d3` | Xray v26.11.9 `infra/conf/transport_security.go` confirms string JSON fields and comma-splitting for both certificate pins and certificate-name verification; `Build()` rejects enabled `allowInsecure`. Maintainer reports focused regression, structured importer tests, formatting, full workspace tests and warning-denied Clippy passed. Proxyctl currently maps only one SHA-256 pin, so multi-pin adapter support remains open. |

| 2026-12-19 | Step 3 | Required Xray REALITY client `password` (or legacy `publicKey`) and non-empty `fingerprint`; corrected synthetic fixtures and added missing/empty-field regressions | `e91deb1b`, `9ccfa46f`, `0ad5a714`, `a7325b16`, `cc0c6ef1` | Maintainer reports both focused REALITY tests, `cargo fmt --all -- --check`, full workspace all-target/all-feature tests, and warning-denied Clippy passed. This verifies the constrained required-field behavior only; advanced TLS schema, pin-array adapter support and native Xray validation remain open. |

| 2026-12-19 | Step 3 | Added Xray FinalMask QUIC receive-window, idle-timeout, keepalive and incoming-stream numeric bounds from the v26.11.9 `QuicParamsConfig.Build()` implementation, plus force-brutal's required-up check and boundary regressions | `36cbeea4` | Maintainer reports the focused FinalMask regression, formatting, full workspace tests and warning-denied Clippy passed. Bandwidth grammar/minimums and nested mask settings remained open at this checkpoint. |

| 2026-12-19 | Step 3 | Added Xray v26.11.9 decimal bandwidth parsing (including unitless values), 65,536-byte/s minimum enforcement and exact-boundary/malformed-unit/force-brutal regressions | `7cd1e45d`, `bb4fc6fd`, `72411b6d` | Maintainer reports focused FinalMask regression, formatting, full workspace tests and warning-denied Clippy passed. FinalMask envelope and QUIC validation are verified; individual TCP/UDP mask settings remain the next schema-audit task. |

| 2026-12-19 | Step 3 | Began Xray v26.11.9 FinalMask nested-settings validation for `filter`, `salamander` and `xicmp`; added strict object allowlists, field types, packet-size bounds and IP-address validation with positive/negative regressions | `38aa12ba`, `fef79ff0` | Maintainer reports the focused FinalMask regression, formatting, full workspace tests and warning-denied Clippy passed. Verified nested coverage: `filter`, `salamander`, `xicmp`; remaining mask settings still need individual source-backed schema work. |

| 2026-12-19 | Step 3 | Added typed nested validation for Xray v26.11.9 FinalMask `fragment`, `sudoku` and `mkcp-legacy`, with positive preservation and malformed-field/range regressions | `56599326` | Maintainer reports focused FinalMask regression, formatting, full workspace tests and warning-denied Clippy passed; the first nested-settings increment is verified. |
| 2026-12-19 | Step 3 | Added source-backed nested validation and positive/negative regressions for every remaining Xray v26.11.9 FinalMask type: `noise`, `udphop`, `xdns`, `realm`, `header-custom`, and `xmc`; also aligned `Int32Range` handling with upstream integer/string wire forms and nested XDNS TLS/QUIC checks | `a5384b37`, `5484bcc0`, `0c21daae`, `96d66bb0`, `5f9e1f3d`, `5b7564e4`, `41680a37`, `7fe066d3`, `0a221d76`, `cccd0b02`, `17083c2a`, `78e5fe71`, `d1c8089b`, `da12fe9e`, `1982bc5c` | Maintainer reports focused FinalMask regression, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed, including after the Clippy-only correction. Semantic gaps remain documented; no runtime support is implied. |


| 2026-12-19 | Step 3 | Added sing-box client TLS `certificate_sha256` pin-list acceptance for string or string-array forms, with type checking and opaque `tls_certificate_sha256` preservation plus positive/negative regressions | `cbfe45fb` | Maintainer reports the focused certificate_sha256 regression, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy passed. The value remains source-specific opaque data; no adapter/runtime pin support is implied. |
| 2026-12-19 | Step 3 | Verified the Xray Trojan/Shadowsocks/Hysteria/WireGuard/MASQUE schema batch and sing-box TLS engine/version/curve/spoof/ECH/certificate-pin validation; maintainer reports focused regressions, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy passed | `a18f6384`, `5db5ca52`, `d2eb637f`, `2b652bb9`, `bf63e51f`, `ea8efa6e` | Both batches verified. MASQUE remains importer-only; sing-box certificate pin content is type-checked/preserved but not cryptographically/base64-validated or activated by Proxyctl. |


| 2026-12-19 | Step 3 | Extended sing-box outbound TLS schema checks to cover the official cipher-suite enum, certificate and client-key material/path shapes, boolean TLS fragment flag and fallback-delay type, deprecated record-fragment boolean, kernel TLS flags, handshake-timeout type and spoof string; added positive/negative regression coverage | `034143ba` | Source-backed against the sing-box TLS outbound schema; maintainer reports focused sing-box TLS regressions, formatting, full workspace tests and warning-denied Clippy passed. These fields are preserved opaquely and do not imply destination-core activation. |


| 2026-12-19 | Step 3 / Step 7 | Added bounded, opaque archival for sing-box `endpoints` sections, including endpoint-only JSON documents; malformed endpoint envelopes are rejected, and the report explicitly says endpoint objects are profile data rather than standalone proxy nodes | `5b16b10f`, `f5f70185`, `f0404853` | Upstream endpoint model is separate from outbounds. Implementation and synthetic positive/negative regressions are committed; maintainer verified: focused sing-box profile-section tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. No endpoint execution, tunnel activation, or destination-core support is implied. |


| 2026-12-19 | Step 3 / Step 7 | Extended sing-box profile archival to root `inbounds` arrays, including inbound-only documents; bounded object/type/tag validation rejects malformed envelopes and reports that listeners are archived, not activated | `64caae1e`, `69f44bec` | Synthetic positive/negative regressions committed; maintainer verified: focused sing-box profile-section tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. No listener creation, privilege use, or routing activation is implied. |


| 2026-12-19 | Step 3 / Step 7 | Added opaque preservation for the sing-box root `route` object and route-only documents; malformed non-object route sections fail closed, and reports explicitly state routing rules are not activated | `0bf5cf6d` | Synthetic positive/negative regressions committed; maintainer verified: focused sing-box profile-section tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Rule-level semantics and runtime routing remain outside importer scope. |


| 2026-12-19 | Step 3 / Step 7 | Added bounded root-object preservation for sing-box `dns` configuration, including DNS-only documents; malformed root types are rejected and import reports explicitly state DNS configuration is not activated | `0f1bba07`, `bf6fa86d` | Synthetic positive/negative and detection regressions committed; maintainer verified: focused sing-box profile-section tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Nested DNS server/rule semantics and runtime DNS behavior remain unaudited. |


| 2026-12-19 | Step 3 / Step 7 | Added bounded root-object archival and detection for sing-box `experimental` settings; this completes the five requested profile-section increments (endpoints, inbounds, route, dns, experimental) without flattening them into nodes or activating runtime behavior | `3125094d`, `f660bef5`, `bbcaccd0` | Synthetic positive/negative and detection regressions committed; maintainer verified: focused sing-box profile-section tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Nested experimental schemas remain opaque. |


| 2026-12-19 | Step 3 | Hardened SIP008 structured JSON handling in five focused areas: root version/usage-counter types, UUID shape and duplicate-ID checks, remarks validation, endpoint/credential bounds, and plugin/plugin_opts pairing and size/control-character checks. Added positive and fail-closed synthetic regressions | `3b8a4067`, `42470c1d`, `d375274d`, `c7b67163`, `687bfa0a`, `39d46ec0` | Official SIP008 v1 source reviewed. Code and tests committed; maintainer verification pending. For compatibility, omitted version/id/remarks remain accepted in existing legacy inputs; when supplied, root version must be integer 1, IDs must be canonical UUID-shaped values and unique, and remarks must be bounded/control-free. SIP008 IDs remain source metadata, not node runtime options. |
