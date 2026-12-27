**Historical SB-3 WireGuard fixture correction (2026-12-24; superseded):** the negative peer fixture now uses an out-of-range `port` because omission of `allowed_ips` is valid for beta peer-tag mode. The maintainer subsequently verified SB-3; no SB-3 rerun remains open.

# Importer coverage completion plan

**Status:** Xray v26.11.9 importer coverage closed; the three-core coverage gate still has Mihomo and sing-box verification work open  
**Last reviewed:** 2026-12-27  
**Scope:** `proxy-importers` format parsing, core-neutral normalization, diagnostics, fixtures, and published crate releases. Proxyctl owns runtime-core compatibility, native configuration, validation, activation, and lifecycle.

This document is the working plan for completing and accurately documenting importer coverage across the source formats and runtime ecosystems relevant to Proxyctl. It supplements the existing importer implementation/status documents; it does not replace their history or declare every listed protocol universally supported.

**Xray verification correction (2026-12-27):** maintainer-local checks are confirmed for XR-0–XR-8, including focused Xray tests, structured all-features tests, full workspace tests, formatting and warning-denied workspace Clippy. Xray is closed for the current importer contract; its deferred full-profile, WireGuard tunnel, multi-server, certificate-file, Lua/geodata and runtime-activation capabilities remain separate roadmap items. Historical XR-7 text below that says maintainer verification is pending is superseded by this correction.

**Current sing-box gate (reconciled 2026-12-27):** Rust schema implementation is present for stable v1.14.11 and prerelease v1.15.0-beta.5. SB-1–SB-4 and SB-6 are recorded as maintainer-verified; SB-5.1–SB-5.4 are verified, while SB-5.5–SB-5.7 remain explicitly pending maintainer-local Rust verification in the detailed evidence. Native stable v1.14.11 SB-7.1–SB-7.8 is closed in [SING_BOX_STABLE_1_14_11_CLOSURE.md](SING_BOX_STABLE_1_14_11_CLOSURE.md). Prerelease beta.5 SB-7.1–SB-7.4 native passes were reported; SB-7.5–SB-7.7 exact-binary execution and SB-7.8 reconciliation remain pending. Do not infer completion of the beta native gate from the stable closure. Keep both tracks independent. Beta.5 is prerelease, not stable or LTS. Public SingBoxVersion variant names remain unchanged for API compatibility and identify schema tracks rather than patch-level releases.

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

## 2A. Three-core coverage reconciliation — 2026-12-27

This is the current acceptance summary. It intentionally distinguishes importer implementation, maintainer-local Rust verification, exact-source/native differential validation, and Proxyctl runtime activation.

| Core | Pinned target | Importer/source audit | Maintainer Rust verification | Native differential | Remaining gate |
|---|---|---|---|---|---|
| Mihomo | v1.19.34 | Batch-by-batch re-audit of current implementation against pinned upstream is active; prior M1–M16 claims are being revalidated. | Historical M1–M14 verification records exist; final campaign verification remains open pending fresh audit and maintainer run. | M17 positive/negative native fixture execution pending. | Reconcile each M batch's code/docs, then run maintainer Rust checks and expanded exact-version native validation. |
| sing-box | v1.14.11 stable; v1.15.0-beta.5 prerelease | SB-1–SB-7 schema/fixture work exists; stable and prerelease tracks are kept separate. | SB-1–SB-4 and SB-6 verified; SB-5.1–SB-5.4 verified; SB-5.5–SB-5.7 still pending in detailed records. | Stable SB-7 closed; beta.5 SB-7.1–SB-7.4 reported passing, SB-7.5–SB-7.8 pending. | Verify SB-5.5–SB-5.7 Rust checks; optionally complete beta.5 native SB-7 and record its exact binary provenance. |
| Xray | v26.11.9 | XR-0–XR-8 source audit, constrained outbound projection and native differential are complete. | Maintainer confirmed focused Xray, structured all-features, workspace, fmt and warning-denied Clippy checks passed on 2026-12-27. | XR-7/XR-8 complete; 39-fixture native matrix recorded. | No importer gate remains; Proxyctl adapter/runtime compatibility is separate. |

**Mihomo M1 source/code audit update (2026-12-27):** corrections are committed for REALITY Base64 CR/LF and unknown nested fields, VLESS encryption padding bounds and ALPN sequence typing, common weak-bool TLS/UDP options, Hysteria v1 null defaults/empty port lists/effective protocol precedence, WireGuard slice/Base64/null/multi-peer reserved semantics, and AmneziaWG weak scalar decoding. Regression tests were added but have not been run by the maintainer. Continue inspecting the remaining M1 call sites and every later Mihomo batch before requesting the consolidated Rust test campaign. M17's native procedure now uses a wrong-typed declared field rather than an unknown field, and includes these differential cases; native execution remains pending.

**Cross-core work still open:** equivalent-profile regression across the three importers, shared-model preservation comparisons, version-gate consistency, and explicit adapter capability outcomes. The full Xray profile, WireGuard tunnel, multi-server expansion, certificate-file validation, Lua/geodata loading and runtime activation candidates are tracked separately in [FEATURES.md](FEATURES.md); they are not implicit completion criteria for the current single-node importer contract.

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

## Active roadmap order (corrected 2026-12-21)

1. **Mihomo v1.19.34** — active priority. Re-inspect each implementation batch against the exact pinned upstream source and current code, then reconcile the batch plan, coverage matrix and format status. Treat prior completion/verification statements as claims to be revalidated, not as evidence. After source/code/docs agree, prepare the maintainer Rust test campaign and broaden M17 exact-version native validation across the accepted protocol registry.
2. **sing-box v1.14.11 stable + v1.15.0-beta.5 prerelease** — schema implementation is present on both tracks. SB-1–SB-4 and SB-6 are maintainer-verified; SB-5.1–SB-5.4 are verified; SB-5.5–SB-5.7 maintainer Rust verification remains pending in detailed records. Stable native SB-7 is complete; beta.5 SB-7.1–SB-7.4 are reported passing, while SB-7.5–SB-7.8 remain pending. Beta.5 is prerelease, not stable or LTS.
3. **Xray v26.11.9 — COMPLETE (2026-12-27)** — XR-0 through XR-8 implementation, exact-source differential, native `xray run -test` matrix, documentation reconciliation, and maintainer-local Rust verification are complete. The maintainer confirmed focused Xray tests, structured all-features tests, full workspace tests, formatting and warning-denied workspace Clippy all passed. See [XRAY_COVERAGE_AUDIT.md](XRAY_COVERAGE_AUDIT.md) and [XRAY_NATIVE_VALIDATION.md](XRAY_NATIVE_VALIDATION.md). This closes the current importer contract only; deferred full-profile and runtime capabilities remain separate.
4. **Cross-core structured regression** — compare equivalent profiles, field preservation, version gates and adapter outcomes for the three core importers.
5. **OpenVPN, WireGuard and AmneziaWG** — complete their dedicated format/version coverage.
6. **Mobile formats** — resume only after the three core importers and the preceding VPN-format stage are complete.
7. **Cross-format integration and release acceptance.**

The share-link work already completed in Steps 721–1500 remains valid completed work; it does not satisfy or bypass the core structured coverage gate. NPVS Steps 1501–1530 are retained as preliminary completed work but are not the active next stage.

#

## SB-4 implementation sequence — endpoint registry and schemas (complete; maintainer-verified 2026-12-24)

Keep stable sing-box v1.14.11 and prerelease v1.15.0-beta.5 as independent schema tracks. Re-audit every endpoint against the exact tagged `include/registry.go`, endpoint option structs, constructors, helper packages and build-tag stubs. The earlier stable-only steps 331–480 provide useful coverage but are not evidence of beta parity or current registry completeness.

1. **SB-4.1 registry and shared endpoint envelope:** exact per-tag endpoint registry, build-tag availability versus schema registration, common tag/dialer fields, duplicate endpoint tags, profile preservation and unknown-type behavior.
2. **SB-4.2 existing endpoint differential:** re-audit WireGuard, Tailscale, OpenConnect, OpenVPN client and OpenVPN server against both pinned tags; cover beta peer/tag modes, Tailscale reference/DERP changes, OpenConnect F5 SAML additions, and any option/constructor deltas.
3. **SB-4.3 IKEv2 client/server:** beta-only strict nested schemas, authentication, certificates, address assignment, proposals, routes/DNS and shared dialer options.
4. **SB-4.4 SSTP client/server:** beta-only strict nested schemas, authentication, TLS, PPP/device/address settings and shared dialer options.
5. **SB-4.5 MASQUE client/server:** beta-only strict nested schemas, HTTP/CONNECT-IP configuration, authentication, address pools, route advertisement and per-user authorization.
6. **SB-4.6 cross-endpoint graph and regression closure:** endpoint tags/references, endpoint-to-endpoint/outbound detours, DNS/route/preferred-route references, cycles, duplicate tags and stable/beta rejection boundaries; ensure all endpoint records remain archived and never become ProxyNode instances.

**SB-5.1–SB-5.4 closure (2026-12-24; maintainer-verified):**

- **SB-5.1:** revalidated both exact registry lists and real/stub registration paths. Service admission recognizes API, Resolved, SSM API, Hysteria Realm, DERP, OOM-killer, USB/IP server and USB/IP client; CCM/OCM remain rejected. The certificate-provider registry admits ACME, Tailscale and Cloudflare Origin CA. Optional build availability does not remove a registered type from the archived schema.
- **SB-5.2:** replaced type/tag-only acceptance for service families with strict per-service fields. Coverage includes API dashboard boolean/string/object forms, listener and TLS fields, Resolved listener options, nonempty SSM API server maps, Hysteria Realm HTTP/2 settings and required users, DERP TLS/config-path requirements, beta-only DERP fields, OOM memory/duration constraints and USB/IP provider/device/dialer/server options. SSM API inbound and Tailscale endpoint references are closed by the SB-5.7 cross-section reference audit.
- **SB-5.3:** ACME now validates provider selection (letsencrypt, zerossl, or HTTPS custom endpoint), the ZeroSSL email/account-key/external-account condition, supported key types, DNS-01 provider variants (AliDNS, Cloudflare and acme-dns), typed challenge fields and duration bounds. HTTP-client options remain validation-only; no challenges or certificate operations occur.
- **SB-5.4:** Tailscale provider endpoint presence and inline-versus-registry tag shape are checked. Cloudflare Origin CA validates normalized hostname/IP/wildcard rules, exactly one nonempty API token or Origin CA key, request type, requested validity and nested HTTP-client options. No filesystem access or provider API call is performed.
- **Track coverage:** service and certificate-provider positive fixtures are exercised against both schema tracks when both feature tracks are enabled; negative fixtures cover removed/unknown types, malformed nested options, constructor-facing constraints and the beta-only DERP fields. Registry parity is established at v1.14.11 and v1.15.0-beta.5; the latter remains prerelease.
- **Source anchors reviewed:** exact-tag include/registry.go, QUIC/Tailscale/USB/IP/ACME real and stub registration files; service/provider option structs and custom decoders; ACME, Origin CA, DERP, OOM-killer, SSM API, Hysteria Realm and Tailscale provider constructors.

The final source/diff pass also checked DERP single/listable string and object forms, numeric/object STUN forms, Hysteria Realm HTTP/2 settings, the OOM-killer default interval bounds, and all three ACME DNS-01 provider variants. Latest service/provider implementation and fixture work is committed through 135784a5dd8ed3958e94249469c7187aa5f7136a. SB-5.1 through SB-5.4 are implemented, source/diff-audited and maintainer-verified after the stable, beta, all-features, workspace, formatting and warning-denied Clippy checks passed. SB-5.5 through SB-5.7 are implemented and source/diff-audited; the full maintainer check set for SB-5.5 through SB-5.7 is pending.

For every sub-phase: add positive and negative fixtures for both applicable tracks, preserve the complete original endpoint object, use secret-safe synthetic data, source/diff-audit all validator call sites, update the matrix/status/plan, and wait for maintainer-local focused tests, formatting, full workspace tests and warning-denied Clippy before marking verification complete. Native sing-box validation remains in SB-7; no daemon, VPN, interface, route, listener, certificate issuance, remote authentication or host-network mutation is performed during import.
## SB-5 implementation sequence — services, certificate providers and shared root services (SB-5.1–SB-5.7 implemented; SB-5.5–SB-5.7 maintainer verification pending)

Keep stable sing-box v1.14.11 and prerelease v1.15.0-beta.5 as independent schema tracks. Before implementation, compare each pinned `include/registry.go`, real registration files, build-tag stubs, option structs, custom JSON decoders, constructors and reference resolution. A registered schema remains importable even if a particular binary build uses a runtime stub; build availability must be recorded separately from schema registration.

The exact registry differential has been rechecked at both pinned tags. Both service registries include API, Resolved, SSM API, Hysteria Realm, DERP, OOM-killer, USB/IP server/client, and typed removed-service stubs for CCM/OCM. Both certificate-provider registries include ACME, Tailscale and Cloudflare Origin CA. QUIC, Tailscale/DERP, USB/IP and ACME build-tag stubs retain the same typed schema registrations; Resolved also selects a platform stub where unsupported. OOM-killer and Origin CA are registered without those optional feature stubs. The stable and beta service option structs are otherwise aligned for this batch; beta adds DERP verify_client_inbound and verify_client_key, which are gated to the beta track.

1. **SB-5.1 service and certificate-provider registries:** compare exact per-tag service and certificate-provider registration lists, real implementations versus build-tag stubs, removed-type stubs, option registration, shared type/tag envelopes, duplicate tags and unknown-type behavior. Keep schema admission distinct from optional runtime availability.
2. **SB-5.2 service-specific schemas:** audit every registered service's nested options and constructor constraints, including API, Resolved and SSM API plus QUIC, DERP, OOM-killer and USB/IP where registered. Cover version/build gates, typed fields, defaults, required combinations, listener/dialer fields, nested HTTP clients and service-specific references. Removed CCM/OCM must remain explicitly rejected rather than treated as live services.
3. **SB-5.3 ACME certificate provider:** strict ACME provider options, account/external-account keys, domains, challenge selection and DNS-01 provider registry/options, key types/profiles, storage/data-directory semantics, HTTP-client selection, durations and cross-field/constructor constraints. Preserve secrets safely and never perform ACME challenges or issue certificates.
4. **SB-5.4 Tailscale and Cloudflare Origin CA providers:** strict provider-specific options, endpoint/domain and credential requirements, data-directory/path semantics, request type/validity enums, optional-build registration/stub behavior and nested HTTP-client fields. Keep provider construction, API calls and certificate issuance out of import.
5. **SB-5.5 shared HTTP-client registry and inline/reference forms:** strict top-level registry, unique tags and version-specific HTTP/1.1, HTTP/2 and HTTP/3/QUIC variants; engine/platform gates, headers, TLS and dialer options, fallback behavior, and every inline object or shared-tag reference used by services, providers, endpoints, route/rule-set consumers and experimental APIs. Resolve missing/duplicate references and version-specific deprecated forms without making requests.
6. **SB-5.6 shared certificate, NTP and network-namespace root sections:** differential-audit the existing root validators against both pinned tags rather than duplicating already-covered work. Close any missing certificate-store/material/directory listable forms, NTP server/interval/write-to-system/dialer constraints, and default/unshare namespace variants, path and pid-file fields. Verify exact root field presence, defaults and strict unknown-field handling; import must not load certificate files, synchronize system time or create/unshare namespaces.
7. **SB-5.7 cross-section references and regression closure:** validate service/provider/HTTP-client tags and references across TLS, endpoints, DNS, route/rule-set downloads and experimental sections; duplicate-tag namespaces, unknown/self/missing references, cycles where applicable, inline-versus-shared precedence, secret redaction, archived-profile preservation and stable/beta rejection boundaries. Audit all validator call sites and ensure no service/provider/client is started or contacted.

**SB-5.5 implementation and source audit (2026-12-24):** the shared HTTP-client registry is strict and tag-unique. Both tracks validate the registered Go and Apple engines, HTTP versions 1/2/3, HTTP/1/HTTP2/HTTP3 variant constraints, shared HTTP2 tuning fields embedded in QUIC/HTTP3 options, headers, TLS, dialer options and typed window/stream values; beta-only connection rotation remains gated to v1.15. The Apple engine rejects unsupported HTTP-version, HTTP/2/QUIC and TLS fields, while its platform availability is kept distinct from schema admission. Reference closure now includes route defaults, remote rule sets, ACME/Origin CA providers, nested TLS providers, Tailcat, Hysteria2 Realm, API dashboard clients and DERP verification URL object tags. Shared references are resolved only against declared HTTP clients; inline client objects remain inline and their detour, namespace and DNS-resolver references are validated. HTTPClientOptions shared references use string tags; an ignored tag property in an inline options object is rejected. DERP's distinct HTTPClient object form permits a tag-only object with the URL, while mixed tag-plus-inline option objects are rejected. No request is made.

**SB-5.6 implementation and source audit (2026-12-24):** re-audited root certificate, NTP and network-namespace schemas against both exact option sources. Certificate store enums and listable certificate/path/directory fields remain strict. Enabled NTP requires a valid server; disabled NTP may omit it. Port, duration/boolean fields and dial options are validated. Network namespaces use the exact default/unshare discriminator forms, requiring a path for default and allowing only pid_file for unshare. Root NTP, shared HTTP clients, DNS transports, service listeners, DERP STUN listeners and DERP mesh dialers now resolve declared namespace tags; NTP, DNS-server and HTTP-client detours/domain resolvers are also checked, and DNS domain-resolver dependency cycles are rejected. Import does not read certificate files, synchronize time, or create namespaces.

**SB-5.7 implementation and source audit (2026-12-24):** closed the remaining service/provider/client reference paths and audited the whole validator dispatch. SSM API server mappings must resolve to a Shadowsocks inbound that is actually managed or has a nonempty users list; regular Shadowsocks, wrong-type and missing targets are rejected. Listener-based service detours resolve to inbound tags; USB/IP client service dialers resolve to outbound/endpoint and DNS resolver targets; DERP STUN detours resolve to inbound tags and DERP mesh detours resolve to outbound/endpoint tags. HTTP-client tags are checked in service/provider/route/endpoint consumers. Existing duplicate-tag, missing-reference, endpoint/outbound dependency-cycle and profile-archival checks remain in force. New fixtures cover positive and negative references, including namespace, NTP, HTTP-client, API dashboard, DERP, service detour and SSM API cases.

**SB-5 implementation checkpoint:** SB-5.1–SB-5.7 are implemented and source/diff-audited. SB-5.1–SB-5.4 are maintainer-verified. SB-5.5–SB-5.7 code and regression fixtures still await maintainer-local stable/beta focused tests, all-features tests, formatting, workspace tests and warning-denied Clippy before SB-5 is marked closed. SB-7 native exact-binary acceptance is tracked separately.

For each sub-phase, add positive and negative fixtures for both applicable tracks, test real-registration and stub-registration semantics separately, preserve complete source objects, use synthetic secret values, and audit the final diff and validator dispatch. Update this plan, `FORMAT_STATUS.md` and `IMPORTER_COVERAGE_MATRIX.md` after each implementation batch. After each sub-phase, provide Fish-compatible local commands for focused stable/beta tests, formatting, workspace tests and warning-denied Clippy; do not mark it maintainer-verified until the maintainer reports all checks passed. Native exact-binary differential validation remains SB-7. Import must never start services, issue/renew certificates, make provider/API requests, change system time, load host certificate stores, or create/mutate network namespaces.

### SB-4.1 implementation and source audit (2026-12-24)

- [x] Compared the exact v1.14.11 and v1.15.0-beta.5 include/registry.go endpoint registration lists. Stable registers WireGuard, OpenConnect, OpenVPN client/server and Tailscale. Beta retains those five and adds IKEv2 client/server, SSTP client/server and MASQUE client/server.
- [x] Checked real registration files and build-tag stubs. WireGuard, OpenConnect, OpenVPN, Tailscale, IKEv2 and SSTP remain schema-registered even when their optional implementation build tag is absent; the corresponding stub returns a runtime “not included in this build” error. MASQUE is directly registered in beta5 without a separate endpoint build-tag stub. Import schema acceptance must therefore follow registration, not a local runtime build selection.
- [x] Audited the shared endpoint envelope: endpoint type is required and version-registered; tag may be absent but, when present, must be a string; non-empty tags share one namespace across endpoint types and duplicates are rejected. Existing graph validation performs the non-empty duplicate check.
- [x] Added regression coverage for the exact stable/beta registry split, unknown endpoint rejection, malformed tag/type envelopes, cross-type duplicate endpoint tags, and exact endpoint-array archive preservation. Commit: bcc063fb.
- [x] Confirmed endpoint records are retained in the sing-box profile section and are not flattened into ProxyNode.
- [x] Maintainer-local focused stable/beta tests, formatting, workspace all-target/all-feature tests and warning-denied Clippy passed by maintainer report.

**SB-4.1 disposition:** implementation and source/diff audit complete; maintainer verification passed for stable 1.14.11 and prerelease 1.15.0-beta.5. No claim is made about runtime build availability or native binary validation.
### SB-4.2 existing endpoint differential implementation and source audit (2026-12-24)

- [x] Compared the stable and beta5 option structs and constructors for WireGuard, Tailscale, OpenConnect, OpenVPN client and OpenVPN server. The beta-only endpoint deltas are now represented explicitly rather than inferred from the stable validators.
- [x] WireGuard: retained beta-only endpoint on_demand and peer tag handling; peer-tag routing requires omitted allowed_ips, cannot mix with legacy AllowedIPs, and rejects duplicate/empty peer tags. Corrected explicit allowed_ips:null to be rejected, matching beta5's custom decoder; omission remains valid in peer-tag mode.
- [x] Tailscale: added beta-only on_demand, derp_region, derp_servers, disable_control_derp_servers, derp_dialer and wireguard_dialer. DERP server input accepts the upstream Listable string/object/array forms, checks server/port/TLS structure, and validates nested dialer fields. Constructor conflicts for DERP region/server selection and separate WireGuard dialer detours are covered.
- [x] OpenConnect: added beta-only on_demand. Beta5's F5 SAML capability is interactive authentication behavior for graphical clients/API, not a new endpoint option field; the existing flavor=f5 and strict form_entries schema are retained and exercised together.
- [x] OpenVPN client: added beta-only on_demand. OpenVPN server: added beta-only users[].address using the shared VPNServerUser schema; validates canonical prefixes, server-pool containment, non-empty username when an address is assigned, duplicate username consistency and overlapping user pools.
- [x] Corrected OpenVPN server's shared listener validation: ListenOptions.detour remains a string inbound reference in both tracks, not a beta outbound Tag Option. It now uses the ListenOptions validator rather than the outbound DialerOptions validator.
- [x] Added stable/beta positive and negative fixtures for on_demand gates, Tailscale DERP forms/dialers/conflicts, F5 form-entry coverage, WireGuard explicit-null behavior, OpenVPN server listener detours and per-user address pools. Relevant implementation/test commits include e54e1521, 398fbf4b, f67f7c9e, b7d00325, 83cb6bdf, 32e613c5, 31face7a, 056a9c24, abf14bba, 617ffa1c, e6d78646, 48623e71, c4a6b6f0, b67fcbed and 05fd1a02.
- [x] Source/diff audit checked beta5 option structs, endpoint constructors, the VPNServerUser address-pool builder and official endpoint migration/changelog documentation.
- [x] Maintainer-local focused stable/beta tests, formatting, workspace all-target/all-feature tests and warning-denied Clippy passed by maintainer report.

**SB-4.2 disposition:** implementation and source/diff audit complete; maintainer verification passed for stable 1.14.11 and prerelease 1.15.0-beta.5. Cross-section resolution for nested Tailscale DERP/WireGuard dialer references and OpenVPN server listener detour targets is completed in SB-4.6.

### SB-4.3 IKEv2 client/server implementation and source audit (2026-12-24)

- [x] Pinned the schema audit to \`SagerNet/sing-box\` \`v1.15.0-beta.5\`, including \`option/ikev2.go\`, \`protocol/ikev2/endpoint.go\`, \`client.go\`, \`server.go\` and \`dns_transport.go\`. The beta5 option structs are authoritative for this track; the live documentation has since evolved and currently shows fields such as \`gso\` and \`inner_domain_resolver\` that are not present in the pinned beta5 structs, so those later fields are deliberately not accepted here.
- [x] Added strict beta-only \`ikev2-client\` and \`ikev2-server\` validators and wired them into endpoint dispatch. Stable v1.14.11 continues to reject both types; beta endpoint records remain archived in the profile and are never flattened into ProxyNode or activated.
- [x] Client schema: ServerOptions, DialerOptions and versioned bind fields; UDP/UDP-encapsulation/TCP transport; NAT traversal port only with UDP; TCP fallback forbidden with TCP and TCP fallback port only when fallback is enabled; nonnegative UDP timeout; exactly one authentication method (PSK, username/password, client certificate/key, or EAP-TLS); inline/path material exclusivity and paired client credentials; optional CA sources; local/remote IKE identity parsing; beta \`on_demand\`.
- [x] Server schema: ListenOptions and shared IKEv2 options; static certificate/key pair or certificate-provider source; PSK, client-certificate CA, EAP-TLS and EAP-MSCHAPv2 user authentication; duplicate/empty user rejection; optional per-user address prefixes; valid server prefixes; user-prefix canonicality, containment and overlap checks matching upstream BuildVPNAddressPools; advertised routes; DNS and split-DNS domain validation.
- [x] Added proposal validation against \`sing-ikev2\`'s parser: encryption/integrity/PRF/DH/ESN token families, IKE PRF and primary-DH requirements, IKE \`noesn\` rejection, primary ML-KEM rejection with beta additional-KE (\`ke1_\`…\`ke7_\`) support, and \`post_quantum\` conflict with custom IKE proposals. \`Listable\` null/empty semantics follow the upstream generic decoder.
- [x] Added configured-identity validation for IP, FQDN, RFC822, key ID and DN forms, including known DN attribute names/OIDs, escaped separators, hex escapes, UTF-8 and control-character constraints.
- [x] Final source/diff audit correction: DN `#hex` attribute values must decode as one complete DER TLV (not merely contain even-length hex), and split-DNS names enforce the upstream 253-byte total limit as well as the 63-byte label limit. Added malformed-DER and overlong-domain regressions.
- [x] Matched server address-pool construction to pinned beta5 `option.BuildVPNAddressPools`: each assigned user prefix must be canonical, contained by a server prefix and non-overlapping with other users' pools; repeated usernames are rejected by the IKEv2 EAP user loader. Server prefixes themselves are parsed and masked by the constructor and are not subject to importer-invented reserved-host exclusions. The audit removed an over-strict usable-host calculation that rejected valid network-prefix and server-address allocations. Regression coverage includes `10.0.0.0/24` as a server pool and assigning `10.0.0.1/32` when the configured server prefix is `10.0.0.1/24`. Commits: `623dbbc` (validator correction), `6a4785d` (network-prefix regression), `c490987` (server-address assignment regression), and `342ca36` (noncanonical user-prefix regression).
- [x] Cross-checked client transport, proposal and identity behavior against the independent [Throne desktop IKEv2 implementation](https://github.com/throneproj/Throne/blob/59ce930717168db23cff6b5225e094b080064053/src/configs/outbounds/ikev2.cpp) and [ThroneForAndroid IKEv2 implementation](https://github.com/throneproj/ThroneForAndroid/blob/f7ec05f16b558eaf2fcb0984e4b2e45cf167a1a2/app/src/main/java/io/nekohasekai/sagernet/outbound/types/Ikev2.kt). These are corroborating implementations, not substitutes for the pinned upstream option structs and constructors.
- [x] Added positive/negative client and server fixtures for authentication exclusivity, EAP-TLS and certificate paths, proposal grammar and post-quantum conflicts, identity forms, transport conflicts, server certificate providers, DNS/routes, user address pools, nullable Listable fields, IPv4/IPv6 point-to-point pools and IPv4-mapped prefixes.
- [x] Kept runtime work out of import: no certificate-file reads/parsing, certificate issuance, remote authentication, listener/device creation, route/DNS mutation or VPN activation. Native sing-box validation remains SB-7.
- [x] Re-audited the address-pool validator against `option.BuildVPNAddressPools` and `sing-ikev2` server construction; removed the non-upstream reserved-address heuristic and added positive/negative regressions.
- [x] Maintainer-local focused beta5 tests, formatting, workspace all-target/all-feature tests and warning-denied Clippy passed by maintainer report.

**SB-4.3 disposition:** implementation and source/diff audit complete; maintainer verification passed for stable 1.14.11 and prerelease 1.15.0-beta.5.

### SB-4.4 SSTP client/server implementation and source audit (2026-12-24)

- [x] Pinned the beta-only schema to `SagerNet/sing-box` `v1.15.0-beta.5`; audited `option/sstp.go`, `option/inbound.go` (`UDPNATBehavior`), `protocol/sstp/client.go`, `server.go`, `tls.go`, the endpoint registration and constructor call paths. Stable v1.14.11 does not register either SSTP endpoint.
- [x] Cross-checked the official [SSTP client schema](https://sing-box.sagernet.org/en/docs/configuration/endpoint/sstp-client/) and [SSTP server schema](https://sing-box.sagernet.org/en/docs/configuration/endpoint/sstp-server/) against the pinned Go structs. Later live-document changes are not treated as beta5 schema evidence.
- [x] Compared independent SSTP implementations for protocol-level behavior and configuration concepts: [sstp-client](https://gitlab.com/sstp-project/sstp-client), [ACCEL-PPP](https://github.com/accel-ppp/accel-ppp), and [sorz/sstp-server](https://github.com/sorz/sstp-server). Their PPP authentication, TLS, MPPE, address-pool and DNS behavior corroborates the protocol concepts; their config syntax is not copied into sing-box's schema.
- [x] Added strict beta-only `sstp-client` and `sstp-server` validators and endpoint dispatch. Stable 1.14.11 rejects both. Unknown fields and malformed nested structures fail closed; accepted endpoint records remain archived and are never flattened into `ProxyNode`.
- [x] Client schema covers required server and enabled outbound TLS, optional server port, independent optional username/password credentials, outer identity, ordered PPP auth methods and their `auth.Config.Validate` cross-field requirements, EAP-TLS inner TLS CA/client-certificate/key `Listable` scalar-or-array fields and path-string types, upstream independent inline-over-path precedence for certificate and key sources (including valid mixed-source pairs), client-certificate requirements for EAP-TLS, explicit PAP credential-length limits, MPPE, UDP timeout, on-demand behavior, UDP NAT fields and shared dialer/bind options.
- [x] Server schema covers strict ListenOptions (removed legacy inbound/proxy-protocol fields rejected), enabled inbound TLS with a certificate/key pair or supported certificate provider/ACME source, server address pools matching `sing-sstp` `ip.NewPool` range semantics, user/password records (empty credentials remain valid where upstream permits), per-user address allocations, PPP auth-method/user/EAP-TLS cross-field rules, EAP-TLS client-CA inline/path arrays, MPPE, advertised routes, DNS, search domains, IPv4 WINS addresses and shared UDP NAT/device fields.
- [x] Mirrored the pinned beta5 `option.BuildVPNAddressPools` and `SagerNet/sing-sstp/internal/ip/pool.go` behavior: canonical user prefixes, containment, same-username address-list consistency, cross-user overlap, usable-address intersection, server-address removal, IPv4 network/broadcast handling, IPv6 network handling, and `/31`/`/127` point-to-point acceptance while rejecting unusable `/32`/`/128` pools. No endpoint activation, certificate-file reads, certificate issuance, remote authentication, listener/device creation or host networking mutation is performed during import.
- [x] Added positive/negative client/server schema fixtures and updated the multi-endpoint archive fixture to use valid SSTP client/server records. The test verifies complete original endpoint preservation and no `ProxyNode` flattening.
- [x] Source/diff audit reviewed strict allowed-key sets, dispatch conditions, version gates, nested TLS/EAP-TLS handling, `Listable` scalar/array acceptance, independent inline/path precedence, user-pool reuse and all fixture call sites. Endpoint references and detour graph resolution are closed in SB-4.6.
- [ ] Maintainer-local focused beta5 tests, formatting, workspace all-target/all-feature tests and warning-denied Clippy.

**SB-4.4 disposition:** implementation, source/diff audit and maintainer verification complete (2026-12-24).

### SB-4.5 MASQUE client/server implementation and source audit (2026-12-24)

- [x] Pinned the beta-only schema to `SagerNet/sing-box` `v1.15.0-beta.5`; audited `option/masque.go`, `option/http.go`, `option/vpn.go`, `option/inbound.go`, `protocol/masque/client.go`, `server.go`, `transport/masque/client.go`, `server.go`, `template.go`, `pool.go`, and the endpoint registry/constructor paths. Stable v1.14.11 does not register either MASQUE endpoint.
- [x] Cross-checked the official [MASQUE client schema](https://sing-box.sagernet.org/en/docs/configuration/endpoint/masque-client/), [MASQUE server schema](https://sing-box.sagernet.org/en/docs/configuration/endpoint/masque-server/), [HTTP2 fields](https://sing-box.sagernet.org/en/docs/configuration/shared/http2/), [QUIC fields](https://sing-box.sagernet.org/en/docs/configuration/shared/quic/) and [beta5 changelog](https://sing-box.sagernet.org/en/docs/changelog/) against the pinned option structs and constructors. Beta5's `disable_capsule_context_id` replaces the earlier `capsule_include_context_id`; only the beta5 field is accepted.
- [x] Cross-checked independent RFC 9484 implementations: [connect-ip-rs](https://github.com/howyay/connect-ip-rs), [masque-rs](https://github.com/Kotodian/masque-rs), [connect-ip-go](https://github.com/quic-go/connect-ip-go) and [Pasque](https://github.com/PasiSa/pasque). Their ADDRESS_ASSIGN/ADDRESS_REQUEST, ROUTE_ADVERTISEMENT, capsule and datagram behavior was used as protocol-level evidence, not as substitutes for sing-box's option schema.
- [x] Audited Cloudflare WARP implementations separately ([usque-rs](https://github.com/FireMasterK/usque-rs) and its [interop analysis](https://github.com/howyay/connect-ip-rs/blob/main/docs/warp-interop-analysis.md)); WARP's `cf-connect-ip`, registration, certificate/key and service-specific behavior is not standard RFC 9484 config. Also reviewed Mihomo-oriented MASQUE implementations. No Cloudflare private-key, registration, or WARP-only fields were imported into the standard sing-box endpoint schema; arbitrary protocol tokens remain bounded by HTTP token syntax as sing-box permits a custom token.
- [x] Added strict beta-only `masque-client` and `masque-server` validators and endpoint dispatch. Stable 1.14.11 rejects both. Unknown root/user fields fail closed; all accepted endpoint records remain archived and are never flattened into `ProxyNode`.
- [x] Client schema covers required server/port, optional Basic credentials, protocol token, URI-template path, HTTP headers, HTTP/1.1–HTTP/3 version selection, TLS requirements, version fallback, HTTP/2 CONNECT mode, beta5 capsule context-ID flag, static addresses, advertised routes, UDP timeout, on-demand, connection rotation, HTTP2/QUIC transport fields and shared dial/bind options. Cross-field checks reject HTTP/2+ Host override, HTTP/2 without TLS when fallback is disabled, HTTP/3 without enabled TLS, and HTTP/1-only transport-field misuse.
- [x] Server schema covers ListenOptions, version list/defaults, TLS requirement when HTTP/3 is enabled, URI-template path, one address pool per IP family, advertised routes, HTTP2/QUIC fields, UDP NAT/device settings and HTTP Basic users.
- [x] Reproduced `option.BuildVPNAddressPools`, `masque.newAddressPool` and `buildAllowedRoutes` validation: canonical user prefixes, pool containment, reserved server/network/broadcast addresses, usable allocations, duplicate-username consistency, cross-user pool overlap, canonical allowed routes, exclusion when a route's starting address is inside a server pool, and cross-user route overlap. Duplicate identical username entries follow upstream same-list consistency; duplicate routes inside one user's list are accepted as in the pinned constructor.
- [x] Added positive/negative client/server fixtures for HTTP versions, TLS/fallback, headers/Host, protocol tokens, URI templates, capsule field versioning, server pools, usable addresses, user pool containment/overlap, per-user allowed-route authorization and stable-version rejection. Updated the multi-endpoint archive fixture to valid MASQUE records.
- [x] Source/diff audit reviewed root and nested allowed-key sets, feature-track dispatch, HTTP2/QUIC version gates, TLS and fallback cross-fields, URI-template expansion constraints, IP pool arithmetic, exact `buildAllowedRoutes` duplicate/overlap semantics, and fixture preservation. No network, TLS handshake, certificate read, auth exchange, listener, TUN interface, route or host mutation is performed during import.
- [ ] Maintainer-local focused beta5 tests, formatting, workspace all-target/all-feature tests and warning-denied Clippy.

**SB-4.5 disposition:** implementation, source/diff audit and maintainer verification complete (2026-12-24). SB-4.6 endpoint-reference graph and regression closure is implemented, source/diff-audited and maintainer-verified.


### SB-4.6 endpoint graph and regression closure (2026-12-24)

- [x] Re-audited the tagged beta5 DialerOptions, ListenOptions, CertificateProviderOptions, DomainResolveOptions, Tailscale nested dialers, and the stable OpenVPN server listener options against the endpoint constructors and registry.
- [x] Distinguished client endpoint DialerOptions.detour (outbound/endpoint manager) from server endpoint ListenOptions.detour (inbound manager) for OpenVPN server, IKEv2 server, SSTP server and MASQUE server. Listener detours must resolve to declared inbound tags; they are not outbound graph edges.
- [x] Extended dependency-cycle validation to include nested Tailscale derp_dialer.detour and wireguard_dialer.detour references alongside endpoint-level client detours and outbound/group edges.
- [x] Resolved endpoint-level and nested Tailscale dialer netns and domain_resolver references. Missing namespace or DNS server tags are rejected; duplicate namespace tags remain rejected.
- [x] Resolved direct IKEv2 server certificate_provider tag references and inline provider HTTP-client references, plus SSTP/MASQUE endpoint TLS certificate-provider references (tag and inline HTTP-client forms).
- [x] Reconfirmed DNS transport endpoint type matching for Tailscale, OpenConnect, OpenVPN, IKEv2 and SSTP; route final/action/group references; preferred_by support for stable and beta endpoint types; endpoint/outbound detours; beta parameterized WireGuard/Tailscale references; duplicate and cross-namespace endpoint/outbound tags; and stable-versus-beta endpoint registry rejection.
- [x] Added regression fixtures for all four listener endpoint detour families, client endpoint detours, endpoint-to-endpoint cycles, nested Tailscale detour cycles, endpoint/nested DNS resolver and namespace references, certificate-provider and HTTP-client references, and beta-only server-endpoint preferred_by.
- [x] Audited that every endpoint remains complete archived profile data and is never flattened into ProxyNode or activated. Import performs no endpoint construction, VPN/TUN startup, certificate reads/issuance, remote authentication, listener/device creation, or host route/DNS/network mutation.
- [x] Source/diff audit reviewed every endpoint detour/reference call site, graph construction, version gate, certificate-provider tag namespace, DNS and route reference path, duplicate-tag behavior and all new regression fixtures. Upstream evidence is pinned to SagerNet/sing-box v1.14.11 and v1.15.0-beta.5; beta5 remains prerelease, not stable or LTS.
- [ ] Maintainer-local focused stable/beta endpoint tests, cargo fmt --all -- --check, workspace all-target/all-feature tests and warning-denied Clippy.

**SB-4.6 disposition:** implementation, source/diff audit and maintainer verification complete (2026-12-24). SB-4 is closed; native sing-box binary validation remains SB-7.



## Step 0 — Establish a versioned evidence baseline

- [x] Record the initial source applications/formats and upstream runtime versions in scope, with checked date and authoritative documentation/release links; mobile-exporter generation versions remain explicitly unknown/pending.
- [x] Keep sing-box 1.14.11 as the established stable compatibility baseline.
- [x] Add a parallel sing-box 1.15 prerelease audit track, pinned to the exact beta tag/commit; do not call 1.15 stable or LTS until upstream publishes that status.
- [x] Establish the shared/versioned sing-box feature architecture: `sing-box-core` is shared; `sing-box-1-14` and `sing-box-1-15` compile independent schema tracks; legacy `sing-box` remains the stable 1.14 facade. Explicit importer instances have distinct registry IDs and may coexist. Maintainer verification of the new feature combinations is pending.
- [x] Keep the stable 1.14.11 and prerelease 1.15.0-beta.5 schema fixtures, negative version-gate tests, and source references separate. When 1.15 becomes stable/LTS, promote its pinned release to the supported baseline without removing 1.14 compatibility.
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

**Required core order:** (1) close Mihomo v1.19.34 M15/M16 maintainer verification and M17 native differential, (2) close the remaining sing-box SB-5.5–SB-5.7 Rust verification and beta.5 native differential if beta parity is required, (3) keep the already-closed Xray v26.11.9 importer acceptance as the completed reference baseline. Do not begin OpenVPN/WireGuard/AmneziaWG or mobile-format coverage until all three core structured importers meet the completion criteria. Preliminary NPVS work already landed is retained but deferred from the active roadmap.

### Sing-box work is split into independently closable phases

The sing-box campaign is one importer milestone, but it is **not one implementation batch**. Close each phase below with its own source audit, implementation commits, regression tests, plan/progress update, code review, and maintainer verification before starting the next phase. Keep both pinned schema tracks active throughout: stable **1.14.11** and prerelease **1.15.0-beta.5**. Do not describe beta5 as stable or LTS.

The phase boundaries follow the actual root configuration and registry structure in the [official configuration overview](https://sing-box.sagernet.org/en/docs/configuration/) and the [endpoint reference](https://sing-box.sagernet.org/en/docs/configuration/endpoint/). Each phase must inspect the tagged option structs, registration tables, constructors/runtime validation and documentation—not infer support from JSON shape alone.

| Phase | Scope and deliverables | Current state |
|---|---|---|
| **SB-0 — Versioned foundation and shared primitives** | Keep the sing-box-core, sing-box-1-14, and sing-box-1-15 feature architecture; explicit versioned importer IDs; version gates; shared TLS, dial, duration, address, multiplex and transport primitives; independent feature-matrix behavior. | **Implemented and maintainer-verified** for the architecture/initial feature matrix. Continue to add shared primitives only when later phases identify a concrete common requirement. |
| **SB-1 — DNS subsystem** | DNS root/client options; every registered DNS transport; DNS rule and logical-rule variants; all DNS actions; matcher semantics; server/endpoint/service/rule-set references; ordering and runtime constraints; beta-only transport and field gates. Include exact native fixtures for semantics intentionally not duplicated in Rust. | **Implemented; maintainer reported checks passing.** Keep native-binary checks in SB-7 until the exact binaries are run. |
| **SB-2 — Inbound registry and protocol schemas** | Reconcile the complete inbound registry for both tags. Validate common listener fields and every inbound's protocol-specific options, credentials/users, TLS containers, V2Ray transports, multiplex, fallbacks, references and constructor constraints. Explicitly classify build-tagged, deprecated, removed and non-standalone entries. | **Maintainer-verified (2026-12-23): all eight sub-phases passed focused 1.14.11/1.15.0-beta.5 feature-track tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy.** |
| **SB-3 — Outbound registry and protocol schemas** | Reconcile every registered outbound type for both tags. Validate each protocol's required/optional fields, credentials, TLS/REALITY/ECH, transports, multiplex, detours, dial options, version-specific fields and constructor constraints. Explicitly classify selectors, URL tests, direct/block/bridge and other non-standalone or graph-dependent types rather than flattening them. | **Maintainer-verified (2026-12-24): focused stable/beta tests, full workspace tests, formatting and warning-denied Clippy passed after final WireGuard fixture correction.** |
| **SB-4 — Endpoint registry and endpoint schemas** | Audit all endpoint types and their full nested schemas, including WireGuard, Tailscale, OpenConnect, OpenVPN client/server, and beta-only IKEv2, SSTP and MASQUE variants. Validate peer/device/authentication fields and references; preserve endpoint objects rather than projecting them into standalone proxy nodes. | **Maintainer-verified (2026-12-24):** SB-4.1–4.6 implementation, source/diff audit, formatting, focused structured tests, workspace all-target/all-feature tests and warning-denied Clippy all passed. Native exact-binary validation remains SB-7. |
| **SB-5 — Services, certificate providers and shared root services** | Audit service registrations and schemas; certificate and certificate-provider options; HTTP clients; network namespaces; NTP and other root service sections. Validate provider/client/service references, duplicate tags, ordering and constructor/runtime requirements. | SB-5.1–SB-5.7 implemented and source/diff-audited; SB-5.1–SB-5.4 maintainer-verified; final SB-5.5–SB-5.7 maintainer verification pending. |
| **SB-6 — Routing, rule sets and experimental sections** | Audit route root options, route rules and logical rules, rule-set formats and sources, route actions, sniff/resolve behavior, network strategy, endpoint/outbound references, experimental cache/Clash API/V2Ray API options, and version/deprecation gates. Preserve profile-level graph semantics. | **Implemented, source/diff-audited and maintainer-verified** on stable 1.14.11 and prerelease beta.5; native runtime behavior remains SB-7. |
| **SB-7 — Whole-profile graph, differential and native acceptance** | Validate the complete root document and cross-section references across DNS, inbounds, outbounds, endpoints, services, certificate providers, HTTP clients, route rules and rule sets. Add 1.14-vs-1.15 differential fixtures; run exact-version native positive/negative fixtures with both pinned binaries; record accepted, rejected, archived-only and build-dependent cases. | Stable v1.14.11 SB-7.1–SB-7.8 closed and evidenced. Prerelease beta.5 SB-7.1–SB-7.4 reported passing; SB-7.5–SB-7.8 and exact binary provenance remain pending. |



### SB-7 native acceptance sub-phase sequence

Keep stable sing-box **v1.14.11** and prerelease **v1.15.0-beta.5** as separate exact executable targets. Native checks supplement the Rust importer tests; they do not turn the importer into a sing-box runtime dependency and must never activate services, interfaces, routes, or remote connections.

| Sub-phase | Scope | Acceptance focus |
|---|---|---|
| **SB-7.1 — Exact binary and provenance baseline** | Record absolute executable paths, exact `sing-box version` output, release/tag provenance, SHA-256 digests and execution date; isolate stable and prerelease commands and logs. | Stable provenance recorded in the stable closure; beta.5 exact-version execution was reported, but its binary path/digest/provenance record remains pending. |
| **SB-7.2 — Outbound, transport and TLS differential** | Exercise the stable/beta TLS field boundary, Naive connection-rotation option, stable address versus beta CIDR bind-address decoder, transport/TLS option construction and malformed TLS values. | Stable complete; beta.5 native pass reported. |
| **SB-7.3 — DNS native semantics** | Exercise default/logical DNS rule construction, matcher CIDR and port-range parsing, Go RE2 compilation, `match_response`, DNS response resource-record zone text and Base64 wire-format decoding. | Stable complete; beta.5 native pass reported. |
| **SB-7.4 — Route matcher native validation** | Exercise domain/domain-suffix constructor constraints, Go RE2 domain/process-path/package-name expressions, empty matcher lists and valid mixed matcher construction. | Stable complete; beta.5 native pass reported. |
| **SB-7.5 — RuleSet native parsing and file semantics** | Validate inline/local/remote RuleSet construction, format inference, multi-tag placeholder rules and native local source-file parsing. | Stable complete; beta.5 exact-binary execution pending. |
| **SB-7.6 — Route references and action constructors** | Validate cross-section references, versioned OutboundReference forms, route action decoding and constructor-only constraints. | Stable complete; beta.5 exact-binary execution pending. |
| **SB-7.7 — Experimental/runtime construction boundaries** | Validate cache/debug/Clash API constructor constraints and version-only experimental fields without starting listeners or mutating runtime state. | Stable complete; beta.5 exact-binary execution pending. |
| **SB-7.8 — Final differential acceptance** | Reconcile the entire fixture inventory, record accepted/rejected/archived-only/build-dependent outcomes and close remaining native-only gaps. | Stable closed; beta.5 reconciliation pending. |

**SB-7 reconciliation (2026-12-27):** stable v1.14.11 SB-7.1–SB-7.8 is closed with exact binary provenance and maintainer-reported native fixture execution; see [SING_BOX_STABLE_1_14_11_CLOSURE.md](SING_BOX_STABLE_1_14_11_CLOSURE.md). Beta.5 SB-7.1–SB-7.4 native passes were reported, but beta.5 SB-7.5–SB-7.7 execution and complete beta provenance remain pending; beta.5 SB-7.8 is therefore not closed. See [SING_BOX_NATIVE_VALIDATION.md](SING_BOX_NATIVE_VALIDATION.md).

**SB-3 implementation closure (2026-12-24; source/diff audit and maintainer Rust verification complete):**

- [x] **SB-3.1 registry and shared outbound behavior:** reconcile stable 1.14.11 and beta5 outbound registries, build-tag real/stub variants, removed stubs, endpoint-only types and non-standalone/profile-only entries. Strictly validate common DialerOptions, version-specific detour forms, selector/URL-test group options, group defaults, and the outbound/endpoint dependency graph. Direct outbounds are included in detour validation; bridge and block retain their distinct option shapes.
- [x] **SB-3.2 primary proxy schemas:** strict VLESS, VMess, Trojan and Shadowsocks fields, credentials, TLS/REALITY, transport, multiplex, user/cipher combinations, and constructor constraints.
- [x] **SB-3.3 secondary proxy schemas:** strict Snell, SSH, SOCKS, HTTP, ShadowTLS, AnyTLS and Naive fields, authentication, TLS, transport, nested settings and version/build gates.
- [x] **SB-3.4 QUIC schemas:** strict Hysteria, Hysteria2 and TUIC fields, TLS, QUIC limits/windows, byte-rate/Mbps precedence, port hopping, Hysteria2 obfuscation/BBR/Realm/STUN/port-mapping options, and TUIC UDP relay modes. Profile-only port-hopping and Realm configurations are preserved and explicitly skipped rather than flattened into a node without one concrete server port.
- [x] **SB-3.5 closure audit:** apply protocol validators consistently to standalone and profile outbounds; validate group members/defaults, endpoint references, detours and cycles; reject duplicate, missing, self and derived-tag collisions; and preserve profile-only graph semantics. Stable string references and beta5 OutboundReference objects are version-gated. Beta5 parameterized references are accepted only for registered ParameterizedOutbound endpoint schemas: WireGuard peer selection and Tailscale exit-node selection. WireGuard peer tags/on_demand are beta-only; peer selection requires the non-legacy peer-routing mode. The same reference validation covers DNS transport detours, route final/action targets, remote rule-set download detours, endpoint/outbound detours, Reality handshake detours, and Tailcat/Cloudflared dialer detours.
- [x] Compare the relevant tagged option structs, registration tables, constructors, protocol implementations and build-tag stubs for both pinned tags; review the final diff and duplicate definitions.
- [ ] Maintainer verification: run focused sing-box-1-14 and sing-box-1-15 tests, full workspace all-target/all-feature tests, cargo fmt --all -- --check, and warning-denied Clippy. Do not mark SB-3 maintainer-verified until the maintainer reports all checks passing.
- [ ] Native sing-box 1.14.11 and 1.15.0-beta.5 binary differential fixtures remain in SB-7; SB-3 source audit does not claim native runtime validation.
**2026-12-23 SB-2.7/SB-2.8 special-inbound and registry-closure batch:** compared both pinned option/tun.go, option/tun_platform.go, protocol/tun/inbound.go, option/cloudflared.go, protocol/cloudflare/inbound.go, option/tailcat.go, protocol/tailscale/tailcat_inbound.go, tailcat_derp.go, tailcat_key.go, option/netns.go, and the corresponding include/registry.go plus build-tagged include/stub files. TUN now has a dedicated strict schema for interface/netns, MTU, IP/prefix lists, DNS mode/address, route and rule-set filters, UID and UID-range syntax, MAC filters, UDP timeout/NAT behavior, fwmarks, platform HTTP proxy and legacy removed fields. Constructor constraints auto_redirect requires auto_route, and beta multi_queue requires the Go stack; host-specific Linux/App Store availability is not guessed. Cloudflared validates its Base64 JSON token envelope (account tag, tunnel UUID, optional secret and endpoint/region exclusivity), HA/protocol/post-quantum/edge-IP/datagram/grace-period/region fields and both independent dialer option objects. Tailcat is accepted only in the beta schema; its private/preshared/user keys must decode as standard Base64 to exactly 32 bytes, the private key must be nonzero, user public keys must be unique, and DERP map URLs/region/server alternatives, conflicts, nested outbound TLS, HTTP client and dialer fields are checked. Cloudflared remains registered through with_cloudflared or its error stub; Tailcat is registered in beta through with_tailscale or its error stub. Neither registry presence nor schema acceptance claims runtime availability.

The final inbound reference pass now distinguishes common ListenOptions.detour (inbound-manager target) from Cloudflared/Tailcat DialerOptions.detour (outbound-manager target). It also resolves TUN route-address-set and route-exclude-address-set tags, Cloudflared control/tunnel dialer DNS resolvers and network namespaces, Tailcat DNS resolver/HTTP-client/network-namespace references, and duplicate network-namespace tags. Tailcat's beta-only detour representation is handled separately from the common inbound detour. The removed ShadowsocksR error stub remains explicitly rejected. Regression coverage is committed; consolidated Rust verification is pending maintainer execution. Native validation for build-tagged implementations remains in SB-7.

Upstream references: [v1.14.11 option/tun.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/tun.go), [option/tun_platform.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/tun_platform.go), [protocol/tun/inbound.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/tun/inbound.go), [option/cloudflared.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/cloudflared.go), [protocol/cloudflare/inbound.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/cloudflare/inbound.go), [stable registry](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/registry.go), [Cloudflared build-tag stub](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/cloudflared_stub.go), [beta option/tailcat.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/tailcat.go), [protocol/tailscale/tailcat_inbound.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/tailscale/tailcat_inbound.go), [protocol/tailscale/tailcat_derp.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/tailscale/tailcat_derp.go), [protocol/tailscale/tailcat_key.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/tailscale/tailcat_key.go), [beta include/tailscale_stub.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/tailscale_stub.go), and [option/netns.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/netns.go). Implementation commits include 424ceeac, 2f510e28, 7571352b, ca33cc52, 201edc8d, 127d7569, c66dfbf8, 4899592b, fc1aa009, b22f334c, 951ff78b, 654c6aa3, 69e2960f, cc39026a, 82641970, 0ff10eb0, and e3b0cecd.

#### SB-2 inbound sub-phase sequence

SB-2 is divided into the following local-test checkpoints. Complete one sub-phase, perform its full diff/code/format/test audit, and request maintainer verification before starting the next. Keep v1.14.11 and v1.15.0-beta.5 separate in every test and source comparison.

| Sub-phase | Scope | Current status |
|---|---|---|
| **SB-2.1 — Registry inventory, shared listener and basic inbounds** | Exact registry inventory for both tags; `ListenOptions` semantics and removed legacy fields; direct, redirect, TProxy and SOCKS inbound schemas; shared tag/network/listen constraints; profile-only preservation boundary. | **Implementation, static audit, and maintainer verification complete (2026-12-23).** |
| **SB-2.2 — HTTP and mixed inbounds** | HTTP/mixed options, auth users, TLS/ACME/ECH/REALITY, domain resolver, HTTP protocol versions, HTTP/2/HTTP/3 settings, exact `MemoryBytes` receive-window units, system-proxy flags and constructor constraints. | **Maintainer-verified (2026-12-23): focused HTTP/mixed regressions, both structured feature tracks, formatting, full workspace tests and warning-denied Clippy passed against the refreshed pins.** |
| **SB-2.3 — Shadowsocks and Snell inbounds** | Cipher/method registry, standard and 2022 credentials, multi-user/managed/relay modes, relay destinations, UDP timeout/multiplex, Snell v5/v6 PSK/user-key/obfuscation modes and constructor behavior. | **Maintainer-verified (2026-12-23):** flattened Snell v5/v6 fields and ignored top-level Shadowsocks passwords in `none` and AEAD multi-user/managed modes are covered by regression tests; formatting, both feature tracks, full workspace tests and warning-denied Clippy passed. |
| **SB-2.4 — VMess and Trojan inbounds** | User identity and duplicate semantics, alterId/version behavior, TLS container and certificate references, V2Ray transports, multiplex, Trojan fallback and ALPN fallback requirements. | **Implementation complete; final compile regression repaired; maintainer verification pending.** VMess and VLESS both use UUIDv5 fallback for non-UUID strings; VMess negative alterId is accepted by the upstream constructor and behaves as zero. Duplicate effective identities are rejected to prevent ambiguous user mapping. Trojan now matches its username-to-password-list authenticator semantics. |
| **SB-2.5 — VLESS, AnyTLS, ShadowTLS and Naive inbounds** | Full option structs, auth/credential rules, TLS and REALITY combinations, transport/multiplex settings, fallback behavior, version gates and constructor validation. | **Implementation and source audit complete; maintainer verification pending.** Added strict per-protocol validators and stable/beta regression coverage. Version-specific behavior includes VLESS UUIDv5 fallback, AnyTLS padding defaults and ShadowTLS dialer detour references. Naive enforces non-empty users and TLS when the default/UDP network includes QUIC. |
| **SB-2.6 — QUIC protocol inbounds** | Hysteria, TUIC and Hysteria2 option schemas, TLS/obfuscation/authentication, congestion/bandwidth, packet and listener options; distinguish `with_quic` implementations from registered `ErrQUICNotIncluded` stubs. | **Implementation and source audit complete; maintainer verification pending.** Hysteria/TUIC/Hysteria2 share the validated QUIC option fields; Hysteria auth bytes/string precedence and password collisions, Hysteria2 obfs/masquerade/Realm/IP-family rules, and TUIC UUID/timer/congestion rules are covered. Both tags register `ErrQUICNotIncluded` stubs without `with_quic`; the schema remains parseable, while runtime availability is build-tag dependent. |
| **SB-2.7 — TUN, Cloudflared and Tailcat special inbounds** | TUN interface/address/route/DNS/MTU and platform fields; Cloudflared schema; beta-only Tailcat schema; distinguish `with_cloudflared`/`with_tailscale` implementations from build stubs and preserve profile semantics without activating them. | **Implementation and source audit complete; maintainer verification pending.** TUN validates typed address/routing/filter fields, base-0 marks and UID ranges, MAC filters, platform HTTP proxy, legacy-field rejection and the beta multi_queue/stack constraint. Cloudflared validates its Base64 JSON token envelope (account, tunnel UUID, secret and endpoint/region constraints), option enums, duration and both dialers. Tailcat is beta-only and validates nonzero 32-byte standard-Base64 keys, unique user public keys, DERP URL/modes/conflicts, nested TLS and dialer options. Build-tag stubs remain distinct from runtime availability. |
| **SB-2.8 — Registry closure and inbound cross-reference audit** | Exact full inbound type matrix for both tags; removed ShadowsocksR stub; beta-only gates; duplicate tags; detour/network-namespace/certificate-provider and other cross-section references; unknown field/type negative cases; version differential fixtures and final SB-2 audit. | **Implementation and source audit complete; maintainer verification pending.** Stable registry entries, beta-only Tailcat and removed ShadowsocksR disposition are explicit. Inbound tags and network-namespace tags are checked for duplicates; common inbound detours resolve to inbounds, Tailcat/Cloudflared dialer detours resolve to outbounds, DNS resolver references resolve to DNS servers, TUN route-address-set references resolve to rule sets, Tailcat HTTP-client tags resolve, and TLS certificate-provider references remain checked. |

**SB-2 sub-phase exit rule:** no known registered type may fall through to permissive acceptance. Every type must either have a dedicated validator, a documented intentionally opaque archival path with an explicit preservation guarantee, or a specific rejected/stub/build-profile disposition. Tests must cover unknown fields and wrong nested types for every dedicated schema. The importer must never start listeners or apply TUN/routes/system proxy behavior.

#### SB-3 outbound sub-phase sequence

Keep stable **v1.14.11** and prerelease **v1.15.0-beta.5** as independent schema tracks throughout this phase. Each sub-phase follows the same source-first, commit-by-commit, regression-test, diff-audit and maintainer-verification workflow as SB-2.

| Sub-phase | Scope | Acceptance focus |
|---|---|---|
| **SB-3.1 — Registry inventory, common dialer and graph-only outbounds** | Compare both exact `include/registry.go` files and all real/stub registration helpers. Audit common `DialerOptions`/`ServerOptions`, detour and DNS-resolver references, network namespace references, and the `direct`, `block`, `bridge`, `selector`, `urltest`, and `tor` schemas. Classify removed ShadowsocksR/WireGuard stubs, conditional Naive/QUIC builds, and beta-only Tailcat. | Every registered type has an explicit per-version/build disposition; group members/defaults and dialer references resolve to declared outbound tags; graph-only and local-service types are never flattened into standalone proxy nodes. |
| **SB-3.2 — VLESS, VMess, Trojan and Shadowsocks** | Reconcile full tagged option structs and constructors, credentials and defaults, cipher/UUID/flow/security semantics, UDP-over-TCP, multiplex, transport, TLS and packet encoding. | Positive/negative field-level fixtures for both tags; no unknown nested or top-level field is silently accepted. |
| **SB-3.3 — Snell, SSH, SOCKS, HTTP, ShadowTLS, AnyTLS and Naive** | Audit versioned Snell v4/v6, SSH authentication and key lists, SOCKS/HTTP auth and UDP behavior, ShadowTLS versions/TLS requirements, AnyTLS timers/metadata, and Naive TLS/QUIC/HTTP headers/windows plus its build-tag stub. | Constructor-required fields and type/range constraints are checked; build-tag availability is documented separately from schema validity. |
| **SB-3.4 — Hysteria, Hysteria2 and TUIC** | Audit QUIC option structs and constructors, auth/obfs, bandwidth, port hopping, receive windows, congestion, UDP relay, TLS, Realm-related fields and `with_quic` versus stub registrations. | Stable/beta schemas remain separate; no claim of runtime availability when the binary has no QUIC build tag. |
| **SB-3.5 — Cross-protocol closure and outbound reference audit** | Reconcile all accepted outbound keys against the complete registry; validate cross-protocol TLS/transport/multiplex/dialer combinations, outbound graph references, duplicate tags, deprecated/removed names and beta-only fields. | Every registry entry has a validated, archived-only, graph-only, build-dependent, removed, or explicitly unsupported disposition; focused tests, both feature tracks, workspace tests, formatting and warning-denied Clippy pass before SB-3 closes. |

**SB-3 phase rule:** an outbound that requires a graph, local process, endpoint, or runtime service must remain profile-level data with an explicit skip reason; it must not be coerced into a `ProxyNode`. Registry presence is not runtime availability. The importer never launches Tor, creates a bridge, selects a group member, starts a proxy, or activates a dialer.

**Rules for closing each phase**

1. Read this plan and the current FORMAT_STATUS.md/coverage matrix before changing code.
2. Research the exact tagged upstream source for every touched schema: registration table, option type, constructor, helper/runtime validation and official docs. Record useful upstream code references in the audit/progress notes.
3. Implement in reviewable commits; a phase may contain multiple batches and multiple commits.
4. Update this plan and FORMAT_STATUS.md at the phase boundary, accurately distinguishing implemented, maintainer-verified and native-verified work.
5. Review the complete diff and re-check version gates, reference resolution, loss/preservation behavior, untrusted-input bounds and tests before moving on.
6. Ask the maintainer to run the focused tests and relevant feature matrix. Do not mark a phase verified based on code review alone.
7. Do not start the next phase until the current phase's acceptance criteria are met, except for clearly documented shared infrastructure that is required to unblock it.

**Per-phase acceptance:** every registered item has an explicit disposition for both versions (validated, archived/preserved, unsupported with a reason, build-profile-dependent, deprecated/removed, or not a standalone node); accepted schemas have positive and negative regression fixtures; version-only builds remain independently testable; no meaningful setting is silently lost; and the maintainer reports the targeted tests, formatting and warning-denied Clippy pass. Native behavior that the Rust importer deliberately does not reproduce is carried forward to SB-7 and must not be called native-verified early.

**sing-box dual-version requirement:** the importer remains core-neutral and must not link to or execute sing-box. Version selection refers to the source/destination schema profile being validated, not a runtime dependency. The current pins are stable 1.14.11 and prerelease 1.15.0-beta.5. Implemented shared feature `sing-box-core` plus independent `sing-box-1-14` and `sing-box-1-15` schema features; legacy `sing-box` remains the stable 1.14 facade. Public `SingBoxVersion` variants remain named `V1_14_10` and `V1_15_0Beta4` to avoid a breaking API rename; their docs identify the current patch/beta pins. `SingBoxJsonImporter` accepts an explicit `SingBoxVersion`, and the 1.14 and 1.15 instances now have distinct registry IDs so they can coexist. The facade's version-only feature builds require explicit registration instead of auto-registering a guessed schema. Initial TLS boundary work rejects 1.15-only `certificate_sha256` under 1.14.10 and applies version-aware `fragment`/legacy `record_fragment` validation. A cross-version TLS fixture conflict was corrected, and Xray/SIP008-only test cases are now feature-gated for independent schema builds. The maintainer has verified the feature-matrix tests, formatting and warning-denied Clippy after the initial architecture fixes. The active DNS batch now validates default/logical rule envelopes, recursively validates logical sub-rules, checks the documented match fields and all six DNS action variants, and applies 1.15-only match fields and Prefixable CIDR changes only to the beta schema. It also checks DNS query-type/rcode forms, listable numeric user IDs, typed interface-address maps, response-match requirements for `race`, and bounds logical recursion for untrusted input. Positive/negative synthetic regressions are committed; maintainer verification of this DNS batch is pending. The audit is pinned to [v1.14.11 `option/rule_dns.go`](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_dns.go), [v1.15.0-beta.5 `option/rule_dns.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule_dns.go), and the corresponding tagged [`option/rule_action.go`](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_action.go); DNS record/query-type/RCode semantics were checked against [`option/dns_record.go`](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/dns_record.go), [`option/types.go`](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/types.go), and the pinned `github.com/miekg/dns v1.1.72` sources ([`ztypes.go`](https://github.com/miekg/dns/blob/v1.1.72/ztypes.go), [`msg.go`](https://github.com/miekg/dns/blob/v1.1.72/msg.go), [`reverse.go`](https://github.com/miekg/dns/blob/v1.1.72/reverse.go)). The next DNS transport batch now validates every DNS transport registered by the pinned stable registry: TCP, UDP, TLS, HTTPS, hosts, local, mDNS, fakeip, resolved, QUIC, HTTP/3 (`h3`), DHCP, Tailscale, OpenConnect, and OpenVPN. The beta registry additionally registers IKEv2 and SSTP; both are admitted only by the 1.15 prerelease schema. Build-tagged transports are schema-validated even where upstream supplies a stub constructor, which does not imply runtime availability. Positive/negative transport fixtures are committed and await maintainer verification. Evidence includes the tagged [`include/registry.go` files for v1.14.11](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/registry.go) and [v1.15.0-beta.5](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go), the per-transport option structs, and the [DNS server reference](https://sing-box.sagernet.org/configuration/dns/server/). The DNS root client options have also been tightened: `client_subnet` now validates IP/prefix values rather than accepting arbitrary strings, `optimistic` accepts only its boolean/object forms, and enabled optimistic caching conflicts with `disable_cache`/`disable_expire` as in the upstream router. These changes have synthetic positive/negative regressions and await maintainer verification. DNS reference/runtime validation is now implemented for the current batch: server tags must be present and unique; `final` and route/evaluate actions must resolve to declared servers; the selected default server cannot be `fakeip`; evaluate cannot target `fakeip`; `preferred_by` must reference an outbound or endpoint that implements `adapter.OutboundWithPreferredRoutes` (not a DNS server transport); and 1.15 `dns_server_address`/`dns_search_domain` map keys are restricted to the upstream source-type registry. DNS rules now enforce preceding evaluate actions, unique evaluate tags, tagged/anonymous `match_response` ordering, `respond` dependencies, response-field prerequisites, top-level route/evaluate server requirements, and logical-subrule response restrictions. Action validation also mirrors runtime restrictions for `race`, `reject`, and mutually exclusive client-subnet options. The implementation was corrected after reviewing the exact upstream `NewPreferredByItem.Start`: it resolves outbound-manager tags and requires `OutboundWithPreferredRoutes`. The importer now checks `bridge` plus the supported stable endpoint types (`wireguard`, `openconnect`, `openvpn-client`, `tailscale`) and the beta-only IKEv2/SSTP/MASQUE endpoint types. DNS rules and their nested logical rules are cross-checked against those tags. This batch is backed by the pinned `dns/router.go`, `dns/transport_manager.go`, `route/rule/rule_item_preferred_by.go`, and DNS action documentation; synthetic positive/negative regressions are committed and await maintainer verification. The DNS matcher semantic batch now validates stable CIDR strings with IP/prefix parsing, beta Prefixable CIDRs, and exact upstream `start:end` port-range syntax (including open-ended ranges and the source parser's accepted reversed ranges). It also mirrors nested `DefaultDNSRule.IsValid` zero-value behavior, rejects nil prefix elements that would be dereferenced by upstream, and rejects empty DNS record strings. Upstream code references: [`rule_item_cidr.go`](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_cidr.go), [`rule_item_port_range.go`](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_port_range.go), [`option/rule_dns.go`](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_dns.go), [`option/dns_record.go`](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/dns_record.go), and the [DNS rule reference](https://sing-box.sagernet.org/configuration/dns/rule/). Full Go RE2 pattern compilation and miekg/dns zone/base64 resource-record parsing are not duplicated in the Rust importer; exact-binary fixtures have been added to `SING_BOX_NATIVE_VALIDATION.md` and remain pending maintainer execution. The DNS profile-reference batch now checks endpoint-backed transports against the exact endpoint type and tag (`tailscale`, `openconnect`, `openvpn-client`, and beta-only `ikev2-client`/`sstp-client`), resolves `resolved` DNS transports only to a `resolved` service tag, and verifies every DNS `rule_set` reference—including nested logical rules—against unique tags declared under `route.rule_set`. Duplicate endpoint/rule-set tags are rejected where they would make references ambiguous. This is grounded in the pinned endpoint/service constructors and `Start` implementations plus `route/rule/rule_item_rule_set.go`; synthetic positive/negative fixtures are committed. Upstream references: [`include/registry.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go), [`rule_item_rule_set.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_item_rule_set.go), [`tailscale/dns_transport.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/tailscale/dns_transport.go), [`openvpn/dns_transport.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/openvpn/dns_transport.go), [`openconnect/dns_transport.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/openconnect/dns_transport.go), [`ikev2/dns_transport.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/ikev2/dns_transport.go), [`sstp/dns_transport.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/sstp/dns_transport.go), and [`resolved/transport.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/service/resolved/transport.go). The route rule-set batch now validates all three variants: inline rule sets and recursive headless rules, local rule sets with path/format inference, and remote rule sets with URL/format inference, update intervals, HTTP-client options, detour exclusivity, and upstream multi-tag constraints: inline accepts exactly one tag; local multi-tag requires `{tag}` in path; remote multi-tag requires `{tag}` in url and in any non-empty initial_path. Single-tag local/remote placeholders remain optional. Headless rules are checked against the exact stable/beta field types (including stable string CIDRs versus beta Prefixable CIDRs), network/interface enums, DNS query types, port lists/ranges, and nested logical-rule validity. Route-level rule-set tags are required, nonempty, and unique. Profile references now also resolve remote rule-set HTTP-client tags and download-detour outbound tags, plus route `default_http_client` and `default_domain_resolver` references. Top-level HTTP-client definitions are validated and tags must be unique. Native positive/negative rule-set fixtures were added for both pinned binaries; regex syntax remains delegated to native Go RE2 validation. Upstream references: [`option/rule_set.go` stable](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_set.go), [`option/rule_set.go` beta](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule_set.go), [`rule_set_local.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_set_local.go), [`rule_set_remote.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/rule/rule_set_remote.go), [`option/http.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/http.go), [`option/route.go`](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/route.go), and [`option/outbound.go`](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/outbound.go). Additional profile sections, other protocol/field differences, and native validation still require work. Never silently treat a 1.15-only field as valid for 1.14. The 1.15 track remains prerelease/experimental until upstream release status changes.



**2026-12-23 route rule/action schema batch:** the route validator now applies the existing recursive route-rule validator to every route.rules entry instead of accepting arbitrary JSON objects. This activates strict default/logical rule envelopes, nested match-only rules, stable/beta protocol and CIDR gates, and discriminated route, bypass, route-options, reject, hijack-dns, sniff, and resolve action validation. The 1.15-only resolve.route_only field and beta protocol values remain rejected by 1.14.10. Synthetic positive/negative fixtures cover the action variants, logical recursion, invalid match values, null/empty rule arrays, and the version boundary. This is importer schema validation only; cross-reference checks for route action outbound/inbound/DNS tags and exact-binary native validation remain open. The audit is grounded in the pinned [option/rule.go v1.14.11](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule.go), [option/rule.go v1.15.0-beta.5](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule.go), [option/rule_action.go v1.14.11](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/rule_action.go), [option/rule_action.go v1.15.0-beta.5](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/rule_action.go), and the corresponding tagged route option definitions. Maintainer verification is pending.



**2026-12-23 route reference batch:** route profile references are now checked against declared profile tags. This covers route final outbounds, route and bypass action targets, resolve-action DNS servers, inbound matchers, nested logical-rule rule-set/preferred-by references, and GeoIP/Geosite download detours. Preferred-route targets use the same capability-aware set established by the upstream PreferredByItem.Start implementation (bridge plus supported endpoint types, with beta-only endpoint types gated to 1.15). Duplicate inbound tags are rejected where they would make rule references ambiguous. Synthetic fixtures cover valid nested references and missing/wrong targets. The implementation is grounded in the pinned [route/reference_rule.go v1.14.11](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/reference_rule.go), [route/reference_rule.go v1.15.0-beta.5](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/route/reference_rule.go), [route/rule/rule_item_preferred_by.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_preferred_by.go), [route/rule/rule_item_rule_set.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_rule_set.go), and tagged option fields carrying inbound/outbound/DNS-server/rule-set reference annotations. Maintainer verification and exact-binary native validation remain pending.



**2026-12-23 route matcher semantic batch:** the shared domain matcher guard now rejects empty entries in domain/domain_suffix lists for route rules, DNS rules, and inline headless rules, matching the pinned NewDomainItem constructor behavior. Route matcher fixtures exercise IP literals/CIDRs and open/closed port ranges under both schema tracks. Go RE2 compilation for domain_regex, process_path_regex, and package_name_regex remains deliberately native-only; the exact positive and invalid-regex fixtures are now in SING_BOX_NATIVE_VALIDATION.md. The importer does not approximate Go RE2 with Rust regex. Upstream references: [rule_item_domain.go v1.14.11](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_domain.go), [rule_item_domain_regex.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_domain_regex.go), [rule_item_process_path_regex.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_process_path_regex.go), and [rule_item_package_name_regex.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/route/rule/rule_item_package_name_regex.go). Native execution and maintainer Rust verification remain pending.



**2026-12-23 inbound registry/common-listener batch:** the importer now checks inbound objects against the pinned registry: stable types from include/registry.go v1.14.11, with Tailcat admitted only by v1.15.0-beta.5; the removed ShadowsocksR stub is rejected. The parser now invokes a version-aware inbound validator. Shared ListenOptions types and deprecated legacy inbound fields are checked, and strict per-type schemas are active for direct, redirect, tproxy, and SOCKS. SOCKS users and its string/object domain_resolver forms are validated. Inbound detour and domain_resolver DNS-server references are resolved against profile declarations. HTTP/mixed, TUN, protocol-specific proxy inbounds, QUIC, Cloudflared and Tailcat nested option schemas remain open for subsequent batches; QUIC/Cloudflared build-profile stubs are not treated as missing registry types. Exact references: [include/registry.go v1.14.11](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/registry.go), [include/registry.go v1.15.0-beta.5](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go), [option/inbound.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/inbound.go), [option/simple.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/simple.go), [option/direct.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/direct.go), and [option/redir.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/redir.go). Maintainer Rust verification passed (2026-12-23) with formatting, both sing-box feature tracks, full workspace all-target/all-feature tests, and warning-denied Clippy.



**2026-12-23 HTTP/mixed inbound batch:** strict HTTP and mixed inbound envelopes are now validated against their exact option structs. Inbound TLS base fields cover ALPN, TLS versions, cipher/curve lists, client-auth enum, certificate/key fields, SHA-256 client-certificate pins, kernel flags and handshake timeout; v1.15-only client_certificate_sha256 is rejected by v1.14. HTTP v1.14 uses HTTPMixedInboundOptions, while v1.15 beta adds the HTTPInboundOptions version list and flattened HTTP/2/HTTP/3 fields. Version gates enforce HTTP/2 fields for versions 2/3, QUIC fields only for version 3, TLS enabled for HTTP/3, and set_system_proxy only when HTTP/1 or HTTP/2 is enabled. ACME/ECH/Reality/certificate-provider nested payloads are currently shape-checked and remain for a dedicated TLS nested-options batch. Tests cover both tracks and invalid version combinations. Upstream references: [option/simple.go v1.14.11](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/simple.go), [option/simple.go v1.15.0-beta.5](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/simple.go), [option/http.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/http.go), [option/tls.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/tls.go), and [protocol/http/inbound.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/protocol/http/inbound.go). Maintainer Rust verification passed (2026-12-23) with formatting, both sing-box feature tracks, full workspace all-target/all-feature tests, and warning-denied Clippy.



**2026-12-23 inbound TLS nested-options batch:** inbound TLS now validates the inline ACME option shape and its provider-specific DNS-01 variants (AliDNS, Cloudflare, ACME-DNS), external-account fields, supported CA URLs/providers and port ranges. Certificate-provider unions support shared tag references and inline ACME, Tailscale, and Cloudflare Origin CA options. ECH validates key/key-path forms and rejects removed legacy flags whenever a standard TLS server parses an ECH object; the Reality path only treats ECH as active when its enabled flag is true. Reality validates its RawURL-base64 32-byte private key, the first short-ID (the runtime uses only the first), and handshake field types when present, plus its incompatibilities with ECH, certificates, client authentication, keys, ACME domains, and certificate providers. TLS runtime cross-field rules now cover certificate/key availability, insecure generation, ACME/provider mutual exclusion, client-auth material and pin conflicts, and HTTP/3 TLS enablement. Shared certificate-provider tags, certificate-provider HTTP-client references, and Reality handshake outbound/DNS references are resolved. Tailscale certificate-provider endpoint remains optional, matching its upstream default. Reality handshake dialers reuse exact network-strategy/interface-type and IPv4/IPv6 bind-address validation. PEM/key file contents, actual certificate files, TLS cipher names, and Linux kTLS availability remain native-only. References: [option/tls_acme.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/tls_acme.go), [option/acme.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/acme.go), [option/origin_ca.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/origin_ca.go), [option/tls.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/tls.go), [common/tls/std_server.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/common/tls/std_server.go), [common/tls/reality_server.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/common/tls/reality_server.go), and [include/registry.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/registry.go). Maintainer Rust and native-binary verification remain pending.



**2026-12-23 Shadowsocks/Snell inbound batch:** strict protocol-specific schemas now cover Shadowsocks methods, TCP/UDP NetworkList, single-user/multi-user/managed/relay modes, password-use constraints, destinations, and inbound multiplex/brutal options. Snell validates required version/PSK, user keys, v5 obfuscation modes, v6 modes, and rejects version-inapplicable fields. Common listener validation also rejects removed proxy-protocol flags and supports scoped IPv6 listen/bind addresses. The maintainer subsequently confirmed focused regressions, formatting, both feature tracks, full workspace tests and warning-denied Clippy passed, closing SB-2.3. Upstream references: [option/shadowsocks.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/shadowsocks.go), [protocol/shadowsocks/inbound.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/shadowsocks/inbound.go), [protocol/shadowsocks/inbound_multi.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/shadowsocks/inbound_multi.go), [protocol/shadowsocks/inbound_relay.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/shadowsocks/inbound_relay.go), [option/snell.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/snell.go), [protocol/snell/inbound.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/snell/inbound.go), and [option/multiplex.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/multiplex.go). No runtime activation is performed.

Work from the coverage matrix, in small format-specific increments:

- [ ] **sing-box JSON:** the versioned schema tracks are implemented for stable v1.14.11 and prerelease v1.15.0-beta.5. SB-1–SB-4 and SB-6 are maintainer-verified; SB-5.5–SB-5.7 local Rust verification remains pending. Stable native SB-7 is closed; beta.5 native SB-7.5–SB-7.8 and full provenance remain pending. See `SING_BOX_DUAL_VERSION_AUDIT.md`, `SING_BOX_NATIVE_VALIDATION.md`, and `SING_BOX_STABLE_1_14_11_CLOSURE.md`.
- [x] **Xray JSON:** XR-0–XR-8 are complete for the declared constrained outbound-to-`ProxyNode` importer contract. Exact v26.11.9 source differential, 39 native fixtures, maintainer-local focused/all-features/workspace tests, formatting and warning-denied Clippy are recorded. Full profile import, WireGuard tunnel graphs, multi-server expansion, certificate file/crypto validation, Lua/geodata loading and runtime activation are deferred in `FEATURES.md`.
- [ ] **Mihomo YAML:** protocol/field implementation is documented through M16; M1–M14 verification is recorded. M15/M16 maintainer-local verification and M17 exact-v1.19.34 native positive/negative validation remain open. See `MIHOMO_NATIVE_VALIDATION.md`.

| 2026-12-19 | Step 3 | Added Xray FinalMask QUIC receive-window, idle-timeout, keepalive and incoming-stream numeric bounds from the v26.11.9 `QuicParamsConfig.Build()` implementation, plus force-brutal's required-up check and boundary regressions | `36cbeea4` | Maintainer reports the focused FinalMask regression, formatting, full workspace tests and warning-denied Clippy passed. Bandwidth grammar/minimums and nested mask settings remain open. |
| 2026-12-19 | Step 3 | Added Xray-compatible FinalMask QUIC bandwidth parsing for decimal values and documented units (`b`, `bps`, `k`, `kb`, `kbps`, `m`, `mb`, `mbps`, `g`, `gb`, `gbps`, `t`, `tb`, `tbps`), enforcing the 65,536-byte/s nonzero minimum and nonzero `brutalUp` for `force-brutal`; added lower-bound and invalid-unit regressions | `7cd1e45d`, `bb4fc6fd`, `72411b6d` | Maintainer reports the focused FinalMask regression, formatting, full workspace tests and warning-denied Clippy passed. Verified nested coverage: `filter`, `salamander`, `xicmp`; remaining mask settings still need individual source-backed schema work. Individual mask settings remain open. | Current TLS parser allowlist covers `serverName`, `alpn`, `fingerprint`, `allowInsecure`, `pinnedPeerCertSha256`, and `verifyPeerCertByName`; legacy/debug `show` is retained only inside opaque `xrayTlsSettings` (not normalized or activated), preserving mobile-client exports. upstream additionally documents TLS version bounds, cipher suites, CA controls, session resumption, curve preferences, ECH, certificate/key material and other lifecycle fields. REALITY client password/fingerprint requiredness also needs explicit v26.11.9 confirmation. Xray v26.11.9 uses comma-separated scalar strings for both pin and certificate-name verification fields; the importer rejects JSON pin arrays and `allowInsecure: true` because the current builder rejects that removed option. The importer regression is verified; Proxyctl's shared TLS adapter still consumes only one scalar pin. See the expanded TLS/REALITY row in the coverage matrix. A focused REALITY client-schema hardening change accepts the current `password` name and legacy `publicKey` alias, rejects conflicting aliases and inbound-only `show`/`allowInsecure`, and validates short-ID hexadecimal length. TLS `show` is not a supported current outbound TLS setting, but some mobile-client embedded V2Ray exports include it; it is therefore retained opaquely rather than normalized or rejected. The retention regression and embedded NapsternetV V2Ray import regression are maintainer-verified. The maintainer reports both focused REALITY tests, the full workspace all-target/all-feature test suite, formatting, and workspace Clippy passed. A dedicated Xray Hysteria v2 parser path handles the split outbound/transport schema (version/address/port plus `network: hysteria`, transport auth, UDP idle timeout and typed masquerade data). The maintainer reports both focused Hysteria tests, workspace-wide all-target/all-feature tests, formatting, and all-feature Clippy passed. The initial Xray `method` plus legacy `network` alias pass used conflict rejection; XR-2 later superseded that behavior with upstream `method` precedence. Constrained mKCP `kcpSettings` validation and RAW settings aliases are implemented; the maintainer reports focused tests, all 33 structured importer tests, full workspace tests and Clippy passed, followed by a formatting-only correction. Object-valued Xray `streamSettings.sockopt` is now retained intact under the source-specific `xraySockopt` key; this is opaque preservation only, and Proxyctl's current generic option allowlists reject it rather than applying it. The maintainer reports focused sockopt tests, full workspace tests, formatting and Clippy passed.
- [ ] **Mihomo YAML:** continue field-level audits for Hysteria v1/v2, VLESS/VMess XHTTP and REALITY options, ECH/JLS/ShadowTLS combinations, UDP behavior, Shadowsocks plugins, WireGuard peers/profile data, and all currently accepted less-common protocol schemas. Prioritize VLESS encryption/TLS/REALITY validation; Hysteria v1 auth/protocol/obfs and Stash bandwidth aliases; and the upstream WireGuard AmneziaWG nested object plus ip-stack, workers and refresh-server-ip-interval fields. Generic OptionEntry retention does not count as typed schema validation or native runtime support. The first Hysteria2 hardening increment validates obfuscation and BBR profile enums, packet-size constraints, port-hop interval shape, and QUIC receive-window types/order while preserving the supported fields. The shared exclusion list initially dropped `obfs`, `up`, and `down`; protocol-scoped restoration now preserves all three for Hysteria2 only. The maintainer reports the focused regression test, workspace-wide all-target/all-feature Clippy, and complete workspace all-target/all-feature tests passed. Preserve version-specific native validator evidence.
- [x] **SIP008:** verify plugin strings, credential encoding, optional fields, duplicate behavior, and per-core downstream preservation. Root version/usage counters, unique canonical UUID IDs, remarks, endpoint/credential bounds and plugin metadata now have typed validation and regression coverage; legacy omission of optional version/id/remarks remains accepted. Maintainer reports focused SIP008 tests, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. This is importer validation/preservation only; downstream core activation remains separate.
- [ ] Add one focused parser/test change at a time; update format documentation in the same logical change.

**Acceptance:** each parser's claims match the exact upstream schema/version tested, with typed validation and explicit diagnostics for unsupported fields.

| 2026-12-20 | Step 3 | Added VLESS-only XHTTP schema validation and preservation for documented mode, receive-buffer and headers | `13f1a529`, `06e0988d`, `5f9285f9`, `4f3368dc` | Maintainer verification pending. |
| 2026-12-20 | Step 3 | Added REALITY `support-x25519mlkem768` boolean preservation and applied ECH structural validation to VLESS/VMess | `7c4c8478`, `80896d96`, `9747d2ea` | Maintainer verification pending. |
| 2026-12-20 | Step 3 | Added Shadowsocks Restls and JLS plugin option schemas with required fields, type checks and preserved plugin representation | `15fef2ae`, `78520b61`, `027542a1`, `879db7e5`, `773cb3fe` | Maintainer verification pending. |
| 2026-12-20 | Step 3 | Added Mihomo full multi-peer WireGuard endpoint, peer, allowed-IP, preshared-key and reserved-byte validation; preserves the full peer array while using peer one as the standalone node projection | `562d08e2`, `36d0aad8`, `f1a71fc4`, `64a83b0d`, `ca075b04`, `943776d9` | Maintainer verification pending; full multi-peer runtime behavior is not implied. |
| 2026-12-20 | Step 3 | Added VLESS/VMess flow, encryption, packet-encoding, cipher, alterId, global-padding and authenticated-length validation | `c86ad071`, `db819a1e`, `ef57b4ac` | Maintainer verification pending. |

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
| 2026-12-23 | SB-2.2 acceptance | Maintainer confirmed `cargo fmt --all -- --check`, focused HTTP/mixed tests on both feature tracks, both complete structured-importer feature suites, full workspace all-target/all-feature tests, and warning-denied Clippy. SB-2.2 is closed. | `7b87f533`, `88bc844e`, `02e6f154` | Maintainer-verified against stable 1.14.11 and prerelease 1.15.0-beta.5. |
| 2026-12-23 | SB-2.3 / Shadowsocks and Snell batch | Audited option structs, constructors and protocol implementations in both pins. Corrected Snell's version-specific flattened JSON fields (`obfs_mode` for v5; `mode` for v6), rejected cross-version fields, and aligned Shadowsocks password handling with constructor behavior for `none` and AEAD multi-user/managed modes. Added positive/negative fixtures for these cases. | `874c1fc6`, `0f535955`, `982ba82d`, `c24774bf`, `3a3a279a` | Subsequently maintainer-verified: formatting, focused regressions, both feature tracks, workspace tests and Clippy passed. |
| 2026-12-23 | SB-2.6 / Hysteria, TUIC and Hysteria2 inbounds | Implemented strict inbound validators for Hysteria, Hysteria2 and TUIC. Covered Hysteria NetworkBytesCompat units and base64/auth_str precedence, password collisions, QUICOptions and TLS requirements; Hysteria2 users/obfs/masquerade/Realm/STUN/IP-family/port-mapping constraints; TUIC UUID identity, congestion control, timers and QUICOptions. Confirmed the pinned include/quic.go and include/quic_stub.go build-tag split, including ErrQUICNotIncluded stubs when with_quic is absent. | source, validator and regression-test commits on main | Source/diff audit complete; maintainer formatting, focused tests, both feature tracks, workspace tests and Clippy are pending. |
| 2026-12-23 | SB-2.7/SB-2.8 / special inbounds and registry closure | Added strict TUN, Cloudflared and beta-only Tailcat schemas; reconciled build-tag stubs; closed inbound detour, DNS resolver, TUN rule-set, Tailcat HTTP-client and network-namespace references; added positive/negative version and cross-reference fixtures. | `424ceeac`, `2f510e28`, `7571352b`, `ca33cc52`, `201edc8d`, `127d7569`, `c66dfbf8`, `4899592b`, `fc1aa009`, `b22f334c`, `951ff78b`, `654c6aa3`, `69e2960f`, `cc39026a`, `82641970`, `0ff10eb0`, `e3b0cecd`, `18264597`, `6d7b4c45`, `6fbfbcb2`, `bac4dc76`, `d35ff10e`, `67a39794`, `b30d1831`, `f1d53d86`, `1252aa30`, `35761e7f`, `89f77088`, `106c03ff`, `fea8db96`, `f100caf5`, `927fe080`, `4532e4c5`, `b1a7212c`, `36432f85`, `3fb0e4aa`, `97c5ab3e` | Source/diff audit complete. Consolidated Rust formatting, focused regressions, both feature tracks, workspace tests and warning-denied Clippy are pending maintainer execution. Native build-tag validation remains SB-7. |
| 2026-12-23 | SB-2.2 / HTTP receive-window batch | Re-audited HTTP/mixed option structs and constructors against v1.14.11 and v1.15.0-beta.5; their HTTP inbound files are unchanged from the prior pins. Added exact `MemoryBytes` unit parsing for stream/connection receive windows, rejecting unsupported units, fractions, negative values and overflow; mirrored upstream null-to-zero behavior for integer options and added mixed-inbound version-field negatives. | `7b87f533`, `88bc844e`, `02e6f154` | Maintainer-verified against the refreshed pins: formatting, focused HTTP/mixed regressions, both feature tracks, workspace tests and warning-denied Clippy passed. Native binary checks remain SB-7. |
| 2026-12-23 | SB-1 / SB-2.1 acceptance and version refresh | Maintainer confirmed `cargo fmt --all -- --check`, both sing-box 1.14/1.15 structured feature suites, full workspace all-target/all-feature tests, and warning-denied Clippy pass. Refreshed the current source pins to sing-box 1.14.11 stable and 1.15.0-beta.5 prerelease; retained public enum variant names for source compatibility. SB-2.2 HTTP/mixed was subsequently implemented and maintainer-verified. | Documentation/version-baseline update | SB-1, SB-2.1 and SB-2.2 maintainer-verified against the refreshed pins; native binary validation remains deferred to SB-7. |
| 2026-12-21 | Mihomo batch 1 / M1-01 | Validate v1.19.34 REALITY public keys as Raw URL-safe Base64 with exactly 32 decoded bytes; update existing REALITY/XHTTP fixtures and add malformed-alphabet and wrong-length cases | `46723372`, `fd8da808`, `675d9b43`, `8ad44749` | Source-pinned to `adapter/outbound/reality.go` at v1.19.34. Local focused tests, formatting, workspace tests and warning-denied Clippy pending. |
| 2026-12-21 | Mihomo batch 1 / M1-02–M1-05 | Preserve empty REALITY objects without activating the mode; enforce protocol admission, TLS dependency and mutual exclusion with ShadowTLS/Restls/JLS/TLSMirror; add positive/negative regressions | `b4930d36`, `811fee4a`, `66c19b2d`, `64c9b9d9`, `d5393817`, `c0cb7e73` | Based on v1.19.34 `reality.go`, `vless.go`, `vmess.go`, and `trojan.go`. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-06 | Apply the REALITY key validator to XHTTP download-settings and add nested malformed-key/short-ID regressions | `5ec80097`, `099df17c`, `f868ea64` | Based on v1.19.34 `XHTTPOptions.DownloadSettings`. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-07–M1-09 | Gate ECH Base64 decoding on `enable`; match Go Base64 CR/LF behavior; validate query-server-name only for enabled DNS-discovery configuration; confirm ECH parsing does not require TLS to be enabled | `257c1b47`, `55b8c931`, `6cc7e980`, `da0fd275` | Based on v1.19.34 `ECHOptions.Parse()`. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-10 | Validate VLESS `encryption` grammar, mode/RTT selector, Raw URL-safe Base64 key lengths, required key presence and padding syntax/bounds | `108459eb`, `9f34f4bc`, `d6c478a2`, `b056c635` | Based on v1.19.34 `transport/vless/encryption/factory.go` and `common.go`. Structural key-length validation does not cryptographically validate ML-KEM key contents. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-11 | Validate non-empty Hysteria v1 `auth` using the tagged standard Base64 decoder, including its CR/LF tolerance; preserve the original encoded secret and add malformed/valid fixture cases | `cbace944`, `23a1445b`, `b9c6be3e`, `a9a09927`, `4de158cc`, `2403896d`, `c6665253`, `9b32063d` | Based on v1.19.34 `adapter/outbound/hysteria.go`. Local focused tests, formatting, workspace tests and warning-denied Clippy pending. |
| 2026-12-21 | Mihomo batch 1 / M1-12–M1-13 | Match raw `auth-str` and source precedence when both auth fields are present; preserve raw auth-str as a structured option while the non-empty Base64 `auth` remains the effective secret | `6324a254`, `67353cd5`, `2403896d`, `c6665253`, `9b32063d` | Based on v1.19.34 `HysteriaOption` and `NewHysteria`. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-14 | Validate Stash `obfs-protocol`, apply its override precedence over `protocol`, and preserve both the effective and source alias values | `78f895cf`, `5314a54c`, `f754d670` | Based on v1.19.34 `HysteriaOption` and `NewHysteria`. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-15–M1-16 | Validate integer `up-speed`/`down-speed` overrides, reject negative or multiplication-overflow values, and retain numeric option types | `04702a67`, `364d5f13` | Based on v1.19.34 `HysteriaOption` and `NewHysteria`. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-17 | Reproduce v1.19.34 `StringToBps` grammar and require both up/down rates to resolve to nonzero byte rates before speed overrides; add invalid-unit, zero, decimal and missing-rate cases | `73177fe5`, `9b8ab18b`, `7e33afd4`, `a9b783e2`, `315049e8` | Based on v1.19.34 `common/utils/mbps.go`. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-18–M1-20 | Match Hysteria port-list grammar (comma-separated singles/ranges; reversed ranges accepted; slash stride rejected), zero/default hop interval, duration overflow bounds and signed Go-int receive-window semantics | `bdc2ddaa`, `7fa3aeb5`, `9ea7d6a8`, `81b84581`, `e601a9c9`, `afc5db5c`, `87743cf` | Based on v1.19.34 Hysteria constructor and port parser. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-21–M1-24 | Regress boolean fast-open/MTU flags and explicit empty ALPN; retain certificate/private-key pair validation; reject unsupported Hysteria v1 CA/CA-string fields absent from the tagged option struct | `cbe6e2ba`, `461485e4`, `be4c9486`, `bbe1c7fa` | Based on v1.19.34 `HysteriaOption` and `NewHysteria`. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-25–M1-28 | Validate WireGuard private/public/preshared keys as 32-byte standard Base64; validate CIDR AllowedIPs as a string sequence; validate host/port; validate three reserved bytes as a numeric sequence or standard Base64 string | `6d720c43`, `6d5bc3b9`, `10c8e411`, `9cbd88cb`, `a325ee94`, `c515d2a1`, `ac14c45a`, `8a55cd44`, `6efe5240`, `a44479c3`, `6ed8f23a`, `f7e939e7`, `2a53d3eb`, `005419eb`, `4183de7e`, `8be27fc0`, `94a01394`, `0cb9037e`, `11266aa0`, `25caddb6`, `b1bd4288`, `282c8f4e` | Based on v1.19.34 `WireGuardOption`, `WireGuardPeerOption` and wg IPC semantics. Multi-peer profile execution remains distinct from single-node projection. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-29 | Validate MTU default/limits, nonnegative workers, persistent keepalive, refresh interval overflow, IP-stack modes and congestion-controller values | `597c80f5`, `ce3781c7` | Based on v1.19.34 `IPStackOption.validate()` and `WireGuardOption`. `gvisor` additionally requires Mihomo's `with_gvisor` build tag. Local verification pending. |
| 2026-12-21 | Mihomo batch 1 / M1-30 | Add AmneziaWG nested key allowlist, legacy-default/version 1/2 versus v3 field gates, H1-H4 numeric/range parsing, v3 header-key/range/bool validation, null-disabled semantics and structured preservation | `8fe00145`, `6eed3fc3`, `d644fc15`, `47605901`, `3fa70d25`, `5d3083f4`, `c548b115`, `2a1c25a6`, `9c0482f7`, `b8f0088b`, `b82653df`, `261e8f00`, `df8f5f15`, `087e53e7`, `b056c635` | Baseline schema validation only. Full native validation of I1-I5/J1-J3 generators and all JC/JMin/JMax/S1-S4 semantic bounds remains open for the next Mihomo batch. Local verification pending. |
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

| 2026-12-19 | Step 3 | Completed SIP008 root/server validation: version and usage-counter types, unique canonical UUID IDs, bounded remarks/server/port/method/password, and bounded plugin metadata with control-character checks; retained documented legacy optional-field compatibility | `a0222cb4`, `91216355`, `9cb5fc14`, `11f116f6`, `7898dda4` | Maintainer reports SIP008-focused tests, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Downstream runtime/plugin compatibility is not implied. |

| 2026-12-19 | Step 5 | OpenVPN batch 1: validate DNS/IP remote hosts and host/label bounds, reject malformed remote argument/port forms and malformed global proto arity, bound inline certificate/key material and inline credentials, and reject oversized/control-character credentials. | `863ddefe`, `72ba45a7`, `12599fc6`, `d3481536` | Maintainer reports the batch's current tests passed. No real-world fixture or native Mihomo validation is claimed. |

| 2026-12-19 | Step 6 | OpenVPN transport aliases and directive validation: normalize TCP/UDP client aliases including v4/v6 variants, explicitly warn when IP-family restrictions cannot be retained, validate cipher/digest/compression/key-direction/device/timer/MTU/port fields and directive arity, and keep connect-timeout as a non-equivalent archived diagnostic instead of mapping it to handshake-timeout | `6a5cd462`, `83627ae1`, `2563862b`, `34a3dc0c`, `7883022e`, `6a699508`, `154ef65e`, `c21be982` | Synthetic positive/negative regressions committed; maintainer reports focused OpenVPN tests, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy passed. Verified. |
| 2026-12-19 | Step 7 | OpenVPN connection-block semantics: honor forward-only defaults only for connection-scoped options, apply profile-wide directives and CA/cert/key/inline credentials to every connection regardless of position, keep each `<connection>` block's remote/port/proto/TLS options scoped to its own node, reject profile-wide directives inside connection blocks, and exclude top-level remotes from block defaults | `69c52e67`, `87922fe3`, `97dc32bc`, `350acdd4`, `97d0a0fd`, `f6d535fe`, `d00e28d0`, `3c73ce2f`, `92a1007f`, `39743b89`, `5991ffe0`, `e0ac97d2`, `c21be982`, `6ba0f0a7`, `23b53fdf`, `1b2b3df3`, `740a6d08`, `23ad29ea`, `5b875d70`, `cf6ddac5`, `56b1446c`, `2ef8e0bd`, `154ef65e` | Synthetic multi-block and late-material regressions committed; maintainer reports focused OpenVPN tests, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy passed. Verified. |
| 2026-12-19 | Step 8 | OpenVPN profile preservation and diagnostics: archive a normalized non-secret connection view and ignored-setting names in `ImportedProfile.sections["openvpn"]`, explicitly mark the archive as non-runtime, warn for dropped client-local/unsupported settings, and elevate the unrepresented `remote-cert-tls server` verification setting to a high-severity warning | `ad4fe7a7`, `d60e88f1`, `6a699508`, `6df1fcfa`, `d65d3ca9`, `23b53fdf`, `23ad29ea`, `5b875d70` | Synthetic archive/redaction/diagnostic regressions committed; maintainer reports focused OpenVPN tests, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy passed. Verified. This is not a raw-profile round-trip guarantee or native Mihomo validation. |


| 2026-12-20 | Step 9 | WireGuard field correctness: validate canonical 32-byte base64 interface/peer keys, endpoint DNS/IP syntax and bracketed IPv6, AllowedIPs CIDR ranges, and keepalive bounds; honor repeated wg-quick Address/DNS and WireGuard AllowedIPs entries without collapsing them | Pending maintainer verification | Source-checked against [wg(8)](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8) and [wg-quick(8)](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg-quick.8). Hooks remain rejected; this batch does not yet resolve endpoint-less peer conversion or complete wg-quick profile semantics. |


| 2026-12-20 | Step 11 | NPVT1 chunk decoding alignment: strip embedded whitespace before encoding detection and match the maintained MIT reference's hex discriminator (even-length hexadecimal tokens of at least 32 characters); shorter hex-alphabet strings are decoded as Base64 to avoid misclassifying valid Base64 | Pending maintainer verification | Verified against the maintained converter's `decodeOneNPVTToken`, `isHex`, and `stripWs` implementation. NPVT1 remains unauthenticated legacy counter-mode encryption; no authenticity claim is added. |


| 2026-12-20 | Step 12 | HA Tunnel Plus lock/passphrase hardening: treat plural device-ID lists and allowed-device lists as active export restrictions, preserve empty-list compatibility, and require a non-empty user-supplied import passphrase before deriving the AES key | Pending maintainer verification | Official app listing confirms encrypted .hat exports and optional exporter locking; exact lock-field schema remains reverse-engineered and is not claimed complete. |


| 2026-12-20 | Step 13 | HTTP Injector EHI framing and lock-field regressions: reject empty payload containers at detection time, test truncation/size boundaries, and verify all APK-derived access-lock fields distinguish empty defaults from active values | Pending maintainer verification | Cross-checked with HTTP Injector v6.5.0 official feature listing and the pinned MIT decoder's APK-derived field inventory. No new locked-profile decryption path is enabled. |


| 2026-12-20 | Step 14 | HTTP Custom profile/resource and manual-key input hardening: enforce the 2,000-profile cap before modern section decryption/allocation and reject an empty caller-supplied key for the manual legacy CJK-XOR/AES-ECB path | Pending maintainer verification | Cross-checked against the MIT decoder's pinned HC generation matrix and the official HTTP Custom listing; no new legacy slot meanings or unsupported protocol mappings are inferred. |


| 2026-12-20 | Step 14 follow-up | Wire the modern HC decoder's pre-decryption 2,000-profile limit to ImportError::ResourceLimitExceeded and ensure the manual-key integration rejects an empty supplied key before invoking SHA-1/AES | Pending maintainer verification | Rechecked the pinned HC build matrix and current official app capability listing; this follow-up corrects the integration layer so the decoder's existing guard and UI-facing error contract are both honored. |


| 2026-12-20 | Step 15 | Correct the WireGuard repeated-field regression fixtures to match actual newline-delimited input, fix Rust 1.100 Clippy findings, and place the HC profile-limit test module after its helpers | Pending maintainer verification | The failed WireGuard assertions came from test strings containing literal backslash-n sequences, so their replacements did not modify the fixture. The importer behavior is unchanged by that fixture correction. Also tighten hostname validation to permit at most one terminal DNS root dot. |


| 2026-12-20 | Step 16 | Validate WireGuard interface ListenPort/FwMark and wg-quick MTU/Table/SaveConfig fields while retaining their source values | Pending maintainer verification | Cross-checked against upstream wg(8) and wg-quick(8). Validation is bounded to documented scalar forms; this does not execute routes, apply MTU/DNS, or run SaveConfig actions. |


| 2026-12-20 | Step 17 | Validate Mihomo Hysteria v1/v2 port-jump lists using the documented single-port and inclusive-range grammar with comma or slash separators | Pending maintainer verification | Cross-checked against the official Mihomo Hysteria/Hysteria2 references and shared Port Ranges grammar. The importer validates 1–65535 bounds, ascending ranges, and non-empty list elements; it does not attempt to validate remote server availability. |


| 2026-12-20 | Step 18 | Enforce Mihomo Hysteria v1/v2 mutual-TLS certificate/private-key pairing and string types | Pending maintainer verification | Cross-checked against the official shared Mihomo TLS field reference, which states that client certificate and matching private key must both be provided. Empty/unconfigured pairs remain allowed; no certificate parsing or private-key cryptographic validation is claimed. |


| 2026-12-20 | Step 19 | Validate Mihomo Hysteria v1/v2 ECH option structure, field types, allowed keys, and Base64-encoded configuration payloads | Pending maintainer verification | Cross-checked against the official shared TLS reference. Empty config remains valid for DNS-based ECH resolution; non-empty config must be valid standard Base64. The importer does not parse ECHConfigList internals or enable ECH at runtime. |


| 2026-12-20 | Step 20 | Validate Mihomo v1.19.34 Hysteria2 `realm-opts` against the tagged outbound struct: allowlisted keys, scalar/boolean types, string-list fields, and client certificate/key pairing | Pending maintainer verification | Cross-checked against the exact v1.19.34 `adapter/outbound/hysteria2.go` struct. The proxy-only v1.19.34 shape is used; later-added fields are not admitted. Realm service execution and URL/network reachability are not tested. |


| 2026-12-20 | Step 20 follow-up | Correct Hysteria port-range regression classification so a slash-separated list accepted by the Mihomo grammar is tested as valid rather than invalid; remove a duplicate negative case | Pending maintainer verification | Test-only correction. The implementation continues to accept comma and slash list separators as documented by Mihomo. |


| 2026-12-20 | Step 19 follow-up | Keep Mihomo Hysteria v1/v2 ECH options optional when the source omits `ech-opts`; normalize one long test assertion | Pending maintainer verification | Corrects the validator's absence handling. ECH structure is validated only when the optional object is supplied. |


| 2026-12-20 | Step 21 | Mihomo TUIC authentication and options: distinguish exclusive v4 token and v5 UUID/password forms; validate positive timing/packet/stream limits, boolean flags, UDP relay mode, congestion controller, and BBR profile | 6688466a, a16a9959, 1ad2b151, e82fab4f | Grounded in the official Mihomo TUIC outbound reference. Token identity is preserved as source metadata; no QUIC/TLS runtime behavior is implied. |
| 2026-12-20 | Step 22 | Initial Mihomo Snell generation-aware validation: constrain versions 1–6; enforce v6-only mode, UDP from v3, reuse from v4, and typed obfuscation fields | bfbaf0a7, 8f70f01a, c7124a34, 12ad2c60 | Initial audit later corrected in Steps 301–330: v1.19.34 has no outbound userkey field and defaults Snell to v1. |
| 2026-12-20 | Step 23 | Mihomo Mieru validation: mutually exclusive port/port-range, ascending uint16 ranges, transport/multiplexing/handshake enums, bounded Base64 traffic-pattern | c2a953e2, 69319484 | Grounded in the official Mihomo Mieru outbound reference. traffic-pattern remains opaque and is not interpreted or executed. |
| 2026-12-20 | Step 24 | Mihomo SSH validation: string-typed username/password/private-key/passphrase; require key for passphrase; bounded host-key and host-key-algorithms string sequences | 45d090d8, 90087dbb | Grounded in the official Mihomo SSH outbound reference. Empty host-key sequence is preserved as accept-all; no connection or cryptographic verification occurs. |
| 2026-12-20 | Step 25 | Mihomo OpenVPN validation: require CA and exactly one complete auth mode; constrain proto, mutually exclusive tls-auth/tls-crypt/tls-crypt-v2, key-direction dependency, timing, UDP and cipher types | 01be0920, 29480f9c, 292d5eb2, eadec892 | Grounded in the official Mihomo OpenVPN outbound reference. Sensitive key material is preserved inertly; no tunnel activation or certificate parsing is claimed. |

| 2026-12-20 | Steps 21–25 follow-up | Wire TUIC, Snell, Mieru, SSH and OpenVPN field validators into Mihomo proxy parsing; correct Rust 1.100 collapsible-if Clippy findings | `56c7c56b` | Integration correction after maintainer-reported failing regressions and dead-code diagnostics. Upstream schemas remain those documented in steps 21–25; maintainer verification pending. |

| 2026-12-20 | Steps 23 and 25 test-fixture follow-up | Remove duplicate YAML keys from Mieru and OpenVPN negative-case fixtures | `5ffd5945` | Prevent `InvalidYaml` from masking validator assertions; maintainer verification pending. |


| 2026-12-20 | Step 31 | Validate Mihomo common outbound `ip-version` against the documented dual/IPv4/IPv6/prefer enum and preserve the selected value; add positive coverage for all values and negative type/enum cases | `7490e5f8`, `ab6ea38c`, `c2945ab4` | Based on the official common proxy fields reference. Test fixture newline correction is included; maintainer verification pending. |


| 2026-12-20 | Step 32 | Require Mihomo common outbound `udp` to be a YAML boolean and preserve true/false without scalar coercion | `319dbfa5`, `a7c7a172` | Based on the official common proxy fields reference; focused regression added. Maintainer verification pending. |


| 2026-12-20 | Step 33 | Validate common Mihomo `interface-name` as a non-empty control-free string, `routing-mark` as uint32, and `tfo`/`mptcp` as booleans; preserve typed values | `b145738d`, `d65ab746` | Based on the official common proxy fields reference. Focused positive/negative regressions added; maintainer verification pending. |


| 2026-12-20 | Step 34 | Validate Mihomo common `dialer-proxy` as a non-empty control-free string and preserve the referenced proxy/group name | `5d4618be`, `0d2e5e1e` | Based on the official dialer-proxy documentation. Graph resolution and relay execution remain outside importer scope; maintainer verification pending. |


| 2026-12-20 | Step 35 | Validate Mihomo tunnel `remote-dns-resolve` boolean and non-empty `dns` string sequence for WireGuard/MASQUE/OpenVPN only | `4ce1559b`, `1ae7ef8c` | Based on official WireGuard, MASQUE and OpenVPN outbound references. DNS server reachability and runtime resolution are not tested; maintainer verification pending. |


| 2026-12-20 | Step 36 | Validate Mihomo `smux` object keys, enabled/statistic/only-tcp/padding booleans, and protocol enum | `e3a23371`, `4a79cde0` | Based on the official common proxy fields reference; focused positive/negative regressions added. Numeric limits and brutal-opts are separate follow-ups; maintainer verification pending. |


| 2026-12-20 | Step 37 | Validate Mihomo smux connection/stream counts as bounded unsigned values, enforce positive connection/minimum counts, and reject documented max-streams conflicts | `68e12034`, `6ead3036` | Based on the official common proxy fields reference and its documented conflicts; maintainer verification pending. |


| 2026-12-20 | Step 38 | Validate Mihomo smux `brutal-opts` allowlist, enabled boolean and bounded positive numeric/non-empty string bandwidth values | `cd55779a`, `656fbfac` | Cross-checked against the official common-fields example and current Go outbound type; kernel support and full bandwidth-unit grammar are not validated. Maintainer verification pending. |


| 2026-12-20 | Steps 39–40 | Validate Mihomo `name-cert-verify` and paired non-empty client `certificate`/`private-key` strings | `38abfa72`, `f6002234` | Based on the official TLS configuration reference; no path access, PEM parsing or key matching is performed. Maintainer verification pending. |


| 2026-12-20 | Step 41 | Validate Mihomo `client-fingerprint` against the documented browser/platform enum and preserve its normalized `fp` value | `8641088b`, `ec2ef2c0` | Based on the official TLS configuration reference; focused enum regressions added. Maintainer verification pending. |


| 2026-12-20 | Step 42 | Require Mihomo `shadow-tls-opts` to accompany enabled TLS; validate its allowlist, v1–v3 version and non-empty password | `90f26328`, `815eb797` | Based on the official TLS configuration reference; no handshake/runtime support implied. Maintainer verification pending. |


| 2026-12-20 | Step 43 | Require enabled TLS for Mihomo `restls-opts`; validate password, tls12/tls13 version hint, script type/size and unknown keys | `c526cf88`, `112199e8` | Based on the official TLS configuration reference; script semantics are not interpreted. Maintainer verification pending. |


| 2026-12-20 | Step 44 | Require enabled TLS for Mihomo `jls-opts`; validate its exact username/password fields and reject empty credentials/unknown keys | `4dd7462a`, `25aab06d` | Based on the official TLS configuration reference; no JLS runtime behavior is implied. Maintainer verification pending. |


| 2026-12-20 | Step 45 | Admit Mihomo `tlsmirror-opts` only for VMess with TLS enabled; require a Base64 32-byte primary key and allowlist documented top-level fields | `8ff918d7`, `3c399638` | Based on official TLSMirror docs; nested timing/padding/enrolment/traffic-generator semantics are implemented in Mihomo completion batch 3. Local verification pending. |


| 2026-12-20 | Step 46 | Validate TLSMirror explicit-nonce-ciphersuites as a bounded uint16 sequence and sequence-watermarking-enabled as boolean | `d6d1dde6`, `68850c42` | Based on the official TLSMirror field reference; batch 3 adds source-compatible validation and complete option preservation. Local verification pending. |


| 2026-12-20 | Step 47 | Validate TLSMirror nanosecond timing object, transport-layer-padding boolean, and connection-enrolment outbound tag strings | `b5cf99bc`, `3a978115` | Based on official TLSMirror nested-field documentation; batch 3 validates timing bounds and enrolment tags without executing timing or resolving outbound references. Local verification pending. |


| 2026-12-20 | Step 48 | Add Mihomo `http-opts` schema validation for method/path/header types, enforce `network: http`, and preserve the structured object | `2221acd4`, `e7158d12` | Based on HTTPOptions and its runtime request builder; batch 4 adds method/path/header/Host edge cases and null/default semantics. Local verification pending. |


| 2026-12-20 | Step 49 | Extend Mihomo gRPC options with user-agent, ping interval and bounded connection/stream counts; preserve source max-connections/min-streams/max-streams precedence and require network grpc | `5431eefe`, `2f2acf03` | Based on GrpcOptions and the v1.19.34 gun client. Batch 4 preserves max-connections/min-streams/max-streams precedence, rejects grpc-mode and validates user-agent/ping bounds. Local verification pending. |


| 2026-12-20 | Step 50 | Expand Mihomo WebSocket schema: preserve arbitrary typed headers, normalize Host, mirror path-query ed override; validate early-data bounds and header name, and retain both HTTP-upgrade booleans | `19b4022b`, `537f7b6f` | Based on WebsocketConfig and StreamWebsocketConn. Batch 4 requires network ws and mirrors the path-query ed override while preserving raw options. Local verification pending. |


| 2026-12-20 | Step 26 | Mihomo VLESS-only XHTTP schema: typed mode, receive-buffer and headers; reject VMess XHTTP | `13f1a529`, `06e0988d`, `5f9285f9`, `4f3368dc` | Maintainer reports focused regression, structured importer tests, formatting, full workspace tests and warning-denied Clippy passed. Verified. |
| 2026-12-20 | Step 27 | Mihomo REALITY ML-KEM boolean and ECH structural validation across VLESS/VMess | `7c4c8478`, `80896d96`, `9747d2ea` | Maintainer reports focused regression, structured importer tests, formatting, full workspace tests and warning-denied Clippy passed. Verified. |
| 2026-12-20 | Step 28 | Mihomo Shadowsocks Restls/JLS plugin schemas, credential/host/ALPN checks and delimiter-safety validation | `15fef2ae`, `78520b61`, `027542a1`, `879db7e5`, `773cb3fe` | Maintainer reports focused regression, structured importer tests, formatting, full workspace tests and warning-denied Clippy passed. Verified. |
| 2026-12-20 | Step 29 | Mihomo full multi-peer WireGuard endpoint/peer/AllowedIPs/PSK/reserved validation and structured preservation | `562d08e2`, `36d0aad8`, `f1a71fc4`, `64a83b0d`, `ca075b04`, `943776d9` | Maintainer reports focused regression, structured importer tests, formatting, full workspace tests and warning-denied Clippy passed. Verified. |
| 2026-12-20 | Step 30 | Mihomo VLESS/VMess flow, encryption, packet-encoding, cipher, alterId and protocol-boolean validation | `c86ad071`, `db819a1e`, `ef57b4ac` | Maintainer reports focused regression, structured importer tests, formatting, full workspace tests and warning-denied Clippy passed. Verified. |

### Maintainer verification checkpoint — 2026-12-20

The maintainer reports that the Mihomo VLESS XHTTP, REALITY ML-KEM/ECH, Shadowsocks Restls/JLS plugin, WireGuard multi-peer, and VLESS/VMess protocol-field increments (Steps 26–30) passed the focused importer tests, full workspace tests, formatting and warning-denied Clippy. Their test-fixture correction is also reported passing. This closes maintainer verification for those five batches; it does not claim complete Mihomo schema coverage or native-core validation.

Steps 31–50 are the next 20-batch implementation cycle. Their source and regression-test commits are in place, but maintainer verification remains pending until the local test suite is run against the current branch.


Step 31–50 integration follow-ups: corrected structured-option test assertions to unwrap the model's optional values (`b73e25ce`); scoped `client-fingerprint` to the four upstream-supported protocols and simplified TLSMirror key validation (`c0c65f71`); and replaced a non-existent YAML Value integer predicate with `as_u64()` (`c2928fcc`). These are included in the pending local verification checkpoint; no test pass is claimed for Steps 31–50 yet.


### 2026-12-20 — Steps 31–50 build-feedback correction

Corrected the Mihomo WebSocket header mapping conversion to the shared YAML-value serializer API and fixed the ShadowTLS option regression assertion to unwrap the model's optional value. These are build/test integration fixes only; no format coverage claims changed. Steps 31–50 remain pending local maintainer verification.


### 2026-12-20 — Mihomo cross-protocol integration follow-up

Addressed the first local verification failures across common fields and protocol-specific private-key semantics. The shared TLS mTLS pairing validator now excludes WireGuard, SSH, and MASQUE, whose `private-key` fields serve other native purposes. Fingerprint validation accepts the numeric YAML scalar representation of `360` and the Shadowsocks TLS-plugin examples documented upstream. Common `udp`, `remote-dns-resolve`, and `dns` are preserved as typed options; duplicate WireGuard UDP stringification was removed. WebSocket options preserve the established inferred-`ws` behavior when no network is stated. Clippy's four collapsible-if findings were corrected. Local verification remains pending.


## Step 4 — Field-level schema increments 51–80 (2026-12-20)

**Status:** implementation in progress; no verification claim until maintainer reports local checks.

The next thirty increments are organized around concrete source-schema gaps, not protocol-name expansion:

| Step | Scope | Acceptance focus |
|---:|---|---|
| 51 | Mihomo TLS root-level CA fields | Mihomo CA path/inline material type and size validation implemented. |
| 52 | Mihomo TLS verification-name aliases | Mihomo SNI and certificate verification names reject whitespace/control injection and overlong names. |
| 53 | Mihomo TLS ALPN/fingerprint alias interactions | Root/nested TLS server-name, ALPN and client-fingerprint aliases reject conflicting values; regression coverage added. |
| 54 | Mihomo REALITY ML-KEM/short-ID edge cases | REALITY short IDs require even-length hexadecimal text of at most 16 characters. |
| 55 | Mihomo ECH enable/config coupling | ECH config types/base64 and enable/config relationships audited; malformed encoding rejected. |
| 56 | Mihomo Hysteria v1 protocol/obfs combinations | Hysteria v1 bandwidth strings, hop interval and receive-window bounds validated. |
| 57 | Mihomo Hysteria2 CA and certificate fields | Hysteria2 CA strings, certificate/key pair and realm TLS material types audited and validated. |
| 58 | Mihomo Hysteria2 port hopping and interval | Hysteria2 hop interval accepts one positive value or one positive range; comma-separated/malformed ranges rejected. |
| 59 | Mihomo WireGuard peer identity and local address requirements | WireGuard local IPv4/IPv6 address families and peer AllowedIPs CIDR syntax/prefix lengths validated. |
| 60 | Mihomo WireGuard reserved/MTU fields | WireGuard MTU and reserved fields retain their existing bounded/type checks; no cryptographic key validation claimed. |
| 61 | Mihomo OpenVPN credentials and certificate options | OpenVPN credential, inline CA, client certificate/key and TLS control-key combinations covered by regression tests. |
| 62 | Mihomo OpenVPN remote and transport fields | OpenVPN per-remote transport aliases and connection-block port/proto isolation covered by regression tests. |
| 63 | Mihomo SSH authentication combinations | Mihomo SSH requires password or private-key authentication; passphrase requires private-key. |
| 64 | Mihomo SSH algorithm preferences | SSH host-key and algorithm lists reject empty, control-bearing and oversized entries. |
| 65 | Mihomo Mieru transport modes | Mieru transport enum TCP/UDP and port-range rules covered by regression tests. |
| 66 | Mihomo Mieru multiplex/handshake settings | Mieru multiplexing/handshake enums and base64 traffic-pattern validation covered by regression tests. |
| 67 | Mihomo TrustTunnel required fields | TrustTunnel QUIC toggle, congestion/BBR enums and multiplex count conflicts validated. |
| 68 | Mihomo MASQUE address and DNS fields | MASQUE key base64 shape, IP families, MTU, network modes, H3-L4 UDP restriction and IP-stack fields validated. |
| 69 | Mihomo ShadowQUIC settings | ShadowQUIC required credentials, QUIC versions, flags, congestion and numeric limits validated. |
| 70 | Mihomo Sudoku settings | Sudoku AEAD, padding bounds, custom tables, multiplex and HTTPMask fields validated. |
| 71 | sing-box TLS uTLS schema | sing-box uTLS fingerprint enum validated; empty fingerprint remains compatible with upstream Chrome default. |
| 72 | sing-box TLS REALITY client schema | sing-box enabled REALITY requires public key; short IDs are bounded hexadecimal strings. |
| 73 | sing-box TLS ECH client schema | sing-box ECH inline config and config_path are mutually exclusive; inline config must be a PEM ECH CONFIGS block (or empty for DNS lookup). |
| 74 | sing-box TLS certificate pin encodings | sing-box TLS SHA-256 pin values require valid base64 decoding to exactly 32 bytes. |
| 75 | sing-box TLS client certificate/key pairing | sing-box outbound client certificate and key material must be supplied as a pair. |
| 76 | sing-box transport WebSocket headers | sing-box WebSocket custom header mappings are validated and preserved; Host normalized separately. |
| 77 | sing-box transport gRPC options | sing-box gRPC keepalive durations and permit_without_stream are validated/preserved. |
| 78 | sing-box transport HTTP/HTTPUpgrade options | sing-box HTTP/HTTPUpgrade method, headers and timing options validated/preserved. |
| 79 | OpenVPN cipher negotiation directives | OpenVPN optional ? prefix accepted once at start of each data-ciphers item and retained. |
| 80 | OpenVPN connection-scoped directive semantics | OpenVPN connection-block transport and port settings are tested for per-block isolation. |

**Evidence baseline:** Mihomo common/TLS documentation and the official sing-box shared TLS documentation were reviewed on 2026-12-20. OpenVPN 2.6 manual and cipher-negotiation documentation were reviewed for cipher-list behavior. Each increment still requires source-version-specific checks before its implementation is accepted. Relevant references are recorded in [UPSTREAM_FORMAT_NOTES.md](UPSTREAM_FORMAT_NOTES.md).


## Local verification fixes for Steps 51–80 — 2026-12-20

The maintainer's first local verification found source-generation escaping and test-call issues before Rust compilation. Corrected Mihomo PEM control-character matching to use Rust newline/carriage-return/tab character literals, corrected sing-box HTTP header CR/LF/NUL character literals in both validation paths, borrowed the temporary replaced ShadowQUIC fixture strings when calling `parse_profile`, and applied rustfmt's required wrapping to the OpenVPN connection-block regression assertions. These are compile/format corrections only; they do not change accepted input semantics. OpenVPN's focused package tests passed locally (25/25) in the reported run. The Mihomo, sing-box, workspace, formatting and Clippy checks must be rerun before this cycle can be marked verified.


## Mihomo preservation follow-up — 2026-12-20

The TrustTunnel, MASQUE, ShadowQUIC and Sudoku increments now explicitly retain their validated protocol-specific settings as typed options after generic-field filtering. Regression fixtures now avoid duplicate YAML keys. TLS alias conflict coverage targets the lower-level proxy parser while public profile parsing continues to reject mapping-valued `tls:` because the checked native Mihomo schema expects a boolean. These corrections are committed; maintainer verification is pending.


## sing-box TLS regression fixture follow-up — 2026-12-20

Corrected test data for SHA-256 pin preservation, WebSocket header control-character rejection and inline ECH config validation. No validation behavior was relaxed. The certificate_sha256 field remains a sing-box 1.15.0 addition; certificate_public_key_sha256 is an earlier field. Maintainer verification is pending.

### Sing-box advanced TLS regression fixture

- The ECH preservation test now expects `AQ==`, matching the valid Base64 config fixture. This is an assertion-only correction and does not relax validation.

## Maintainer verification checkpoint — Steps 51–80 (2026-12-20)

The maintainer reports all checks passed after the Mihomo preservation, sing-box pin/header/ECH fixture, and assertion follow-ups. Steps 51–80 are now locally verified: focused regressions, package checks, workspace tests, formatting and warning-denied Clippy. This closes the planned 30-step cycle without implying complete source-schema or destination-core parity.

## Mihomo maintainer verification follow-up — 2026-12-22 (second run)

The maintainer's next workspace run reported 85/95 Mihomo tests passing (10 failures); workspace Clippy completed successfully. Review of each panic site against the test source and the pinned Mihomo v1.19.34 implementation identified fixture/expectation defects rather than additional production-code failures:

- Hysteria2 advanced-options test reused the variable holding the valid parse for its disabled-Realm parse, then asserted the first profile's options against the second profile. Keep both parse results separate.
- Hysteria v1's malformed ECH-config case omitted `enable: true`. The pinned ECH option is activated only when explicitly enabled; make the negative fixture active.
- REALITY and WireGuard negative fixtures inserted a second value for an already-present mapping key. Generate each invalid case without the corresponding baseline key so the parser reaches importer validation rather than failing YAML duplicate-key parsing.
- WireGuard runtime projection intentionally normalizes `persistent-keepalive` to `persistent_keepalive_interval`; assert the normalized option key.
- H2's generated negative fixture used literal backslash-n characters instead of newline escapes, making every case invalid YAML before importer validation.
- XHTTP's one-sided download certificate fixture did not enable download TLS. Set `tls: true` so the certificate-pair check is active, as it is only applied to an active TLS context.
- TLSMirror's bracketed IPv6 host must be quoted as a YAML scalar; otherwise the fixture is malformed YAML before host validation.
- An empty fingerprint string disables certificate pinning, but the literal string `"null"` is not a null YAML value and is not a valid SHA-256 pin. Keep empty-string in the accepted cases and move the literal string into rejected cases.

Follow-up test commits: `f94fa160` and `2c268b80`. These changes are not yet maintainer-verified. The next run must include the focused Mihomo tests, `cargo fmt --all -- --check`, full workspace all-target/all-feature tests, warning-denied Clippy, and native Mihomo validation. Do not mark batches 4–6 verified until the clean rerun is reported.

## Mihomo maintainer verification follow-up — 2026-12-22 (third run)

The maintainer's third run reached 93/95 Mihomo tests passing. Workspace Clippy reported one `single_element_loop` lint. The two remaining test failures were traced to source-contract/fixture issues:

- Hysteria v1 invalid-field fixtures always emitted baseline `up` and `down`, then emitted a second mapping key when the field under test was itself `up` or `down`. The fixture builder now omits the corresponding baseline field so malformed values reach importer validation instead of failing YAML parsing.
- Hysteria2's negative fixture incorrectly classified descending `ports` ranges (for example `8443-443`) as invalid. The pinned v1.19.34 constructor calls `utils.NewUnsignedRanges[uint16]`; its `NewRange` normalizes reversed endpoints. The same utility accepts comma/slash separators, ignores empty list entries, trims range whitespace/brackets, and limits the range list to 28 entries. Added source-backed positive cases and a dedicated validator mirroring that grammar while continuing to reject port zero and values outside the u16 port range.
- Replaced the one-element empty-fingerprint loop with a direct YAML fixture to satisfy Rust 1.100 Clippy.

Upstream source evidence (all pinned to MetaCubeX/mihomo `v1.19.34`): `adapter/outbound/hysteria2.go`, `common/utils/ranges.go`, `common/utils/range.go`, and `transport/hysteria/conns/udp/hop.go` (Hysteria v1's independent comma/range parser also normalizes reversed endpoints).

Follow-up commits: `de955f40` (test fixture and Clippy), `30f1d31d` (Hysteria2 source-compatible range validator), `7fee202b` (range syntax regression coverage), and `ba51918` (28-range boundary regression). Maintainer verification is still pending. The next run must include the focused Mihomo tests, formatting, full workspace tests, warning-denied Clippy, and native Mihomo validation; do not mark batches 4–6 verified until the clean rerun is reported.

## Mihomo maintainer verification follow-up — 2026-12-22 (fourth run)

The maintainer's fourth run reached 94/95 Mihomo tests passing; workspace Clippy was clean. The remaining Hysteria2 failure came from a negative fixture that expected `realm-opts: { certificate: ... }` to be rejected even when Realm was disabled. The pinned Mihomo v1.19.34 adapter constructs the Realm TLS client configuration only inside `if option.RealmOpts.Enable`; when disabled, certificate fields are inert and are not passed to TLS configuration. Corrected the negative case to set `enable: true`, so the one-sided certificate is tested only when its TLS context is active. Added a positive regression proving a lone certificate field is accepted when Realm is disabled. Production validation behavior was already correctly gated and was not weakened.

Upstream source: `adapter/outbound/hysteria2.go` at v1.19.34, Realm TLS setup around the `if option.RealmOpts.Enable` branch.

Follow-up commits: `7882d41a` (activate Realm in the negative certificate-pair fixture) and `0b7e28d6` (cover disabled Realm TLS fields). Maintainer verification remains pending; rerun focused Mihomo tests, formatting, full workspace tests, warning-denied Clippy, and native Mihomo validation before marking any batch verified.

## Mihomo-only completion batch 1 — 30 field-level checks

**Active stage:** Mihomo v1.19.34 only. Do not start sing-box implementation until the Mihomo field/schema audit and adapter-disposition review are complete. Do not start Xray, VPN-format expansion, or mobile work during this batch.

The preceding Steps 51–80 were reported locally verified by the maintainer. Their grouping mixed Mihomo, sing-box and OpenVPN tasks; this new cycle restores the required core-first order and assigns a Mihomo-only 30-check batch. The older numbered sing-box sections below are deferred backlog and must not be started until Mihomo is complete.

| Step | Scope | Acceptance focus |
|---:|---|---|
| M1-01 | REALITY public-key encoding | Validate tagged Mihomo Raw URL-safe Base64 decoding and exact 32-byte key length; preserve valid key. |
| M1-02 | REALITY short-ID and empty-option semantics | Match the tagged parser's optional/empty behavior and the 8-byte decoded maximum; do not activate an empty REALITY object. |
| M1-03 | REALITY TLS dependency | Match VLESS/VMess/Trojan constructor requirements for TLS-enabled REALITY. |
| M1-04 | REALITY security-mode exclusivity | Reject REALITY combined with ShadowTLS, Restls, or JLS where the tagged constructor rejects multiple modes. |
| M1-05 | REALITY protocol admission | Verify exact v1.19.34 outbound types that expose RealityOptions; reject unsupported protocol placement. |
| M1-06 | Nested XHTTP REALITY | Apply the same key/short-ID validation to XHTTP download-settings proxy fields. |
| M1-07 | ECH configuration decoding | Compare Base64 acceptance and ECHConfigList parsing expectations with the tagged ECH parser; avoid claiming handshake validation. |
| M1-08 | ECH TLS dependency | Match source constructor behavior for ECH when TLS is disabled or omitted. |
| M1-09 | ECH query-server-name | Validate source hostname constraints and preserve DNS-discovery semantics. |
| M1-10 | VLESS Encryption schema | Compare importer string acceptance with tagged `encryption.NewClient`; add valid/invalid synthetic cases without decoding secrets in diagnostics. |
| M1-11 | Hysteria v1 `auth` | Validate standard Base64 semantics and preserve the source encoding expected by the consumer. |
| M1-12 | Hysteria v1 `auth-str` | Preserve raw text semantics, bounded length and control-character rules. |
| M1-13 | Hysteria v1 authentication aliases | Verify mutual exclusion and exact precedence against the tagged constructor. |
| M1-14 | Hysteria v1 `obfs-protocol` | Validate Stash compatibility alias and its precedence over `protocol`; preserve effective protocol. |
| M1-15 | Hysteria v1 `up-speed` | Validate the tagged integer field, units and override semantics. |
| M1-16 | Hysteria v1 `down-speed` | Validate the tagged integer field, units and override semantics. |
| M1-17 | Hysteria v1 speed requirements | Match required `up`/`down` parsing and reject zero/invalid effective rates. |
| M1-18 | Hysteria v1 port hopping | Validate the complete tagged ports grammar and port bounds. |
| M1-19 | Hysteria v1 hop interval | Match default and explicit integer interval semantics, including non-positive values. |
| M1-20 | Hysteria v1 receive windows | Match signed Go-int bounds and prevent negative values from becoming huge unsigned QUIC windows. |
| M1-21 | Hysteria v1 fast-open/MTU flags | Validate and preserve the exact booleans consumed by the tagged constructor. |
| M1-22 | Hysteria v1 ALPN | Validate string-list shape and distinguish absent/default from explicitly empty values. |
| M1-23 | Hysteria v1 client certificate | Validate paired certificate/key semantics and bounded PEM/path representation. |
| M1-24 | Hysteria v1 CA material | Compare `ca` path and `ca-str` inline certificate handling with the tagged CA loader. |
| M1-25 | WireGuard simplified key material | Validate private/public/preshared key encodings and exact key lengths according to v1.19.34. |
| M1-26 | WireGuard simplified AllowedIPs | Validate address-family/CIDR lists and preserve order and repeated values. |
| M1-27 | WireGuard simplified peer fields | Validate server, port, public key and optional peer fields with the same constraints as the peers-array form. |
| M1-28 | WireGuard peer reserved bytes | Match the tagged weakly typed string/byte-array forms and the exact three-byte limit. |
| M1-29 | WireGuard IP stack and worker controls | Validate `ip-stack`, `workers`, keepalive and refresh interval types/ranges and preserve them. |
| M1-30 | AmneziaWG nested schema baseline | Add exact key allowlist, version-specific field admission, type/range validation and structured preservation for `amnezia-wg-option`. |

**Batch 1 implementation status (M1-01–M1-30):**

- **REALITY/ECH/VLESS:** key encoding and inert-option behavior; protocol/TLS/security-mode rules; nested XHTTP REALITY; ECH enable-gated decoding, DNS query-name validation and TLS-independent parsing; VLESS encryption grammar and padding/key bounds.
- **Hysteria v1:** standard Base64 auth and raw auth-str precedence/empty-auth fallback; Stash obfs-protocol override; typed speed overrides and exact StringToBps grammar; port hopping syntax/default interval; signed receive-window bounds; boolean flags, empty ALPN and client-certificate pairing. Unsupported CA/CA-string fields are rejected because they are absent from the pinned HysteriaOption schema.
- **WireGuard/AmneziaWG:** 32-byte standard Base64 keys; AllowedIPs CIDR string-sequence validation; endpoint host/port; three reserved bytes in numeric-sequence/Base64 forms (null sequence elements follow the weak decoder's zero default); MTU/workers/keepalive/refresh/IP-stack controls with optional scalar nulls retaining zero defaults; AmneziaWG nested allowlist, version gates and v3 key/range/boolean baseline.

**Verification remains pending** for every new change: focused tests, cargo fmt, workspace Clippy with -D warnings, full workspace tests, and native Mihomo validation have not been run by the maintainer. M1-30 is intentionally a schema baseline, not a claim of full AmneziaWG semantic coverage; I1-I5/J1-J3 generator parsing and all numeric protocol-specific bounds remain open for the next Mihomo batch.

**Upstream evidence:** pinned source files in MetaCubeX/mihomo tag `v1.19.34`, including `adapter/outbound/reality.go`, `adapter/outbound/vless.go`, `adapter/outbound/hysteria.go`, and `adapter/outbound/wireguard.go`. Official docs: [VLESS](https://wiki.metacubex.one/en/config/proxies/vless/), [Hysteria](https://wiki.metacubex.one/en/config/proxies/hysteria/), [TLS](https://wiki.metacubex.one/en/config/proxies/tls/), and [WireGuard](https://wiki.metacubex.one/en/config/proxies/wg/).

## Step 5 — sing-box TLS engine and ECH correctness (Steps 81–82)

| Step | Scope | Acceptance focus |
|---:|---|---|
| 81 | sing-box TLS engine-specific field support | Apple/Windows reject Go-only fields while documented common TLS fields remain accepted and preserved. |
| 82 | sing-box ECH client configuration encoding | Validate one PEM ECH CONFIGS block represented as a line array/string; empty config remains valid for DNS discovery. |

**Evidence:** official sing-box shared TLS documentation and upstream ECH PEM decoding behavior were checked before implementation. Focused local verification pending.

## Steps 81–87 — sing-box TLS and transport schema correctness (2026-12-20)

| Step | Scope | Acceptance focus |
|---:|---|---|
| 81 | TLS engine-specific field support | Apple/Windows reject active Go-only TLS features; false/empty defaults remain valid, and public-key pins conflict with custom certificate material. |
| 82 | ECH client configuration encoding | Validate PEM ECH CONFIGS block and retain empty DNS-discovery config. |
| 83 | TLS spoof SNI | Allow empty spoof when disabled; reject IP-literal, control-bearing, whitespace-bearing and overlong non-empty names, and preserve the independent spoof_method enum; Go treats a method without spoof as inert, while Apple/Windows reject non-empty spoof settings. |
| 84 | TLS duration fields | Validate handshake_timeout and fragment_fallback_delay using upstream duration syntax. |
| 85 | HTTP/gRPC transport duration fields | Validate idle_timeout and ping_timeout using upstream duration syntax. |
| 86 | WebSocket early data | Enforce the upstream uint32 max_early_data type and range. |
| 87 | Verification fixture consolidation | Add positive/negative coverage for PEM ECH string and line-array forms, malformed PEM envelopes, and transport timer errors. |

**Evidence:** official sing-box shared TLS and V2Ray transport docs plus tagged v1.14.11 Go option structs and the shared duration decoder were reviewed before changes. Maintainer reports focused and full-workspace tests, formatting and warning-denied Clippy passed.

## Step 6 — sing-box TLS/profile and Mihomo XHTTP schema completion (Steps 81–110)

| Steps | Scope | Acceptance focus |
|---:|---|---|
| 81–86 | sing-box TLS and transport scalar semantics | Engine-specific fields, ECH PEM, spoof dependency, Go duration syntax, WebSocket uint32 bounds. |
| 87–95 | sing-box HTTP/transport preservation and validation | Listable headers, server/tag shape, typed TLS flags/nested options, disabled TLS validation, spoof-method enum and engine-specific restrictions. |
| 96–98 | sing-box profile structure and transport union | Archive root profile sections, validate outbound entries without breaking Xray protocol discriminators, support empty-options QUIC transport. |
| 99–107 | Mihomo XHTTP extended schema | Full typed client/download option groups, range syntax, receive-buffer limits, header controls, padding dependencies, reuse conflict, nested ECH/certificate/REALITY validation. |
| 108–110 | Mihomo XHTTP session and preservation coverage | Enforce session ID space capacity, preserve typed source configuration, and document the full regression set. |

**Implementation commits:** `8ddbea9b3adf851da077ae599a153173fe829b9c`, `865bdfcd24e1b413afeedc9924eb1759f9929b5d`, `b49c7201e445cda7c0390c3330ff308941c4fdf1`, `dca2fd029f4d62e7a1f33a2ded8d28c69c1dfafc`, `2d3f7a752c70884d2e5898d9c1806c7ee335e028`, `7b212519e601d1e8857a1b2b91430a35973a78ed`, `1f1950f3c0035de071346b1881987eb1e4c4518b`, `516b0e825bedda14c16075e98e13120c519e5d18`, `b047ff16e661d31cf660d64e37d73627dfe4cdb9`, `67b48ef1421e1d8d4eb5039d058c64feb979bcd2`, `558271945a15fef9d0d13d68d91a80d4677fa20a`, `053be4c54cf9fc5563ab144f417a0378bbd522a`, `3ab0944c837a3b7808736734d984467b2dddbe67`, `2d0c7ac4c11ea599fddd963d2fa9d72e1a92c31a`, `b859c0423e6901fef279a97d5521044d23baa01b`, `d37fa2cd29accb566bc6e0140fe76b70896ff828`, `5ceeb71366ff9af3c9b6bf31c14452ccbed1e630`, `ed866d4f175723c6e2d6fccc2ac3de953e002f0e`, `7dfbdda7e4b14e35c6d5cecad9c1c88e11a459c2`, `39ac5e9f18168f69a615e718b9bd6d6c8d0a13f4`, `66bb90b4dc3a9b52d2610965b9d3b21908e995e6`, `903c62691dc0d8c562c54730b18e70ae492d622a`, `107e6070061f8924b0b3ccf6ab1341a182eb5826`, and `647f136d6bd6390a0b9c3f215dc8c73f08325128`.

**Status:** implementation and regression coverage committed; maintainer verification pending. No native-core parity or runtime activation is claimed.


## sing-box TLS engine follow-up — 2026-12-20

The Apple/Windows TLS engine checks were refined against the tagged v1.14.11 ValidateSystemTLSOptions implementation. Unsupported options are rejected when active, not merely present with false/empty defaults. The certificate_public_key_sha256/custom-certificate conflict is enforced. Outbound certificate is Listable[string] and is now accepted as either a string or line array. For Go, an empty spoof disables injection and spoof_method alone is inert; Apple/Windows reject either non-empty spoof field.

### Steps 81–110 follow-up corrections

The tagged sing-box v1.14.11 TLS option struct confirms that enabled defaults to false and certificate is Listable[string]. The importer now keeps TLS inactive unless enabled is explicitly true, archives disabled TLS source objects, and skips system-engine activation checks when disabled. Apple/Windows validation now mirrors upstream's value-based unsupported-feature checks and certificate-public-key-pin conflict. Follow-up commits: `228c88e0`, `23b7de38`, `0bcb7757`, `1130187a`, `74ea7682`, `65cc698d`, `1e8a1eaf`, `a8b60a8f`.

### XHTTP follow-up regression coverage

Mihomo XHTTP padding validation now gates only placement on `x-padding-obfs-mode`; key and method remain independently configurable and enum-validated. Session length is checked when the table is a named alphabet or `uuid`, with UUID bypassing generated-alphabet capacity calculation but not the positive lower-bound requirement. Empty table keeps session-length inactive. Added/updated tests for these cases. Also fixed sing-box TLS option helper imports to restore package compilation.


## Local verification follow-up — sing-box profile metadata and ECH fixture

- Root `experimental` is now retained in the sing-box profile archive alongside other profile-level sections. Its settings are preserved as data and are not activated as runtime behavior.
- The advanced outbound TLS fixture now uses the documented PEM `ECH CONFIGS` envelope. A bare Base64 payload is not a valid sing-box ECH `config` line array; this corrects the fixture without relaxing validation.


## Local verification follow-up — sing-box TLS engine and spoof defaults

- The Apple/Windows engine fixture no longer includes `certificate_sha256`, which was added in sing-box 1.15.0 and is outside the importer’s 1.14.10 target. The fixture retains supported common TLS settings; the engine validator continues to reject unsupported active features.
- An empty `spoof` disables SNI spoofing. A configured `spoof_method` does not independently activate spoofing or make an empty spoof hostname invalid; it is retained as a default/configuration value. Validation no longer imposes an undocumented dependency between these fields.

### XHTTP top-level range/session validator placement — 2026-12-20

Corrected a validator placement defect: `x-padding-bytes`, `uplink-chunk-size`, `sc-max-each-post-bytes`, `sc-min-posts-interval-ms`, and `session-table`/`session-length` are validated in the root VLESS `xhttp-opts` mapping, not in nested `download-settings`. The existing negative fixtures cover reversed ranges and insufficient ID-space capacity. This is a placement correction; source-defined limits and range semantics are unchanged. Maintainer verification pending.


## Step 6 — Remaining Mihomo transport families (Steps 111–120)

| Step | Scope | Acceptance focus |
|---:|---|---|
| 111 | Mihomo VMess mKCP transport ownership | Reject mKCP on non-VMess protocols and require `network: mkcp` for `mkcp-opts`. |
| 112 | mKCP numeric field types | Validate MTU, TTI, capacities, and read/write buffers against upstream uint32 types. |
| 113 | mKCP congestion and seed | Validate boolean congestion and control-free string seed. |
| 114 | mKCP packet-header enum | Accept documented header values and empty default; reject unknown values. |
| 115 | mKCP source preservation | Retain complete validated settings as typed `mkcp_opts`. |
| 116 | Mihomo VMess Mekya transport ownership | Reject Mekya on non-VMess protocols and require `network: mekya` for `mekya-opts`. |
| 117 | Mekya URL | Require `mekya-opts` and a non-empty HTTP(S) URL-shaped string without whitespace/control injection. |
| 118 | Mekya scalar controls | Validate non-negative signed-64-bit integer write-delay, request-size, polling-interval, and H2-pool settings. |
| 119 | Mekya nested KCP | Reuse the mKCP schema validator for nested `kcp`. |
| 120 | Mekya source preservation and regressions | Preserve complete settings and cover malformed, unknown, mismatched, and cross-protocol cases. |

**Evidence:** Mihomo transport docs and v1.19.34 API types were reviewed before implementation. Implementation and regression tests are committed; maintainer verification passed.


**XHTTP receive-buffer boundary regression:** both root and nested per-stream receive-buffer values must remain within `0..=2147483647`; cover the maximum accepted value and reject `2147483648`.

## Step 7 — Structured outbound dial and socket schema audit (Steps 121–150, 2026-12-20)

**Status:** implementation, regression coverage, formatting, focused tests, workspace tests and warning-denied Clippy verified by the maintainer. The batch is split across the sing-box v1.14.11 shared outbound DialerOptions schema and Xray v26.11.9 StreamSettings SocketConfig schema. It validates source types and selected builder enums while preserving the original typed objects. No destination-core activation or OS capability guarantee is implied.

### sing-box v1.14.11 shared dial fields

| Step | Scope | Acceptance focus |
|---:|---|---|
| 121 | Outbound detour reference | Validate `detour` as a string and preserve its tag reference. |
| 122 | Interface and namespace binding strings | Type-check `bind_interface`, `netns`, and `protect_path`; preserve source values. |
| 123 | Bind/reuse flags | Validate `bind_address_no_port` and `reuse_addr` booleans. |
| 124 | Routing mark | Accept uint32 numeric marks or base-0 strings; reject negative, malformed and overflowing marks. |
| 125 | Connect timeout | Validate Go duration syntax for `connect_timeout`. |
| 126 | TCP Fast Open | Validate the boolean `tcp_fast_open` type. |
| 127 | TCP multipath | Validate the boolean `tcp_multi_path` type. |
| 128 | TCP keepalive disable flag | Validate `disable_tcp_keep_alive` as boolean. |
| 129 | TCP keepalive initial period | Validate `tcp_keep_alive` using Go duration syntax. |
| 130 | TCP keepalive interval | Validate `tcp_keep_alive_interval` using Go duration syntax. |
| 131 | UDP fragmentation | Validate the optional `udp_fragment` boolean. |
| 132 | Domain resolver string form | Preserve and type-check the string server reference. |
| 133 | Domain resolver object form | Validate server, timeout, strategy, cache flags, rewrite TTL and client subnet types. |
| 134 | Network selection fields | Validate network strategy enum and listable interface-type values. |
| 135 | Fallback and deprecated resolver strategy | Validate fallback delay and the v1.14.11 deprecated domain-strategy enum; reject documented network-strategy/bind conflicts. |

`inet4_bind_address` and `inet6_bind_address` remain source-preserved fields; their address wrapper's complete parsing semantics are not claimed by this increment.

### Xray v26.11.9 socket options

| Step | Scope | Acceptance focus |
|---:|---|---|
| 136 | Socket mark | Validate signed int32 `mark`. |
| 137 | TCP Fast Open | Accept boolean or finite numeric source values not below int32 minimum (positive values are clamped to int32 maximum by Xray). |
| 138 | Transparent proxy mode | Preserve string `tproxy` mode. |
| 139 | Domain strategy | Validate the tagged case-insensitive domain-strategy enum. |
| 140 | Dialer proxy | Validate string `dialerProxy`. |
| 141 | Proxy protocol flag | Validate `acceptProxyProtocol` boolean. |
| 142 | TCP keepalive interval | Validate signed int32 `tcpKeepAliveInterval`. |
| 143 | TCP keepalive idle | Validate signed int32 `tcpKeepAliveIdle`. |
| 144 | TCP congestion | Validate string `tcpCongestion`; kernel algorithm availability remains runtime-specific. |
| 145 | TCP window clamp | Validate signed int32 `tcpWindowClamp`. |
| 146 | TCP maximum segment | Validate signed int32 `tcpMaxSeg`. |
| 147 | Penetration flag | Validate `penetrate` boolean. |
| 148 | TCP user timeout | Validate signed int32 `tcpUserTimeout`. |
| 149 | Interface and IPv6/MPTCP flags | Validate `interface` string, `v6only` and `tcpMptcp` booleans. |
| 150 | Nested socket controls | Validate Happy Eyeballs uint/bool fields, customSockopt string members, trusted X-Forwarded-For string arrays and address/port strategy enum. |

The full Xray `sockopt` object remains preserved as `xraySockopt`. These values can affect routing, interface binding, DNS strategy and privileged socket behavior; importer retention does not authorize or activate them.



### Steps 121–150 source-review follow-ups

A final source-semantics pass added explicit wrong-type regressions for sing-box resolver/network/domain strategy values and Xray domain/address-port strategy fields. Sing-box address-wrapper fields `inet4_bind_address` and `inet6_bind_address` are intentionally retained without a claimed schema check. Routing-mark strings follow Go base-0 prefixes. Xray TCP Fast Open follows the tagged builder's upper clamp to `math.MaxInt32`, while values below the signed int32 minimum are rejected. These are implementation precision corrections; maintainer verification remains pending.

## Step 8 — Xray TLS and REALITY security material audit (Steps 151–180, 2026-12-20)

**Status:** implementation and regression coverage committed; maintainer verification passed. The implementation is pinned to Xray-core v26.11.9. It validates source-level types, selected builder enums, binary encodings and field relationships, while preserving original TLS/REALITY source settings. It does not read certificate files, parse/verify actual X.509 chains, contact ECH DNS servers, or activate TLS.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 151 | TLS fingerprint names | Match the tagged Xray uTLS fingerprint registry; allow the special TLS `unsafe` value. |
| 152 | TLS fingerprint case handling | Match Xray's lowercase normalization without rewriting preserved source text. |
| 153 | Removed insecure verification flag | Reject `allowInsecure: true`; retain false/default values. |
| 154 | SHA-256 pin syntax | Validate hexadecimal digest length and reject malformed characters. |
| 155 | Multiple SHA-256 pins | Validate comma-separated pins and OpenSSL-style colon separators. |
| 156 | Peer-name verification | Preserve the string-valued comma-separated `verifyPeerCertByName` setting. |
| 157 | ECH server-key encoding | Validate standard Base64 and the length-prefixed key/config sequence envelope. |
| 158 | ECH client config encoding | Validate standard Base64 for direct ECHConfigList input. |
| 159 | ECH DNS resolver form | Accept supported `https://`, `h2c://`, and `udp://` resolver forms, including `name+resolver` syntax. |
| 160 | ECH socket settings | Reuse the Xray socket-option field validator for `echSockopt`. |
| 161 | ALPN representation | Validate the Xray StringList scalar/list representation. |
| 162 | ALPN fromMitm rule | Reject `fromMitm` when combined with other ALPN entries. |
| 163 | Curve preference representation | Validate string or string-array values. |
| 164 | Certificate collection | Require an array of non-null certificate objects. |
| 165 | Certificate file source | Validate `certificateFile` as a string. |
| 166 | Inline certificate source | Validate `certificate` as a string array. |
| 167 | Private-key file source | Validate `keyFile` as a string. |
| 168 | Inline private-key source | Validate `key` as a string array. |
| 169 | Certificate usage | Validate the source field type; Xray defaults unknown string values to encipherment. |
| 170 | OCSP stapling | Validate the unsigned 64-bit integer representation. |
| 171 | One-time loading | Validate `oneTimeLoading` boolean. |
| 172 | Certificate chain building | Validate `buildChain` boolean. |
| 173 | TLS boolean controls | Validate session resumption, system-root, unknown-SNI and system-CA flags. |
| 174 | TLS string controls | Validate server name, version labels, cipher-suite string and key-log path types; preserve builder-specific ignored/unknown values rather than inventing stricter semantics. |
| 175 | REALITY fingerprint registry | Validate against the tagged Xray fingerprint names. |
| 176 | REALITY fingerprint constraints | Require a non-empty fingerprint and reject registry entries whose lookup is nil, including unsafe/random modes. |
| 177 | REALITY public key | Validate raw URL-safe Base64 decoding to exactly 32 bytes. |
| 178 | REALITY password alias | Accept the `password` alias and reject disagreement with legacy `publicKey`. |
| 179 | REALITY short ID | Validate even-length hexadecimal text bounded to eight bytes; empty remains source-valid. |
| 180 | REALITY ML-DSA and SpiderX | Validate raw URL-safe Base64 ML-DSA-65 verify material (1952 bytes) and SpiderX's leading slash rule; empty SpiderX retains Xray's `/` default. |

ECH server-key validation checks the Base64 and length-prefixed envelope, not cryptographic key validity. Certificate material remains unparsed; file existence and key/certificate matching are outside this importer-level check. REALITY server-only configuration fields are not imported as outbound client fields.



### Steps 151–180 source-review follow-ups

TLS fingerprint validation distinguishes TLS's special `unsafe` allowance from nil-returning random presets; REALITY rejects both. ECH server keys are checked for the tagged length-prefixed record framing after Base64 decoding. An empty REALITY `password` alias is treated as absent and falls back to `publicKey`; conflicting non-empty aliases remain rejected as an importer ambiguity safeguard. The TLS `show` boolean remains accepted for compatibility with the pre-existing parser shape although it is not a field in the tagged TLSConfig struct.


### Steps 151–180 local verification follow-up — 2026-12-20

The first maintainer run exposed legacy fixture strings that no longer represented valid Xray security material after the new source-schema checks. Corrected those fixtures to valid REALITY public-key/ML-DSA and TLS ECH encodings, corrected the multiple-pin separator fixture, and addressed Rust 1.100's `chunks_exact_to_as_chunks` Clippy lint. No validation was loosened. Re-run the focused Xray TLS/REALITY tests, structured package tests, workspace tests, formatting and warning-denied Clippy before marking this batch verified.


Follow-up after the second local test run: corrected the ECH server-key fixture to encode a complete length-prefixed key/config pair and adjusted the test to assert the already-mapped `pcs` field rather than expecting it in `xrayTlsSettings`. No parser behavior or validation was relaxed. Re-run the same local verification suite; Steps 151–180 remain pending.


## Step 9 — Xray transport option schema completion (Steps 181–210, 2026-12-20)

**Status:** implementation, regression coverage, and maintainer verification passed. The audit is pinned to Xray-core v26.11.9 `infra/conf/transport_method.go` and `transport/internet/kcp/config.go`. It completes selected outbound WebSocket, HTTPUpgrade, gRPC and mKCP fields while preserving source-native objects. It does not activate transports or claim adapter/runtime parity.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 181 | WebSocket field set | Match tagged host/path/headers/acceptProxyProtocol/heartbeatPeriod fields while retaining existing early-data compatibility fields. |
| 182 | WebSocket header map | Validate headers as string-valued map; preserve all entries. |
| 183 | WebSocket Host header alias | Match upstream case-insensitive Host extraction when the independent host is empty; explicit host takes precedence. |
| 184 | WebSocket proxy protocol | Validate acceptProxyProtocol boolean. |
| 185 | WebSocket heartbeat | Validate heartbeatPeriod as uint32. |
| 186 | WebSocket normalized options | Preserve normalized path, early-data compatibility options and effective host. |
| 187 | WebSocket archival object | Preserve the complete wsSettings source object as xrayWsSettings. |
| 188 | HTTPUpgrade field set | Match host/path/headers/acceptProxyProtocol. |
| 189 | HTTPUpgrade header map | Require string-valued header entries. |
| 190 | HTTPUpgrade Host restriction | Reject Host header keys case-insensitively, as the tagged builder does. |
| 191 | HTTPUpgrade proxy protocol | Validate acceptProxyProtocol boolean. |
| 192 | HTTPUpgrade archival object | Preserve complete settings as xrayHttpUpgradeSettings. |
| 193 | gRPC user agent | Validate and preserve user_agent. |
| 194 | gRPC signed integer fields | Validate idle_timeout, health_check_timeout and initial_windows_size as signed int32. |
| 195 | gRPC negative/default behavior | Preserve valid signed values; Xray normalizes non-positive timeouts and negative initial windows to defaults. |
| 196 | gRPC booleans | Validate multiMode and permit_without_stream. |
| 197 | gRPC archival object | Preserve the complete grpcSettings object. |
| 198 | mKCP seed | Validate seed as a string. |
| 199 | mKCP header source field | Accept and preserve the raw JSON header field defined by the tagged config struct. |
| 200 | mKCP uint32 controls | Validate mtu, tti, capacities, cwndMultiplier and maxSendingWindow as uint32. |
| 201 | mKCP MTU lower bound | Match builder minimum 21; do not impose an undocumented maximum. |
| 202 | mKCP TTI range | Match builder range 10 through 1000 inclusive. |
| 203 | mKCP congestion window | Match minimum cwndMultiplier of 1, including the default. |
| 204 | mKCP sending window | Match GetSendingBufferSize behavior: maxSendingWindow / mtu must be nonzero. |
| 205 | mKCP defaults | Apply tagged defaults for omitted MTU, TTI, congestion multiplier and sending window during validation. |
| 206 | mKCP preservation | Retain the complete kcpSettings object including seed and header. |
| 207 | Legacy MTU fixture correction | Stop rejecting 575 solely due to the prior unsupported upper/lower bounds; reject values below 21. |
| 208 | Legacy TTI fixture correction | Stop rejecting 101; reject values outside 10–1000. |
| 209 | Header fixture correction | A raw header JSON object is accepted by the tagged config shape rather than incorrectly rejected as an unknown field. |
| 210 | Cross-field regressions | Cover wrong scalar types, unknown fields, transport mismatch and sending-window boundary behavior. |

The KCP header is typed as `json.RawMessage` in the tagged config; this importer preserves it as raw JSON and does not claim that its contents are interpreted by the current builder. All source objects remain archival unless a destination adapter explicitly supports them.

**Maintainer verification:** the maintainer reports focused Xray WebSocket/HTTPUpgrade/gRPC/mKCP tests, structured importer tests, formatting, full workspace tests and warning-denied Clippy passed.


## Step 10 — Xray RAW/TCP header authenticator schema (Steps 211–240, 2026-12-20)

**Status:** implementation, regression coverage, formatting, focused tests, workspace tests and warning-denied Clippy verified by the maintainer. The audit is pinned to Xray-core v26.11.9 `infra/conf/transport_internet.go`, `infra/conf/transport_method.go`, and `infra/conf/common.go`. It validates the outbound RAW/TCP header-authenticator structure, preserves the complete source object, and rejects removed HTTP/2 transport aliases. It does not execute TCP header camouflage or activate listener-side proxy-protocol behavior.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 211 | RAW/TCP settings ownership | Validate the tagged TCPConfig shape for outbound RAW transport. |
| 212 | tcpSettings alias | Accept the current tcpSettings spelling. |
| 213 | rawSettings alias | Retain compatibility with the legacy rawSettings spelling. |
| 214 | Alias ambiguity | Reject simultaneous tcpSettings and rawSettings objects rather than silently selecting one. |
| 215 | acceptProxyProtocol type | Require a boolean when present. |
| 216 | Outbound proxy-protocol boundary | Reject true because it is listener-side behavior, not an outbound node option. |
| 217 | Header raw JSON envelope | Require a header object with a string type discriminator. |
| 218 | No-op header variant | Accept type none with no authenticator-specific fields. |
| 219 | HTTP header variant | Accept type http with request and/or response sections. |
| 220 | Header discriminator enum | Reject unknown and non-string header types. |
| 221 | Request field ownership | Allow only version, method, path and headers. |
| 222 | Request scalar fields | Validate version and method as strings. |
| 223 | Request path StringList | Accept a comma-delimited string or string array, matching Xray StringList decoding. |
| 224 | Request header map | Accept string-valued or string-array values. |
| 225 | Response field ownership | Allow only version, status, reason and headers. |
| 226 | Response scalar fields | Validate version, status and reason as strings. |
| 227 | Response header map | Accept string-valued or string-array values. |
| 228 | Authenticator envelope | Reject unknown request/response fields and invalid nested shapes. |
| 229 | Full TCP archival | Preserve the complete tcpSettings/rawSettings object as xrayTcpSettings. |
| 230 | Header type normalization | Preserve the existing headerType convenience option. |
| 231 | Request path normalization | Preserve the established comma-joined path option for arrays and StringList strings. |
| 232 | Host normalization | Extract Host case-insensitively from request headers, including scalar and list forms. |
| 233 | Other request headers | Preserve non-Host request headers under tcpHeaders. |
| 234 | Response preservation | Retain response-only settings in the complete source archive. |
| 235 | Empty TCP defaults | Accept an empty settings object as the tagged zero-value TCPConfig. |
| 236 | Header omission | Accept omitted header settings without inventing an authenticator. |
| 237 | Transport ownership | Reject RAW/TCP settings when another transport method is selected. |
| 238 | Removed HTTP transport | Reject h2/http because v26.11.9 returns a removed-feature error for the legacy HTTP transport. |
| 239 | Legacy HTTP settings | Reject httpSettings as a transport config instead of treating it as active supported HTTP/2. |
| 240 | Cross-field regressions | Cover alias conflicts, invalid field types, unknown fields, and removed transport cases. |

Xray's tagged `TCPConfig.header` is raw JSON decoded by a discriminator loader with `none` and `http` variants. HTTP request/response path and header values use the custom `StringList` type, which accepts either a comma-separated string or a string array. The importer validates these decoded shapes and preserves the entire original settings object. The v26.11.9 `TransportProtocol.Build()` explicitly returns a removed-feature error for `h2`, `h3`, and `http`; those aliases must not be reported as successfully imported active transports. Evidence is recorded in `UPSTREAM_FORMAT_NOTES.md`.

## Step 11 — Mihomo Hysteria2 QUIC option schema precision (Steps 241–270, 2026-12-20)

**Status:** implementation, regression coverage, formatting, focused tests, workspace tests and warning-denied Clippy verified by the maintainer. The audit is pinned to Mihomo v1.19.34 and its exact metacubex/quic-go dependency revision. It corrects importer assumptions about QUIC receive-window defaults and validates the remaining signed-integer Hysteria2 client controls without activating a QUIC connection.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 241 | Hysteria2 option inventory | Compare all advanced Hysteria2 outbound fields with the tagged Hysteria2Option struct. |
| 242 | Congestion window type | Validate cwnd as the source Go int representation. |
| 243 | Congestion window preservation | Preserve zero/default and signed source values without inventing a positivity rule. |
| 244 | UDP MTU type | Validate udp-mtu as a source Go int. |
| 245 | UDP MTU default | Preserve zero, which selects Mihomo's QUIC datagram MTU default. |
| 246 | Handshake timeout type | Validate handshake-timeout as a source Go int. |
| 247 | Handshake timeout range | Follow the source integer width rather than imposing an unsupported uint32 limit. |
| 248 | Signed scalar preservation | Retain the original numeric values for all three fields. |
| 249 | Receive-window source types | Validate all four QUIC receive-window fields as unsigned 64-bit values. |
| 250 | Initial stream window zero | Accept zero; quic-go replaces it with its default. |
| 251 | Maximum stream window zero | Accept zero; quic-go replaces it with its default. |
| 252 | Initial connection window zero | Accept zero; quic-go replaces it with its default. |
| 253 | Maximum connection window zero | Accept zero; quic-go replaces it with its default. |
| 254 | Independent defaults | Do not assume one zero window inherits another field's value. |
| 255 | Stream window relationship | Do not reject initial values greater than maximum values when the tagged source does not perform that comparison. |
| 256 | Connection window relationship | Do not reject initial values greater than maximum values when the tagged source does not perform that comparison. |
| 257 | Maximum stream window handling | Preserve the source value; quic-go clamps values above its QUIC-varint maximum. |
| 258 | Maximum connection window handling | Preserve the source value; quic-go clamps values above its QUIC-varint maximum. |
| 259 | Initial stream window upper range | Retain valid uint64 source values without an invented importer cap. |
| 260 | Initial connection window upper range | Retain valid uint64 source values without an invented importer cap. |
| 261 | Fractional cwnd rejection | Reject non-integer numeric values. |
| 262 | String udp-mtu rejection | Reject string values for integer fields. |
| 263 | Fractional timeout rejection | Reject non-integer timeout values. |
| 264 | Signed integer overflow | Reject values outside the source Go int/Rust i64 range. |
| 265 | Negative signed timeout preservation | Preserve signed integer values accepted by the source struct; do not claim runtime usefulness. |
| 266 | Negative cwnd preservation | Preserve source-typed signed values without claiming congestion-controller validity. |
| 267 | Negative UDP MTU preservation | Preserve source-typed signed values without claiming QUIC runtime validity. |
| 268 | Full Hysteria2 object preservation | Keep the source-native options intact in the normalized option entries. |
| 269 | Existing TLS/REALITY regressions | Ensure the focused change does not weaken certificate, ECH, obfuscation, realm, or port-hop validation. |
| 270 | Cross-field regressions | Cover defaults, signed scalar types, window relationships, and preservation together. |

The quic-go source independently substitutes defaults for each zero receive-window field and clamps only the maximum receive-window fields to its QUIC-varint maximum. Its config validation does not compare initial and maximum receive-window values. The importer therefore validates source integer types and preserves the supplied values rather than imposing a stricter relationship. Signed Hysteria2 controls are type-checked against the source Go int representation; negative values are retained as source data, not endorsed as valid runtime tuning. Evidence is recorded in UPSTREAM_FORMAT_NOTES.md.

## Step 12 — Mihomo TUIC authentication and QUIC option schema (Steps 271–300, 2026-12-20)

**Status:** implementation, regression coverage, formatting, focused tests, workspace tests and warning-denied Clippy verified by the maintainer. The audit is pinned to Mihomo v1.19.34 `adapter/outbound/tuic.go` and its tagged configuration example. It aligns TUIC v4/v5 credential ownership, validates optional client fields by their source Go types, and accepts documented zero values that select upstream defaults.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 271 | TUIC option inventory | Compare the importer against the tagged TuicOption struct. |
| 272 | TUIC v4 token ownership | Accept a non-empty token without UUID/password. |
| 273 | TUIC v4 conflict rejection | Reject token combined with either v5 credential. |
| 274 | TUIC v5 credential ownership | Require non-empty UUID and password when token is absent. |
| 275 | Server IP override | Validate ip as a string and preserve it. |
| 276 | ALPN list | Validate ALPN as a string sequence. |
| 277 | TLS identity strings | Validate SNI, fingerprint and name-cert-verify types. |
| 278 | Client certificate pair | Reuse the shared certificate/private-key pair validator. |
| 279 | ECH options | Reuse the shared ECH options validator. |
| 280 | TLS boolean options | Validate disable-sni and skip-cert-verify booleans. |
| 281 | QUIC behavior booleans | Validate reduce-rtt, fast-open and disable-mtu-discovery. |
| 282 | UDP-over-stream boolean | Validate the private extension as boolean. |
| 283 | Heartbeat integer | Validate heartbeat-interval using the source Go int representation. |
| 284 | Heartbeat zero default | Accept zero and non-positive values; upstream substitutes its default for values <= 0. |
| 285 | Request timeout integer | Validate request-timeout using the source Go int representation. |
| 286 | Request timeout zero default | Accept zero; upstream substitutes its default. |
| 287 | UDP packet-size integer | Validate max-udp-relay-packet-size as source Go int. |
| 288 | UDP packet-size zero default | Accept zero; upstream substitutes its default. |
| 289 | Open-stream integer | Validate max-open-streams as source Go int. |
| 290 | Open-stream zero default | Accept zero; upstream substitutes its default. |
| 291 | Congestion window integer | Validate cwnd as source Go int and preserve zero default. |
| 292 | Receive-window integers | Validate recv-window and recv-window-conn as source Go int. |
| 293 | Receive-window zero defaults | Accept zero and preserve the source value; upstream applies protocol-specific defaults. |
| 294 | Datagram frame size | Validate max-datagram-frame-size as source Go int and preserve zero default. |
| 295 | UDP-over-stream version | Accept source values 0, 1 and 2; reject unsupported versions. |
| 296 | Relay mode enum | Retain native/quic validation. |
| 297 | Congestion enum | Retain cubic/new_reno/bbr validation. |
| 298 | BBR profile enum | Retain standard/conservative/aggressive validation. |
| 299 | Full source option preservation | Keep the typed TUIC source options available without activating a QUIC client. |
| 300 | Cross-field regressions | Cover auth modes, zero defaults, scalar types, TLS fields and UDP-over-stream version boundaries. |

The tagged constructor applies defaults for zero request timeout, heartbeat, UDP packet size, maximum streams, congestion window and datagram frame size. It also derives receive-window defaults when the source values are zero. UDP-over-stream version zero selects the legacy version; only the current and legacy versions are accepted. These are source-schema and normalization observations, not live QUIC behavior. Evidence is recorded in UPSTREAM_FORMAT_NOTES.md.


**Maintainer verification:** the maintainer confirmed the focused TUIC regression, Mihomo importer tests, full workspace all-target/all-feature tests, formatting and warning-denied Clippy passed. The follow-up correction removed an erroneous string-only ALPN type check while retaining the upstream string-sequence validator. Steps 271–300 are verified; source options remain archival and no TUIC/QUIC client is instantiated.


| 2026-12-20 | Steps 301–330 | Re-audit Mihomo Snell against the pinned v1.19.34 API: restore default v1, reject post-v1.19.34 userkey/password aliases, enforce v6 PSK byte bounds, and validate mode-specific obfuscation fields and active generation gates | 3c593bf3, 4b90339f, 1c83d6ad, 22319dd1, 9d89994f, e59d4914, cb404ad7, bd3f2c0d, f6e41b80, ab1096d0 | Maintainer confirmed focused Snell regression, Mihomo tests, formatting, full workspace tests and warning-denied Clippy passed. Verified. |


## Step 13 — sing-box v1.14.11 OpenVPN client endpoint schema (Steps 331–360, 2026-12-20)

**Status:** implementation, synthetic regression coverage, formatting, focused tests, workspace tests and warning-denied Clippy verified by the maintainer. The endpoint remains profile data and is never flattened into a ProxyNode or activated.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 331 | Endpoint classification | Apply nested validation only to the `openvpn-client` endpoint type; preserve other endpoint types under the generic envelope. |
| 332 | Version boundary | Pin to sing-box v1.14.11 and reject v1.15-only `on_demand`. |
| 333 | Root allowlist | Reject unknown OpenVPN client endpoint keys rather than silently accepting later-version fields. |
| 334 | Tag | Require optional endpoint tag to be a string. |
| 335 | Mode | Validate `tls` and `static_key`; omitted mode defaults to TLS. |
| 336 | Remote selection | Require either `server` or `servers`. |
| 337 | Remote exclusivity | Reject simultaneous top-level `server` and `servers`. |
| 338 | Single remote host | Validate a non-empty, whitespace/control-free server host. |
| 339 | Single remote port | Require a nonzero uint16 `server_port` when `server` is used. |
| 340 | Remote list | Require a non-empty `servers` array when no single server is supplied. |
| 341 | Remote record | Strictly validate each remote object and its required host/port. |
| 342 | Remote network | Validate optional per-remote UDP/TCP family enum. |
| 343 | Default network | Validate top-level UDP/TCP family enum. |
| 344 | Remote randomization | Validate `remote_random` as a boolean. |
| 345 | Tunnel prefixes | Validate listable IPv4/IPv6 CIDR prefixes in `address` and `routes`. |
| 346 | IPv4 peer | Validate `peer_address` as an IPv4 literal. |
| 347 | IPv6 peer | Validate `peer_address_ipv6` as an IPv6 literal. |
| 348 | Topology | Validate `net30`, `p2p`, and `subnet`. |
| 349 | Authentication strings | Type-check username/password/static challenge and related string fields. |
| 350 | Authentication retry | Validate `none`, `nointeract`, and `interact`. |
| 351 | Static challenge | Validate challenge echo as a boolean. |
| 352 | Static key material | Validate listable inline key strings and key path types. |
| 353 | Key direction | Validate `server`/`client` key direction. |
| 354 | TLS mode ownership | Require a TLS object in TLS mode. |
| 355 | TLS-mode conflicts | Reject active static-key, key-direction, and legacy cipher fields in TLS mode. |
| 356 | Static-key mode ownership | Reject TLS, username/password auth, pull options, TLS timing/renegotiation and TLS data-cipher fields in static-key mode. |
| 357 | Static-key tunnel | Require static-key material and address prefixes with matching peer addresses for configured IP families. |
| 358 | TLS control-wrap | Validate nested control-wrap keys, type, key/path and direction; direction is valid only for `tls_auth`. |
| 359 | Shared endpoint settings | Validate TLS option enums/material types, data-channel scalar types, durations, UDP NAT enums/limits, UDP timeout, and common dialer fields. |
| 360 | Preservation and regression | Preserve the complete endpoint object; cover valid TLS/static-key profiles and malformed cross-field/version cases without runtime activation. |

Source evidence is pinned to `option/openvpn.go` and `protocol/openvpn/client.go` at sing-box v1.14.11. The common `inet4_bind_address` and `inet6_bind_address` wrapper semantics remain preservation-only; this batch does not claim complete endpoint semantic parity. Implementation commits: `a654e2a0`, `bee6fa5d`, `d70d8db7`, `9559260c`, `75c83e6a`, `653bf5cd`, `190c06fd`, `9da74b8d`, `d58c6bd1`. Regression commits: `7d349f61`, `0b658685`, `88157088`, `6a2478bd`, `dccd0e18`, `9af04f3f`. Documentation commits: `c3a5e3d2`, `8ddbf934`, `08f25635`.


**Maintainer verification:** the maintainer confirmed the focused OpenVPN client endpoint regression, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 331–360 are verified. The endpoint remains archived profile data; it is not flattened or activated.


## Step 14 — sing-box v1.14.11 WireGuard endpoint schema (Steps 361–390, 2026-12-20)

**Status:** implementation, synthetic regression coverage, formatting, focused tests, workspace tests and warning-denied Clippy verified by the maintainer. Endpoint data is archived and is never activated.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 361 | Endpoint classification | Apply nested validation only to the wireguard endpoint type. |
| 362 | Version boundary | Pin to sing-box v1.14.11 and reject later gso and on_demand fields. |
| 363 | Root allowlist | Reject unknown endpoint keys while accepting tagged WireGuard and shared dialer fields. |
| 364 | Tag and system mode | Validate optional tag and system-interface flag types. |
| 365 | Interface name | Validate the optional custom interface name as a string. |
| 366 | MTU | Validate MTU as uint32 and preserve zero as the source default. |
| 367 | Local addresses | Require non-empty listable IPv4/IPv6 interface prefixes. |
| 368 | Private key encoding | Require standard Base64 key material decoding to 32 bytes. |
| 369 | Listen port | Validate the optional listener port as uint16. |
| 370 | Peer collection | Validate the optional peer collection as an array of peer records. |
| 371 | Peer endpoint host | Validate optional peer address strings without interpreting DNS resolution. |
| 372 | Peer endpoint port | Validate peer port as uint16. |
| 373 | Peer public key | Require standard Base64 public-key material decoding to 32 bytes. |
| 374 | Peer pre-shared key | Validate optional pre-shared key encoding and decoded length. |
| 375 | Allowed IP ownership | Require non-empty listable prefixes for every configured peer. |
| 376 | Keepalive interval | Validate persistent keepalive as uint16. |
| 377 | Reserved bytes | Accept an empty value or exactly three uint8 values. |
| 378 | UDP timeout | Validate the source duration representation. |
| 379 | UDP mapping | Validate endpoint-independent/address-dependent/address-and-port-dependent enum. |
| 380 | UDP filtering | Validate the corresponding filtering enum. |
| 381 | NAT maximum | Validate udp_nat_max as uint32. |
| 382 | Worker count | Validate the source Go-int representation and preserve zero defaults. |
| 383 | Shared dialer fields | Reuse the existing typed DialerOptions validator. |
| 384 | Detour/listen conflict | Reject non-empty detour with a nonzero listen_port. |
| 385 | Key type failures | Reject malformed Base64 and wrong decoded key lengths. |
| 386 | Prefix failures | Reject malformed local and peer allowed-IP prefixes. |
| 387 | Numeric boundaries | Cover MTU, ports, NAT maximum, keepalive, and worker integer boundaries. |
| 388 | Version and enum failures | Cover unsupported later-version fields and invalid UDP NAT values. |
| 389 | Source preservation | Retain the complete original WireGuard endpoint object. |
| 390 | Cross-field regressions | Cover valid full/minimal endpoints, malformed peers, and detour/listen conflicts without runtime activation. |

Upstream evidence is pinned to option/wireguard.go, protocol/wireguard/endpoint.go, and transport/wireguard/endpoint.go at sing-box v1.14.11. The importer validates source structure and key encodings only; it does not instantiate WireGuard or alter host networking. Custom dialer address-wrapper semantics remain preservation-only.

Implementation commits: d1b9d9a6, 1f7fb225, 36b9f2a5. Regression test commit: 685055af.


## Step 15 — sing-box v1.14.11 Tailscale endpoint schema (Steps 391–420, 2026-12-20)

**Status:** implementation, synthetic regression coverage, formatting, focused tests, workspace tests and warning-denied Clippy verified by the maintainer. Endpoint data is archived and is never activated.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 391 | Endpoint classification | Apply the validator only to the tailscale endpoint type. |
| 392 | Version boundary | Pin the option model to sing-box v1.14.11. |
| 393 | Root allowlist | Validate Tailscale fields and embedded shared DialerOptions; reject unknown keys. |
| 394 | State directory | Validate state_directory as a string. |
| 395 | Authentication and control | Validate auth_key and control_url as strings without authenticating or contacting a control server. |
| 396 | Ephemeral mode | Validate ephemeral as boolean. |
| 397 | Hostname | Validate hostname as a string. |
| 398 | Route acceptance | Validate accept_routes and exit_node_allow_lan_access booleans. |
| 399 | Exit node | Validate exit_node string and preserve its value. |
| 400 | Advertised routes | Require an array of valid IPv4/IPv6 prefixes. |
| 401 | Default-route safety | Reject advertised 0.0.0.0/0 and ::/0 prefixes per upstream constructor. |
| 402 | Exit-node advertisement | Validate advertise_exit_node boolean. |
| 403 | Exit-node conflict | Reject advertise_exit_node together with a non-empty exit_node. |
| 404 | Advertise tags | Accept listable string tags and reject non-string entries. |
| 405 | Listener port | Validate listen_port as uint16. |
| 406 | DERP relay port | Validate nullable relay_server_port as uint16. |
| 407 | DERP static endpoints | Validate relay_server_static_endpoints as socket-address array. |
| 408 | System interface | Validate system_interface boolean. |
| 409 | System interface name | Validate system_interface_name string. |
| 410 | System interface MTU | Validate system_interface_mtu as uint32. |
| 411 | UDP timeout | Validate UDPTimeoutCompat unsigned-32-bit seconds and duration-string forms. |
| 412 | SSH server union | Accept the upstream boolean or object representation. |
| 413 | SSH server enabled | Validate enabled boolean. |
| 414 | SSH server PTY | Validate disable_pty boolean. |
| 415 | SSH server SFTP | Validate disable_sftp boolean. |
| 416 | SSH server forwarding | Validate disable_forwarding boolean. |
| 417 | SSH nested strictness | Reject unknown SSH-server object keys. |
| 418 | Taildrop directory | Validate taildrop_directory string. |
| 419 | Regression fixtures | Cover full/minimal valid endpoint forms and malformed types, prefixes, ports, enums, and conflicts. |
| 420 | Preservation boundary | Archive the complete endpoint without starting Tailscale or changing host networking. |

Upstream evidence is pinned to option/tailscale.go, protocol/tailscale/endpoint.go and option/inbound.go at v1.14.11. This work does not authenticate, launch Tailscale, create interfaces, advertise routes, enable SSH, or create Taildrop state.


**Maintainer verification:** the maintainer confirmed the focused Tailscale endpoint regression, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 391–420 are verified; no Tailscale daemon, interface, route advertisement, SSH server or Taildrop state is activated.

## Step 16 — sing-box v1.14.11 OpenConnect client endpoint schema (Steps 421–450, 2026-12-20)

**Status:** implementation, synthetic regression coverage, formatting, focused tests, workspace tests and warning-denied Clippy verified by the maintainer. Endpoint data is archived and is never activated.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 421 | Endpoint classification | Apply nested validation only to the OpenConnect endpoint type. |
| 422 | Version boundary | Pin to the v1.14.11 option model; reject later on_demand. |
| 423 | Root allowlist | Validate the endpoint and embedded DialerOptions fields; reject unknown keys. |
| 424 | Required server | Require a non-empty server URL. |
| 425 | Server URL semantics | Add HTTPS when scheme is omitted; reject invalid URLs, user information, query and fragment. |
| 426 | Flavor enum | Validate anyconnect, gp, fortinet, f5, pulse and nc. |
| 427 | Authentication strings | Type-check username, password, auth_group and cookie without exposing or authenticating credentials. |
| 428 | Token object | Strictly validate token keys and optional field types. |
| 429 | Token mode | Require totp, hotp, stoken or oidc when token is configured. |
| 430 | Token secret ownership | Require exactly one of secret or secret_path. |
| 431 | Token counter | Validate counter as uint64. |
| 432 | Mobile identity | Require all three mobile identity string fields together. |
| 433 | CSD and HIP | Validate strict wrapper-path objects. |
| 434 | TNCC options | Validate wrapper/device/user-agent strings and machine-identification boolean. |
| 435 | TNCC certificates | Validate certificate record object shapes and inline/path field types. |
| 436 | Fortinet host check | Validate strict hostcheck/check_virtual_desktop string fields. |
| 437 | Authentication form entries | Validate array records and their string/boolean field types. |
| 438 | Form matching | Require submission_key or the form_id/name pair. |
| 439 | Form promotion | Reject promote combined with value, including an empty value. |
| 440 | Endpoint booleans | Validate system, no_udp, compression, IPv6, HTTP/XML, external/password auth, keepalive, PFS and insecure-crypto flags. |
| 441 | DTLS local port | Validate dtls_local_port as uint16. |
| 442 | Compression mode | Validate stateless/all and reject compression_disabled with all. |
| 443 | MTU bounds | Validate mtu and base_mtu as uint32 source fields with the documented 65535 maximum. |
| 444 | Queue and NAT bounds | Validate queue_length and udp_nat_max as uint32. |
| 445 | Duration fields | Validate UDP timeout, DPD, reconnect and TNCC intervals; reject documented negative intervals. |
| 446 | TLS envelope | Strictly validate OpenConnect TLS field names and scalar/listable types. |
| 447 | TLS trust material | Validate CA inline/path exclusivity and preserve peer-fingerprint strings without claiming fingerprint verification. |
| 448 | Client/MCA credentials | Require client certificate/key and MCA certificate/key pairs; validate inline/path exclusivity. |
| 449 | Shared transport conflicts | Validate UDP NAT enums and reject TCP keepalive activation with disable_tcp_keep_alive. |
| 450 | Preservation and regression | Archive complete endpoint; cover full/minimal valid profiles and malformed nested, range, URL, version and conflict cases without runtime activation. |

Upstream evidence is pinned to the v1.14.11 OpenConnect option model and endpoint constructor, plus the OpenConnect endpoint documentation. PEM contents, fingerprint correctness, token secret validity, server reachability, wrapper execution, VPN negotiation, and runtime tunnel behavior are intentionally outside this import-time validation boundary.


**Maintainer verification:** the maintainer confirmed the focused OpenConnect endpoint regression, structured importer tests, formatting, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 421–450 are verified. The endpoint remains archived; no VPN session, tunnel, wrapper, or host-network change is activated.


## Step 17 — sing-box v1.14.11 OpenVPN server endpoint schema (Steps 451–480, 2026-12-20)

**Status:** upstream audit, implementation, synthetic regression coverage, documentation, and local maintainer verification passed. Endpoint data is profile-only and must never be activated.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 451 | Endpoint classification | Apply nested validation only to `openvpn-server`. |
| 452 | Version boundary | Pin to the v1.14.11 server option model. |
| 453 | Root allowlist | Validate server-specific, shared listener and common OpenVPN fields; reject unknown keys. |
| 454 | Listen options | Validate listener address, port, interface, socket and namespace field types. |
| 455 | Shared interface options | Validate system/name and UDP NAT/timeout fields. |
| 456 | MTU | Validate uint32 source type and preserve zero default. |
| 457 | Mode | Validate TLS/static_key and source default. |
| 458 | Network | Validate TCP/UDP and default UDP. |
| 459 | Address pools | Require a non-empty list of valid IPv4/IPv6 prefixes. |
| 460 | Address-family cardinality | Reject more than one IPv4 or more than one IPv6 pool. |
| 461 | Topology | Validate subnet/p2p/net30 and mode-specific default. |
| 462 | TLS/static-key ownership | Enforce mode-specific field conflicts and requirements. |
| 463 | Static-key material | Require exactly one inline/path source and validate source types. |
| 464 | Key direction | Validate server/client direction. |
| 465 | Static-key remote | Require remote and nonzero remote_port for UDP; reject them for TCP. |
| 466 | Static-key peer addresses | Validate family-specific peer addresses and local-address pairing. |
| 467 | Client users | Validate user records, required username/password strings and duplicate identities. |
| 468 | TLS certificate/key | Require server certificate and private key, each inline or path. |
| 469 | Client certificate policy | Validate require/optional/none and required CA/fingerprint material. |
| 470 | TLS certificate constraints | Validate names, fingerprints, KU/EKU, TLS role, profile, version and cipher/group types/enums. |
| 471 | TLS control wrap | Validate strict object, key source, wrap enum, direction and force-cookie constraints. |
| 472 | Data-channel ciphers | Validate TLS data_ciphers/fallback versus static-key cipher ownership. |
| 473 | MSS controls | Validate MSS fix uint32, disabled flag and mode dependency. |
| 474 | Replay window | Validate uint32 replay size and duration representation. |
| 475 | Keepalive timing | Validate ping interval/restart duration values. |
| 476 | TLS renegotiation | Validate interval/disabled/byte/packet and handshake-window fields and static-key exclusions. |
| 477 | Push envelope | Validate strict push object and all scalar/listable field types. |
| 478 | Push routes and DNS | Validate IP prefixes, IP addresses, search domains and DHCP option strings. |
| 479 | Push DNS servers | Validate address/IP:port forms, resolve domains, DNSSEC/transport enums and SNI. |
| 480 | Preservation and regression | Archive complete endpoint; cover TLS/static-key valid forms, mode conflicts, nested failures and numeric boundaries without runtime activation. |

Upstream evidence is pinned to option/openvpn.go, protocol/openvpn/server.go and protocol/openvpn/endpoint.go at v1.14.11, plus the OpenVPN Server endpoint documentation. The constructor creates a listener, tunnel device and OpenVPN server only at runtime; none of those operations are performed by the importer.


**Maintainer verification:** the maintainer confirmed formatting, the focused OpenVPN server endpoint regression, structured importer tests, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 451–480 are verified.


Implementation commits: `db804b64`, `bcbc6fcc`, `4eea6fa0`, `459c2491`, `3b916a41`, `10550ae1`. Regression commits: `c44c180f`, `826d8a9b`, `5d04c304`. Documentation commits: `d9c352a0`, `ab886b21`, `ace043d2`, `725eaf73`, `907f06fe`.


## Step 18 — sing-box v1.14.11 Cloudflare Origin CA certificate provider (Steps 481–510, 2026-12-20)

**Status:** upstream audit, implementation, synthetic regression coverage, documentation, formatting, focused regression, structured importer tests, full workspace tests and warning-denied Clippy verified by the maintainer. Provider data remains profile-only; no credential lookup, HTTP request, key generation, certificate issuance, storage, or renewal is allowed.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 481 | Provider classification | Validate top-level `certificate_providers` records without treating them as outbounds. |
| 482 | Version boundary | Pin the option model and provider registry to sing-box v1.14.11. |
| 483 | Provider discriminator | Recognize the registered ACME, Tailscale and Cloudflare Origin CA provider types. |
| 484 | Common tag | Validate optional provider tag type. |
| 485 | Cloudflare allowlist | Reject unknown Cloudflare Origin CA option keys. |
| 486 | Domain ownership | Require the provider's listable domain field. |
| 487 | Domain list shape | Accept a string or string array and reject non-string members. |
| 488 | Empty domain | Reject an empty domain list and empty hostname values. |
| 489 | Hostname normalization | Mirror case/whitespace/trailing-dot normalization for validation. |
| 490 | IP hostnames | Reject IPv4 and IPv6 literal domain entries. |
| 491 | Wildcard placement | Permit only one leading `*.` wildcard. |
| 492 | Wildcard suffix | Require a multi-label wildcard suffix. |
| 493 | Data directory | Validate optional data_directory as a string. |
| 494 | API token | Validate optional API token source and whitespace-only absence. |
| 495 | Origin CA key | Validate optional Origin CA key source and whitespace-only absence. |
| 496 | Credential exclusivity | Require exactly one non-empty API token or Origin CA key. |
| 497 | Request type | Validate origin-rsa/origin-ecc and upstream default behavior. |
| 498 | Requested validity | Validate the uint16 validity enum including zero/default. |
| 499 | HTTP-client reference | Accept a non-empty shared HTTP-client tag. |
| 500 | Inline HTTP client | Validate strict inline object keys and scalar types. |
| 501 | HTTP engine | Validate go/apple engine selection. |
| 502 | HTTP version | Validate 0–3 and default HTTP/2 semantics. |
| 503 | HTTP headers | Validate object shape and listable string values. |
| 504 | HTTP/2 fields | Validate duration and receive-window representations. |
| 505 | QUIC fields | Validate initial packet size and path-MTU toggle. |
| 506 | Version ownership | Reject HTTP/2/QUIC fields that conflict with selected version. |
| 507 | Apple engine restrictions | Reject version/fallback and HTTP2/QUIC options unsupported by Apple. |
| 508 | Dial options | Reuse shared sing-box dial field validation. |
| 509 | TLS options | Validate nested TLS envelope and typed fields without performing TLS. |
| 510 | Preservation and regression | Archive complete provider data and cover valid, malformed, conflict and version-specific cases. |

Upstream evidence is pinned to `option/origin_ca.go`, `service/origin_ca/service.go`, `option/certificate_provider.go`, `option/http.go`, `option/outbound.go`, `option/tls.go`, and the Cloudflare Origin CA / HTTP Client documentation at v1.14.11. Provider lifecycle and external side effects are not executed.

**Maintainer verification:** the maintainer confirmed formatting, the focused Cloudflare Origin CA provider regression, structured importer tests, full workspace all-target/all-feature tests and warning-denied Clippy passed. Steps 481–510 are verified.


## Step 19 — sing-box v1.14.11 ACME and Tailscale certificate providers (Steps 511–540, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending. Completes strict schema validation for all three certificate-provider types registered in sing-box v1.14.11, together with the previously audited Cloudflare Origin CA provider. Runtime provider actions remain excluded.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 511 | Provider registry | Confirm ACME, Tailscale and Cloudflare Origin CA are the v1.14.11 registered provider types. |
| 512 | ACME envelope | Strict top-level keys, discriminator and optional tag. |
| 513 | ACME domains | Required non-empty string or string-array domain list. |
| 514 | Domain element types | Reject non-string, empty, whitespace/control-bearing entries. |
| 515 | Storage and account strings | Validate data directory, server name, email, CA provider, account key and profile types. |
| 516 | Challenge toggles | Validate HTTP and TLS-ALPN challenge booleans. |
| 517 | Alternate ports | Enforce uint16 bounds. |
| 518 | External account | Strict key_id/mac_key object and scalar types. |
| 519 | ACME key type | Validate ed25519, p256, p384, rsa2048 and rsa4096. |
| 520 | DNS-01 common fields | Validate TTL, propagation delay/timeout, resolver list and override domain. |
| 521 | DNS-01 discriminator | Require a supported provider: alidns, cloudflare or acmedns. |
| 522 | AliDNS fields | Validate access key, secret, region and optional security token. |
| 523 | Cloudflare DNS fields | Validate API and optional zone token. |
| 524 | ACME-DNS fields | Validate username, password, subdomain and server URL. |
| 525 | DNS-01 unknown keys | Reject fields belonging to another provider or unknown variants. |
| 526 | HTTP client | Reuse shared/inline HTTP client schema validation. |
| 527 | HTTP version ownership | Enforce HTTP/2 versus QUIC field ownership and engine restrictions. |
| 528 | TLS and dial options | Validate nested TLS/dial option types without initiating connections. |
| 529 | Tailscale envelope | Strict type/tag/endpoint fields. |
| 530 | Tailscale dependency | Require a non-empty endpoint reference string. |
| 531 | Cloudflare cross-check | Keep Cloudflare Origin CA validator and profile archival intact. |
| 532 | Provider registry completeness | Reject unknown certificate-provider discriminators. |
| 533 | Profile-only handling | Keep providers outside standalone outbound/node conversion. |
| 534 | Secret-safe diagnostics | Ensure errors do not echo credential values. |
| 535 | ACME valid fixture | Cover DNS-01 Cloudflare, EAB, key type and HTTP-client QUIC fields. |
| 536 | ACME invalid fixtures | Cover domain, enum, port, nested type and provider conflicts. |
| 537 | Tailscale valid fixture | Cover endpoint dependency and exact preservation. |
| 538 | Tailscale invalid fixtures | Cover missing/empty endpoint and unknown keys. |
| 539 | Combined provider profile | Preserve all registered provider records and their order. |
| 540 | Regression and documentation | Cover positive/negative provider schemas and record upstream evidence. |

The ACME implementation intentionally validates structure rather than remote API credentials or CA-specific issuance requirements. It does not create listeners, perform challenges, issue certificates, write private keys, or renew certificates. Tailscale endpoint references are not resolved during import.


## Step 20 — sing-box v1.14.11 shared HTTP-client registry and schema (Steps 541–570, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 541 | HTTP client registry | Validate the top-level `http_clients` array. |
| 542 | HTTP client envelope | Require an object and a non-empty tag. |
| 543 | Tag uniqueness | Reject duplicate shared HTTP-client tags. |
| 544 | Provider references | Preserve string references and reject empty references. |
| 545 | Inline HTTP client | Validate strict object keys and source field types. |
| 546 | Engine enum | Validate Go and Apple engines. |
| 547 | Version default | Treat omitted/zero HTTP version as HTTP/2. |
| 548 | HTTP/1 | Reject HTTP/2 and QUIC-only fields under version 1. |
| 549 | HTTP/2 | Validate idle/keepalive durations and receive windows. |
| 550 | HTTP/2 concurrency | Validate signed integer max-concurrent-streams. |
| 551 | HTTP/3 | Validate QUIC-specific initial packet size and MTU toggle. |
| 552 | HTTP/3 inherited fields | Preserve HTTP/2 options inherited by the QUIC option struct. |
| 553 | Version conflicts | Reject QUIC-only fields for version 2 and reject unknown versions. |
| 554 | Apple engine | Reject explicitly selected HTTP version and version fallback control. |
| 555 | Apple HTTP fields | Reject HTTP2 and QUIC-specific fields. |
| 556 | HTTP headers | Validate object keys and listable string values. |
| 557 | TLS reuse | Reuse the full sing-box outbound TLS validator. |
| 558 | Apple TLS | Enforce the documented Apple TLS subset. |
| 559 | Dial options | Reuse common DialerOptions validation, including domain resolver and strategy. |
| 560 | Bind addresses | Validate bind-address wrapper types without claiming host/runtime availability. |
| 561 | HTTP client refs | Support shared tag strings and inline objects in provider references. |
| 562 | ACME integration | Exercise shared/inline HTTP client semantics through ACME provider options. |
| 563 | Cloudflare integration | Exercise the shared helper through Origin CA provider options. |
| 564 | Tag collision | Reject duplicate provider tags according to upstream defaults. |
| 565 | Profile preservation | Archive complete HTTP-client definitions and provider references. |
| 566 | Version-3 fixture | Cover inherited HTTP2 fields together with QUIC-only fields. |
| 567 | Version-1 fixture | Cover strict HTTP/1 field ownership. |
| 568 | Apple fixture | Cover accepted subset and rejected options. |
| 569 | Invalid fixtures | Cover malformed headers, TLS, dial fields and duplicate tags. |
| 570 | Regression and docs | Record exact v1.14.11 schema behavior and tests. |

This schema work does not construct HTTP transports, resolve shared tags, perform network requests, or validate remote endpoints.


## Step 21 — sing-box v1.14.11 root certificate, logging, NTP and namespace sections (Steps 571–600, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 571 | Root certificate | Validate strict certificate object keys. |
| 572 | Certificate store | Validate system/mozilla/chrome/none enum and default. |
| 573 | Inline certificates | Validate listable string/PEM-line values. |
| 574 | Certificate paths | Validate listable certificate_path values. |
| 575 | Certificate directories | Validate listable certificate_directory_path values. |
| 576 | Log envelope | Validate strict log object. |
| 577 | Log disabled | Validate disabled boolean. |
| 578 | Log level | Validate upstream level enum. |
| 579 | Log output | Validate output path/string type. |
| 580 | Log timestamp | Validate timestamp boolean. |
| 581 | NTP envelope | Validate strict NTP object. |
| 582 | NTP server | Require a valid non-empty server address string. |
| 583 | NTP port | Enforce uint16 server_port. |
| 584 | NTP enablement | Validate enabled and write_to_system booleans. |
| 585 | NTP interval | Validate Go duration string. |
| 586 | NTP dial options | Reuse shared DialerOptions schema. |
| 587 | Namespace registry | Validate network_namespaces array and resource bounds. |
| 588 | Namespace discriminator | Support omitted/default and explicit default/unshare types. |
| 589 | Namespace tag | Require non-empty tag. |
| 590 | Namespace uniqueness | Reject duplicate tags. |
| 591 | Existing namespace | Require path for default namespace. |
| 592 | Unshare namespace | Accept optional pid_file only. |
| 593 | Namespace strictness | Reject cross-variant and unknown fields. |
| 594 | Profile preservation | Preserve complete root-section values. |
| 595 | Invalid store fixture | Cover unknown certificate store. |
| 596 | Invalid log fixture | Cover level and scalar type failures. |
| 597 | Invalid NTP fixture | Cover server, port and duration failures. |
| 598 | Invalid namespace fixture | Cover missing path, invalid type and duplicate tag. |
| 599 | Side-effect boundary | Ensure import remains profile archival only. |
| 600 | Regression and documentation | Record upstream schema evidence and tests. |

No certificate store is loaded, NTP service is started, namespace is opened/created, or PID file is written during import.


## Step 22 — sing-box v1.14.11 service registry envelope (Steps 601–630, 2026-12-20)

**Status:** service registry identity plus a bounded first slice of API, Resolved and SSM API options implemented; broader nested service schemas remain open. Local maintainer verification pending. The initial local workspace failures exposed fixtures that violated the already-audited schemas; those fixtures were corrected rather than weakening validation.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 601 | Service array | Validate top-level services array. |
| 602 | Resource bounds | Apply the shared maximum-entry limit. |
| 603 | Service object | Require each service entry to be an object. |
| 604 | Service discriminator | Require a non-empty registered type. |
| 605 | Optional tag | Validate tag string type. |
| 606 | Strict envelope | Reject unknown top-level service envelope keys. |
| 607 | API service | Recognize API registration. |
| 608 | Resolved service | Recognize resolved registration. |
| 609 | SSM API service | Recognize Shadowsocks Manager API registration. |
| 610 | Hysteria Realm | Recognize QUIC build-tag registration. |
| 611 | DERP | Recognize Tailscale build-tag registration/stub. |
| 612 | OOM killer | Recognize default OOM-killer service registration. |
| 613 | USB/IP server | Recognize supported USB/IP build-tag registration. |
| 614 | USB/IP client | Recognize supported USB/IP build-tag registration. |
| 615 | Removed CCM | Reject removed CCM service type. |
| 616 | Removed OCM | Reject removed OCM service type. |
| 617 | Unknown service | Reject unknown service types. |
| 618 | Build variants | Do not claim optional service runtime availability. |
| 619 | Option payload | Preserve nested service option fields without flattening. |
| 620 | Profile archival | Keep services as profile-level data. |
| 621 | API fixture | Cover API service envelope. |
| 622 | Resolved fixture | Cover resolved service envelope. |
| 623 | SSM fixture | Cover typed server map archival. |
| 624 | Optional fixtures | Cover QUIC/DERP/USBIP/OOM registry names. |
| 625 | Removed fixtures | Cover CCM and OCM rejection. |
| 626 | Unknown fixture | Cover unknown discriminator rejection. |
| 627 | Malformed array | Cover wrong root shape and non-object entries. |
| 628 | Malformed tag | Cover non-string tag. |
| 629 | Unknown envelope key | Cover strict service wrapper. |
| 630 | Regression and docs | Document that service-specific nested schemas remain pending. |

No service is started and no listener, namespace, system service or external device is activated.


## Step 23 — sing-box v1.14.11 experimental root schemas (Steps 631–660, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 631 | Experimental envelope | Validate strict experimental object. |
| 632 | Section registry | Allow cache_file, clash_api, v2ray_api and debug. |
| 633 | Cache file | Validate strict cache-file keys. |
| 634 | Cache enablement | Validate enabled boolean. |
| 635 | Cache path/ID | Validate path and cache ID strings. |
| 636 | Cache storage flags | Validate fake-IP, RDRC and DNS storage booleans. |
| 637 | RDRC timeout | Validate duration string. |
| 638 | Clash API | Validate strict Clash API option keys. |
| 639 | Controller/UI fields | Validate controller, UI, download URL and detour strings. |
| 640 | Clash secret/mode | Validate secret and default-mode strings. |
| 641 | CORS | Validate listable access-control origins. |
| 642 | Private network | Validate private-network boolean. |
| 643 | Deprecated Clash options | Preserve and type-check legacy cache fields accepted by v1.14.11. |
| 644 | V2Ray API | Validate strict V2Ray API envelope. |
| 645 | V2Ray listen | Validate listen string. |
| 646 | Stats envelope | Validate nested stats object. |
| 647 | Stats enablement | Validate enabled boolean. |
| 648 | Stats inbound list | Validate string array. |
| 649 | Stats outbound list | Validate string array. |
| 650 | Stats user list | Validate string array. |
| 651 | Debug envelope | Validate strict debug keys. |
| 652 | Debug listen/trace | Validate string fields. |
| 653 | Debug numeric controls | Validate signed GC, stack and thread integer types. |
| 654 | Debug booleans | Validate panic-on-fault and OOM-killer booleans. |
| 655 | Memory limit | Validate string/unsigned numeric memory representation. |
| 656 | Unknown fields | Reject unknown experimental sections and nested fields. |
| 657 | Positive fixture | Preserve all experimental subsections. |
| 658 | Negative fixture | Cover malformed scalar and array types. |
| 659 | Side-effect boundary | Keep APIs/cache/debug inactive during import. |
| 660 | Regression and docs | Record v1.14.11 source evidence and limitations. |

No listeners, API servers, cache files or process debug settings are activated by importer validation.


## Step 24 — sing-box v1.14.11 DNS root and transport registry (Steps 661–690, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending. Nested DNS transport and rule schemas remain separate future work.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 661 | DNS root | Validate strict DNS root keys. |
| 662 | DNS servers | Validate server array shape. |
| 663 | Server records | Require object and non-empty transport type. |
| 664 | Transport registry | Recognize v1.14.11 transport types. |
| 665 | Legacy transport | Reject removed legacy server representation. |
| 666 | Unknown transport | Reject unknown DNS transport types. |
| 667 | Server tag | Validate optional tag type. |
| 668 | Rules | Validate DNS rules array/object envelope. |
| 669 | Final server | Validate final tag string. |
| 670 | Reverse mapping | Validate boolean. |
| 671 | Strategy | Validate domain strategy enum. |
| 672 | Timeout | Validate duration. |
| 673 | Cache flags | Validate disable_cache, disable_expire and independent_cache booleans. |
| 674 | Cache capacity | Enforce uint32. |
| 675 | Optimistic boolean | Accept boolean shorthand. |
| 676 | Optimistic object | Validate enabled/timeout object form. |
| 677 | Client subnet | Validate string representation. |
| 678 | TCP/UDP/TLS/HTTPS | Recognize core network transports. |
| 679 | Hosts/local/mDNS | Recognize local transports. |
| 680 | FakeIP/resolved | Recognize special transports. |
| 681 | QUIC/DHCP | Recognize build-dependent transports. |
| 682 | Tailscale | Recognize Tailscale build-dependent transport. |
| 683 | OpenConnect/OpenVPN | Recognize VPN DNS transport registrations. |
| 684 | Profile preservation | Preserve complete DNS source section. |
| 685 | Valid fixture | Cover transport registry and DNS client options. |
| 686 | Invalid root | Cover wrong DNS root and server array types. |
| 687 | Invalid discriminator | Cover legacy/unknown transport types. |
| 688 | Invalid scalar | Cover strategy, timeout, cache and bool types. |
| 689 | Nested boundary | Keep DNS transport-specific and DNS rule semantics explicitly pending. |
| 690 | Regression and docs | Record version-specific registry evidence. |

No DNS transport is instantiated, no DNS request is sent, and no resolver/cache is activated by import.


## Step 25 — sing-box v1.14.11 route root schema (Steps 691–720, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending. Individual route-rule, rule-set and action schemas remain a separate audit.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 691 | Route root | Validate strict root route keys. |
| 692 | GeoIP/Geosite | Validate legacy object envelopes and scalar fields. |
| 693 | Rules | Validate route rules array/object envelope. |
| 694 | Rule sets | Validate rule_set array/object envelope. |
| 695 | Final outbound | Validate final tag string. |
| 696 | Process/neighbor | Validate find_process and find_neighbor booleans. |
| 697 | Interface flags | Validate auto_detect_interface and override_android_vpn booleans. |
| 698 | Default interface | Validate default_interface string. |
| 699 | Default mark | Validate uint32 numeric and supported base-prefixed string forms. |
| 700 | Domain resolver | Validate shared string/object domain resolver schema. |
| 701 | Network strategy | Validate default/fallback/hybrid enum. |
| 702 | Strategy conflict | Reject default_interface with default_network_strategy. |
| 703 | Network type | Validate listable supported interface types. |
| 704 | Fallback network type | Validate listable supported interface types. |
| 705 | Fallback delay | Validate duration. |
| 706 | DHCP leases | Validate listable path strings. |
| 707 | Default HTTP client | Validate shared client tag string. |
| 708 | GeoIP path | Validate path/download URL/detour strings. |
| 709 | Geosite path | Validate path/download URL/detour strings. |
| 710 | Strictness | Reject unknown route root keys. |
| 711 | Profile preservation | Preserve complete route object. |
| 712 | Positive route fixture | Cover all route root fields. |
| 713 | Positive rule fixture | Preserve standard route rule. |
| 714 | Positive logical fixture | Preserve logical nested rule. |
| 715 | Positive rule-set fixture | Preserve remote rule-set envelope. |
| 716 | Invalid mark | Reject malformed routing mark. |
| 717 | Invalid strategy | Reject unsupported network strategy and conflicts. |
| 718 | Invalid nested arrays | Reject malformed rules/rule_set arrays. |
| 719 | Nested semantics boundary | Keep rule/action/rule-set detailed validation pending. |
| 720 | Regression and docs | Record exact v1.14.11 root schema. |

No route is applied, no interface binding is changed, and no outbound selection is performed during import.


## Step 26 — Share-link URI path preservation (Steps 721–750, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 721 | Generic URI audit | Confirm the URL parser's authority/userinfo/query/fragment handling. |
| 722 | Path loss finding | Identify non-root path segments previously discarded. |
| 723 | Path representation | Preserve non-root path in source-native uri_path. |
| 724 | Percent-encoded path | Preserve percent-encoded path text. |
| 725 | Root path | Avoid synthetic uri_path for ordinary authority-only links. |
| 726 | Query coexistence | Preserve query options alongside URI path. |
| 727 | Repeated query | Keep repeated query entries ordered. |
| 728 | Plus handling | Keep literal plus distinct from percent-encoded plus. |
| 729 | Fragment | Keep decoded fragment as node display name. |
| 730 | IPv6 authority | Preserve bracketed IPv6 endpoint semantics. |
| 731 | Userinfo | Keep percent-decoded username/password behavior. |
| 732 | Port behavior | Retain invalid/missing port diagnostics. |
| 733 | Source-native boundary | Do not interpret unknown path as a protocol field. |
| 734 | Generic protocol safety | Keep generic warning for protocols without dedicated schema. |
| 735 | Option entries | Preserve path and query in ordered OptionEntry representation. |
| 736 | Convenience map | Keep existing last-value string map behavior. |
| 737 | URI path test | Add encoded non-root path regression. |
| 738 | Root path test | Verify no path entry for authority-only URI. |
| 739 | Query test | Verify query still survives path preservation. |
| 740 | Existing aliases | Keep socks/naive/hysteria2 aliases intact. |
| 741 | VLESS FinalMask | Keep fm normalization and JSON payload parsing. |
| 742 | WireGuard aliases | Keep key/address alias normalization. |
| 743 | Hysteria aliases | Keep peer/bandwidth/obfs aliases. |
| 744 | Original URL | Preserve complete original URL string. |
| 745 | Error behavior | Do not weaken invalid percent-encoding failures. |
| 746 | Malformed path | Preserve parser-owned path text without guessing semantics. |
| 747 | Resource bounds | Keep existing import input limits. |
| 748 | Fixture compatibility | Ensure existing URI fixtures remain unchanged apart from additive path data. |
| 749 | Documentation | Record generic path preservation boundary. |
| 750 | Regression and docs | Add focused path tests and update status. |

The parser records path data without claiming that a particular protocol consumes it.


## Step 27 — Share-link SOCKS URI aliases and DNS semantics (Steps 751–780, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 751 | SOCKS scheme audit | Compare socks/socks4/socks4a/socks5/socks5h aliases. |
| 752 | SOCKS4 | Preserve explicit version 4. |
| 753 | SOCKS4a | Preserve explicit version 4a. |
| 754 | SOCKS5 | Preserve explicit version 5. |
| 755 | SOCKS5h | Preserve explicit version 5. |
| 756 | Local DNS semantics | Keep SOCKS4/SOCKS5 local-resolution behavior distinct. |
| 757 | Remote DNS semantics | Retain remote_dns for SOCKS4a/SOCKS5h variants. |
| 758 | Alias identity | Keep all variants mapped to shared SOCKS protocol. |
| 759 | Scheme case | Continue case-insensitive scheme detection. |
| 760 | URI authority | Keep endpoint host/port parsing unchanged. |
| 761 | Credentials | Preserve username/password decoding. |
| 762 | Query options | Preserve query parameters without alias collisions. |
| 763 | Query override | Do not overwrite an explicitly supplied remote_dns option. |
| 764 | Repeated query | Keep repeated query options ordered. |
| 765 | Source URL | Preserve original scheme in original_url. |
| 766 | v2rayN inventory | Retain installed-client scheme recognition baseline. |
| 767 | Throne inventory | Retain installed-client scheme recognition baseline. |
| 768 | Official semantics | Cross-check SOCKS hostname-resolution behavior against curl documentation. |
| 769 | Generic adapter boundary | Keep SOCKS metadata source-native until adapter mapping is verified. |
| 770 | socks4 regression | Verify version metadata. |
| 771 | socks4a regression | Verify version metadata. |
| 772 | socks5 regression | Verify version metadata. |
| 773 | socks5h regression | Verify version and remote DNS metadata. |
| 774 | Alias matrix | Exercise all aliases through the generic parser. |
| 775 | Invalid URL | Keep malformed endpoint/port rejection. |
| 776 | IPv6 | Keep bracketed IPv6 support. |
| 777 | Percent encoding | Keep credential and query decoding. |
| 778 | Path preservation | Keep source-native URI path retention. |
| 779 | Documentation | Record evidence and adapter boundary. |
| 780 | Regression and docs | Add positive alias assertions. |


## Step 28 — NaiveProxy share-link URI semantics (Steps 781–810, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 781 | Naive URI source | Audit naive+https/naive+quic URI specification. |
| 782 | Scheme ownership | Preserve HTTPS and QUIC transport distinctions. |
| 783 | Default port | Apply port 443 when omitted for both documented Naive schemes. |
| 784 | Explicit port | Preserve user-supplied port. |
| 785 | Basic auth | Preserve percent-decoded username/password. |
| 786 | Optional auth | Permit omitted userinfo where endpoint format allows it. |
| 787 | Padding | Preserve padding query parameter as source-native option. |
| 788 | Extra headers | Preserve extra-headers query value after URI percent decoding. |
| 789 | CRLF values | Preserve percent-encoded CR/LF as data, not HTTP header execution. |
| 790 | Fragment | Preserve display name. |
| 791 | Query ordering | Preserve repeated query parameters in order. |
| 792 | Literal plus | Preserve literal plus versus percent-encoded plus. |
| 793 | URI path | Preserve non-root path source data. |
| 794 | Naive+HTTPS | Add omitted-port fixture. |
| 795 | Naive+QUIC | Add omitted-port fixture. |
| 796 | Explicit port fixture | Verify explicit port overrides default. |
| 797 | Malformed authority | Keep malformed host/port rejection. |
| 798 | Original URL | Preserve complete source URI. |
| 799 | Generic warning | Keep warning that Naive settings are not deeply interpreted. |
| 800 | Client compatibility | Keep generic parser separate from v2rayN/Throne GUI claims. |
| 801 | HTTP transport | Preserve naive+https transport metadata. |
| 802 | QUIC transport | Preserve naive+quic transport metadata. |
| 803 | Extra headers fixture | Cover percent-encoded multi-header value. |
| 804 | Query unknowns | Preserve unknown query options rather than dropping them. |
| 805 | Credentials safety | Keep secrets in SecretString and redact diagnostics. |
| 806 | Port boundary | Keep 1–65535 and reject zero/out-of-range. |
| 807 | Scheme case | Preserve case-insensitive scheme recognition. |
| 808 | Compatibility regression | Run existing generic URI aliases. |
| 809 | Documentation | Record URI-spec boundary and non-execution. |
| 810 | Regression and docs | Add default-port and explicit-port regressions. |


## Step 29 — Hysteria 2 and Realm share-link semantics (Steps 811–840, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 811 | Hysteria2 URI source | Audit official Hysteria2 URI specification. |
| 812 | Scheme aliases | Support hysteria2 and hy2 URI schemes. |
| 813 | Default port | Apply port 443 when omitted. |
| 814 | Explicit port | Preserve explicit port and reject explicit zero. |
| 815 | Auth component | Preserve percent-decoded standard Hysteria2 auth. |
| 816 | Query options | Preserve obfs, SNI, insecure, pinSHA256 and ECH fields. |
| 817 | Multi-port boundary | Record official multi-port authority syntax as separate follow-up. |
| 818 | Realm HTTPS scheme | Recognize hysteria2+realm. |
| 819 | Realm HTTP scheme | Recognize hysteria2+realm+http. |
| 820 | Realm default HTTPS port | Apply 443 when omitted. |
| 821 | Realm default HTTP port | Apply 80 when omitted. |
| 822 | Realm token | Preserve userinfo as realm_token, not Hysteria password. |
| 823 | Realm auth | Read Hysteria password from auth query parameter. |
| 824 | Realm auth required | Reject missing/empty auth. |
| 825 | Realm token required | Reject missing/empty token. |
| 826 | Realm name | Preserve path and reject missing name. |
| 827 | Realm transport metadata | Preserve HTTPS versus HTTP realm variant. |
| 828 | STUN overrides | Preserve repeated stun query parameters in order. |
| 829 | Local port | Preserve lport source query value. |
| 830 | Insecure | Preserve insecure source query value. |
| 831 | Certificate pin | Preserve pinSHA256 source query value. |
| 832 | ECH | Preserve ECH config list. |
| 833 | Obfuscation | Preserve obfs and obfs-password values. |
| 834 | Fragment | Preserve display name. |
| 835 | Percent encoding | Decode token/auth safely. |
| 836 | Realm credential separation | Ensure rendezvous token is not assigned as proxy secret. |
| 837 | Malformed realm | Cover missing token/path/auth and conflicting userinfo. |
| 838 | Original URL | Preserve complete source URI. |
| 839 | Runtime boundary | Do not resolve Realm endpoint or create Hysteria tunnel. |
| 840 | Regression and docs | Add default-port and Realm credential tests. |

Multi-port authority parsing is explicitly not included in this batch and remains a separate follow-up because the normalized node currently requires one numeric port.


## Step 30 — Hysteria 2 multi-port URI authority (Steps 841–870, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 841 | Upstream port syntax | Audit Hysteria client multi-port address format. |
| 842 | Individual ports | Accept comma-separated single ports. |
| 843 | Port ranges | Accept ascending start-end ranges. |
| 844 | Mixed lists | Accept individual ports and ranges in one authority. |
| 845 | First port | Select first list member/start as normalized numeric node port. |
| 846 | Source preservation | Retain complete original authority list in uri_server_ports. |
| 847 | IPv4/domain authority | Parse multi-port after domain/IPv4 host. |
| 848 | IPv6 authority | Parse multi-port after bracketed IPv6 host. |
| 849 | Empty list item | Reject leading/trailing/doubled commas. |
| 850 | Empty range endpoint | Reject missing range start/end. |
| 851 | Reversed range | Reject start greater than end. |
| 852 | Port zero | Reject zero in any list/range. |
| 853 | Port overflow | Reject values above 65535. |
| 854 | Whitespace | Reject whitespace within authority port list. |
| 855 | Multiple hyphens | Reject malformed range tokens. |
| 856 | Explicit single port | Keep ordinary single-port URL parsing unchanged. |
| 857 | Default port | Keep 443 default when no port is supplied. |
| 858 | Realm exclusion | Reject multi-port authority in Hysteria Realm mode. |
| 859 | Query coexistence | Preserve query parameters with rewritten parser authority. |
| 860 | Fragment coexistence | Preserve display fragment. |
| 861 | Userinfo coexistence | Preserve percent-decoded Hysteria auth. |
| 862 | Original URL | Preserve exact source URL. |
| 863 | Source-native field | Keep port list in uri_server_ports rather than pretending it is a scalar port. |
| 864 | Warning | Warn that adapters must consume uri_server_ports for actual hopping. |
| 865 | Adapter boundary | Do not claim existing adapters apply hopping. |
| 866 | Invalid fixture set | Cover malformed lists and ranges. |
| 867 | IPv6 fixture | Cover bracketed IPv6 with port range. |
| 868 | Mixed fixture | Cover mixed individual/range sequence. |
| 869 | Documentation | Record URI syntax and compatibility warning. |
| 870 | Regression and docs | Add parser and import-report tests. |

Port hopping is preserved as data only; the importer does not change networking or select random ports.


## Step 31 — Base64 share-link subscription decoding (Steps 871–900, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 871 | Subscription evidence | Audit v2rayN subscription Base64 decoding behavior. |
| 872 | Direct text precedence | Keep raw share-link lists on the direct parser path. |
| 873 | Base64 detection | Detect encoded text only when no recognized scheme appears in source text. |
| 874 | Standard Base64 | Decode padded standard Base64. |
| 875 | Standard unpadded | Decode standard Base64 without padding. |
| 876 | URL-safe Base64 | Decode URL-safe alphabet. |
| 877 | URL-safe unpadded | Decode URL-safe Base64 without padding. |
| 878 | Wrapped input | Ignore ASCII whitespace in Base64 envelope. |
| 879 | UTF-8 output | Require decoded UTF-8 text. |
| 880 | Scheme gate | Require at least one recognized proxy scheme in decoded text. |
| 881 | Parseability detection | Report certain only when at least one decoded link parses. |
| 882 | Probable detection | Report probable for recognized but malformed decoded entries. |
| 883 | Source format | Mark decoded content share-link-base64-subscription. |
| 884 | Plain source format | Keep direct lists marked share-link-list. |
| 885 | Mixed entries | Preserve comments, blank lines and per-line ordering. |
| 886 | VMess nodes | Parse embedded vmess:// Base64 JSON normally after subscription decode. |
| 887 | Shadowsocks nodes | Parse embedded ss:// links with dedicated parser after decode. |
| 888 | URL-safe test | Cover URL-safe unpadded subscription. |
| 889 | Standard test | Cover standard padded subscription with multiple protocols. |
| 890 | Plain list test | Ensure plain lists do not get decoded. |
| 891 | Arbitrary Base64 | Do not classify decoded ordinary text as subscription. |
| 892 | Input size | Apply ImportOptions max_input_bytes before decoding. |
| 893 | Decoder cap | Bound encoded subscription decoding at 32 MiB. |
| 894 | Invalid UTF-8 | Reject binary decoded payload as subscription. |
| 895 | Invalid Base64 | Keep ordinary invalid input on normal skipped-entry path. |
| 896 | BOM | Handle UTF-8 BOM consistently before and after decoding. |
| 897 | No network | Keep importer offline; do not fetch subscription URLs. |
| 898 | No compression | Do not imply gzip/deflate response decoding. |
| 899 | Documentation | Record upstream subscription behavior and limits. |
| 900 | Regression and docs | Add detection/import tests and update matrix. |

This batch imports an already-downloaded Base64 text payload; remote subscription management, HTTP headers, gzip, and periodic refresh remain outside this importer.


## Step 32 — v2rayN internal share-link format (Steps 901–930, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending. Group/chain/custom/outbound semantics remain intentionally unsupported.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 901 | Internal scheme | Recognize v2rayn:// before ordinary protocol scheme dispatch. |
| 902 | URI shape | Parse config-type path and URL-safe Base64 payload. |
| 903 | Base64 alphabet | Support URL-safe padded and unpadded encoding. |
| 904 | JSON payload | Require UTF-8 JSON object. |
| 905 | Config version | Require ConfigVersion 4 per current InnerFmt parser. |
| 906 | Config type | Require numeric ConfigType. |
| 907 | Path/type agreement | Match path discriminator to EConfigType numeric value. |
| 908 | Core type | Accept absent/null, Xray and sing-box only. |
| 909 | Profile fields | Strictly validate known ProfileItem field names and scalar types. |
| 910 | Endpoint | Require non-empty Address and uint16 nonzero Port. |
| 911 | Display name | Preserve Remarks. |
| 912 | VMess | Map Password UUID to node identity and validate UUID shape. |
| 913 | VLESS | Map Password to identity and validate source length/UUID rule. |
| 914 | Shadowsocks | Map Password to secret and SsMethod to identity. |
| 915 | HTTP/SOCKS | Map Username/Password credentials. |
| 916 | Trojan/Hysteria2/AnyTLS | Map Password to secret. |
| 917 | TUIC | Map Username UUID and Password. |
| 918 | WireGuard | Preserve WireGuard public-key/private-key material. |
| 919 | Naive/MASQUE | Preserve protocol credentials and options. |
| 920 | TLS | Normalize stream security, SNI, ALPN, fingerprint and REALITY fields. |
| 921 | Reality validation | Require public key for VLESS/Trojan Reality profiles. |
| 922 | Certificate options | Preserve certificate, pin, ECH and verify-peer-name fields. |
| 923 | Transport | Preserve network/header/host/path/extra fields. |
| 924 | ProtoExtraObj | Accept object form and preserve as namespaced structured value. |
| 925 | ProtoExtra | Parse flattened JSON string form and preserve object. |
| 926 | TransportExtraObj | Accept object form and preserve as namespaced structured value. |
| 927 | TransportExtra | Parse flattened JSON string form and preserve object. |
| 928 | FinalMask | Preserve structured JSON payload when valid JSON, otherwise raw string. |
| 929 | Unsupported types | Reject custom, outbound, policygroup and proxychain without file writes or graph remapping. |
| 930 | Regression and docs | Cover standard, extras, detection, unsupported types and credential validation. |

IndexId and child references are intentionally not imported; preserving them as trusted graph edges could create cross-subscription references or collisions. Group and chain support requires a separate graph-aware model.


## Step 33 — AnyTLS peer-to-SNI URI compatibility (Steps 931–960, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 931 | Compatibility evidence | Audit v2rayN AnyTLS peer query compatibility report. |
| 932 | AnyTLS URI | Keep anytls:// recognized by generic parser. |
| 933 | Peer alias | Recognize peer as a compatibility alias for TLS server name. |
| 934 | SNI target | Add normalized sni from peer when no explicit SNI exists. |
| 935 | Source preservation | Retain original peer query entry. |
| 936 | Explicit SNI | Give non-empty explicit sni precedence over peer. |
| 937 | Conflict preservation | Retain both peer and sni when they differ. |
| 938 | Repeated peer | Use last non-empty peer for normalized alias while retaining repeats. |
| 939 | Empty peer | Do not create empty SNI. |
| 940 | Credentials | Preserve AnyTLS password from URI userinfo. |
| 941 | Query order | Keep original repeated query entries ordered. |
| 942 | Fragment | Preserve display name. |
| 943 | Path | Preserve non-root URI path data. |
| 944 | TLS semantics | Do not infer TLS enablement beyond AnyTLS protocol semantics. |
| 945 | Scheme casing | Keep case-insensitive scheme handling. |
| 946 | URL encoding | Decode peer/SNI percent escapes without plus-to-space conversion. |
| 947 | Original URL | Preserve complete source URI. |
| 948 | Generic options | Keep unrelated query options intact. |
| 949 | v2rayN compatibility | Support peer alias found in current v2rayN subscription examples. |
| 950 | Explicit SNI fixture | Cover peer plus explicit sni precedence. |
| 951 | Peer-only fixture | Cover peer-to-sni normalization. |
| 952 | Repeated query fixture | Cover repeated peer values. |
| 953 | Malformed URL | Keep invalid host/port errors. |
| 954 | Empty value fixture | Cover empty peer handling. |
| 955 | Secret handling | Keep passwords redacted in Debug/reporting. |
| 956 | Adapter boundary | Do not claim every core adapter maps normalized sni. |
| 957 | No network | Do not resolve/test the SNI host. |
| 958 | Documentation | Mark peer as compatibility alias, not official URI standard. |
| 959 | Matrix | Update AnyTLS compatibility coverage. |
| 960 | Regression and docs | Add peer alias and precedence tests. |


## Step 34 — WireGuard URI query alias normalization (Steps 961–990, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 961 | Upstream format | Audit v2rayN WireguardFmt query fields. |
| 962 | Key casing | Normalize aliases case-insensitively. |
| 963 | Public key | Map publickey to public_key identity. |
| 964 | Private key | Map privatekey to private_key secret. |
| 965 | Address | Map address to local_address. |
| 966 | Local address | Map localAddress alias case-insensitively. |
| 967 | Preshared key | Map presharedkey to pre_shared_key. |
| 968 | Keepalive | Map keepalive to persistent_keepalive_interval. |
| 969 | Persistent keepalive | Accept persistentKeepaliveInterval alias. |
| 970 | FinalMask alias | Map fm to finalmask. |
| 971 | FinalMask JSON | Parse valid JSON payload into structured value. |
| 972 | Private key source | Preserve URI userinfo private key. |
| 973 | Query private key | Preserve query private key as fallback. |
| 974 | Public key source | Move public key to identity field. |
| 975 | Secret safety | Move private key to SecretString field. |
| 976 | Key removal | Remove private/public keys from ordinary option entries after normalization. |
| 977 | Preshared secret | Preserve preshared key as option entry. |
| 978 | Reserved bytes | Preserve reserved option. |
| 979 | MTU | Preserve MTU option. |
| 980 | DNS | Preserve DNS option. |
| 981 | Repeated address | Preserve repeated query entries in order. |
| 982 | Last-value map | Retain compatibility map last-value behavior. |
| 983 | Plus semantics | Keep literal plus distinct from encoded plus. |
| 984 | Percent encoding | Decode values safely. |
| 985 | IPv6 endpoint | Keep bracketed IPv6 authority support. |
| 986 | Invalid URL | Keep port/host validation. |
| 987 | No cryptographic claim | Do not validate key material beyond source preservation. |
| 988 | Runtime boundary | Do not create or activate WireGuard interface. |
| 989 | Matrix | Update WireGuard URI support row. |
| 990 | Regression and docs | Add mixed-case query alias fixture. |


## Step 35 — ShadowsocksR URI correctness (Steps 991–1020, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 991 | SSR source | Audit URL-safe Base64 SSR QR-code scheme. |
| 992 | Outer Base64 | Keep standard/URL-safe padded/unpadded decoding. |
| 993 | IPv4/domain authority | Parse server and port. |
| 994 | IPv6 authority | Support bracketed IPv6 host. |
| 995 | Protocol field | Accept empty protocol and default to origin. |
| 996 | Method field | Require non-empty cipher/method. |
| 997 | Obfs field | Accept empty obfs and default to plain. |
| 998 | Password Base64 | Decode inner password field. |
| 999 | Trailing slash | Strip exactly one field delimiter, preserving Base64 slash characters. |
| 1000 | Port | Enforce nonzero uint16 port. |
| 1001 | Host validation | Reject empty/whitespace/control-bearing host. |
| 1002 | Query split | Preserve optional /? query structure. |
| 1003 | Form decoding | Decode query percent/form encoding exactly once. |
| 1004 | Remarks | Decode Base64 remarks into display name. |
| 1005 | Obfs parameter | Decode obfsparam into obfs-param. |
| 1006 | Protocol parameter | Decode protoparam into protocol-param. |
| 1007 | Group | Decode group metadata but do not assign it to node options. |
| 1008 | Over-TLS domain | Decode ot_domain. |
| 1009 | Over-TLS path | Decode ot_path. |
| 1010 | Over-TLS flags | Preserve ot_enable and dangerous_mode. |
| 1011 | Client ID | Preserve client_id. |
| 1012 | UDP port | Preserve udpport extension. |
| 1013 | UDP over TCP | Preserve uot extension. |
| 1014 | Repeated query | Preserve repeated source option entries. |
| 1015 | Query map | Retain last-value compatibility map. |
| 1016 | Double decode | Prevent second percent-decoding pass. |
| 1017 | Standard Base64 slash | Add password fixture whose Base64 ends in slash. |
| 1018 | Empty defaults | Add origin/plain defaults fixture. |
| 1019 | Regression | Cover Over-TLS and query decoding. |
| 1020 | Documentation | Record exact SSR URI behavior and unsupported execution. |

No SSR protocol/obfuscation plugin or Over-TLS transport is executed by the importer.


## Step 36 — Shadowsocks SIP003 plugin option parsing (Steps 1021–1050, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1021 | SIP002/SIP003 source | Audit official plugin query syntax and escaping rules. |
| 1022 | Query decoding | Percent-decode query components once. |
| 1023 | Plus semantics | Preserve literal plus as plus in URI query values. |
| 1024 | Raw plugin | Retain complete original plugin query value. |
| 1025 | Plugin name | Parse first segment as plugin name. |
| 1026 | Option segments | Split on unescaped semicolons. |
| 1027 | Key/value split | Split option on first unescaped equals. |
| 1028 | Bare flags | Preserve bare option as boolean true. |
| 1029 | Escaped colon | Unescape escaped colon. |
| 1030 | Escaped semicolon | Preserve semicolon inside option value. |
| 1031 | Escaped equals | Preserve equals inside option value. |
| 1032 | Escaped backslash | Preserve literal backslash. |
| 1033 | Plugin name escaping | Unescape plugin name safely. |
| 1034 | Option key escaping | Unescape option key safely. |
| 1035 | Option value escaping | Unescape option value safely. |
| 1036 | Ordered options | Preserve plugin option order in structured array. |
| 1037 | Duplicate options | Preserve duplicate keys and values. |
| 1038 | Repeated plugin query | Preserve each plugin query entry. |
| 1039 | Empty plugin | Reject empty plugin name. |
| 1040 | Empty option | Reject empty option segment. |
| 1041 | Empty key | Reject empty option key. |
| 1042 | Dangling escape | Reject trailing backslash. |
| 1043 | Unknown escape | Reject unsupported escape sequences. |
| 1044 | URI escaping | Decode percent-encoded delimiters before plugin grammar parsing. |
| 1045 | Fragment | Keep existing SS display-name decoding. |
| 1046 | Credentials | Keep SIP002 Base64URL/plain userinfo parsing unchanged. |
| 1047 | Plugin compatibility | Preserve opaque plugin name/options without claiming plugin runtime support. |
| 1048 | No execution | Never load or execute plugin binaries. |
| 1049 | Regression | Cover escaped options, literal plus and malformed escapes. |
| 1050 | Documentation | Record SIP002/SIP003 parser boundary. |


## Step 37 — SIP008 custom fields and extension preservation (Steps 1051–1080, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1051 | SIP008 source | Audit official SIP008 and SIP008ext documents. |
| 1052 | Root version | Keep version 1 validation when version is present. |
| 1053 | Legacy compatibility | Continue accepting legacy roots with omitted version. |
| 1054 | Server list | Require servers array when SIP008 profile is identified. |
| 1055 | Server limit | Enforce MAX_OUTBOUND_ENTRIES as resource limit. |
| 1056 | Bytes used | Validate optional uint64 bytes_used. |
| 1057 | Bytes remaining | Validate optional uint64 bytes_remaining. |
| 1058 | Counter dependency | Reject bytes_remaining without bytes_used. |
| 1059 | Server IDs | Validate UUID shape when present. |
| 1060 | ID uniqueness | Reject duplicate IDs case-insensitively. |
| 1061 | Root custom fields | Preserve unknown root fields per SIP008 custom-field allowance. |
| 1062 | Server custom fields | Preserve unknown server fields in archived source profile. |
| 1063 | Full root archival | Archive complete SIP008 root object without flattening custom fields. |
| 1064 | Protocol registry | Preserve SIP008ext protocols metadata. |
| 1065 | Extension arrays | Preserve non-standard *_servers arrays. |
| 1066 | Unsupported extension | Report non-empty extension server arrays as skipped. |
| 1067 | SS node conversion | Continue converting standard servers array only. |
| 1068 | Plugin fields | Keep plugin/plugin_opts pairing validation. |
| 1069 | ID metadata | Preserve valid server ID-to-index mapping. |
| 1070 | Invalid ID | Skip malformed server ID entry rather than trust it. |
| 1071 | Duplicate case fixture | Cover upper/lower UUID duplicate. |
| 1072 | Counter fixture | Cover bytes_remaining dependency. |
| 1073 | Custom root fixture | Cover protocols and arbitrary provider metadata. |
| 1074 | Custom server fixture | Cover arbitrary server extension object. |
| 1075 | Extension fixture | Cover vmess_servers preservation and skip diagnostic. |
| 1076 | Unknown fields | Do not reject SIP008 custom fields allowed by spec. |
| 1077 | Profile format | Retain source format/version metadata. |
| 1078 | No remote fetch | Do not implement subscription HTTP client here. |
| 1079 | Documentation | Record custom-field and extension boundary. |
| 1080 | Regression and docs | Add custom field and SIP008ext tests. |

SIP008ext non-Shadowsocks protocol arrays are retained but not converted to nodes until their individual registered schemas are implemented.


## Step 38 — Standard VMess URI links (Steps 1081–1110, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1081 | Xray URI source | Audit standard VMess URI share format. |
| 1082 | Dual format | Keep Base64 JSON and add standard userinfo URI support. |
| 1083 | Scheme casing | Recognize VMess scheme case-insensitively. |
| 1084 | Userinfo | Percent-decode UUID/user identity. |
| 1085 | Userinfo password | Reject unsupported separate userinfo password component. |
| 1086 | Host | Parse domain/IP/IPv6 endpoint. |
| 1087 | Port | Require explicit nonzero uint16 port. |
| 1088 | Fragment | Decode fragment into display name. |
| 1089 | Query parsing | Percent-decode keys/values exactly once. |
| 1090 | Plus semantics | Preserve literal plus in query values. |
| 1091 | Encryption | Separate VMess cipher encryption from transport security. |
| 1092 | Default encryption | Apply auto when encryption is omitted. |
| 1093 | Supported encryption | Recognize v2rayN aes-128-gcm/chacha20-poly1305/auto/none/zero. |
| 1094 | Unknown encryption | Fall back to auto while preserving source value. |
| 1095 | Transport security | Preserve security=tls/reality independently. |
| 1096 | SNI | Preserve sni query. |
| 1097 | ALPN | Preserve alpn query. |
| 1098 | Fingerprint | Preserve fp query. |
| 1099 | Transport type | Preserve type query. |
| 1100 | Host/path | Preserve host and path transport query. |
| 1101 | Other options | Preserve unknown query values and repeats. |
| 1102 | Query order | Preserve ordered OptionEntry values. |
| 1103 | Base64 compatibility | Keep legacy JSON payload parsing. |
| 1104 | Base64 fragment | Keep JSON ps and URI fragment fallback. |
| 1105 | IPv6 fixture | Cover bracketed IPv6 host. |
| 1106 | Invalid endpoint | Cover missing/zero port and malformed userinfo. |
| 1107 | Encryption fixture | Cover v2rayN known and unknown encryption behavior. |
| 1108 | Detection | Ensure standard VMess links remain recognized. |
| 1109 | Documentation | Record Xray/v2rayN evidence. |
| 1110 | Regression and docs | Add standard URI tests. |

This adds source URI compatibility only; it does not certify the destination core's support for every transport option.


## Step 39 — VLESS URI normalization and defaults (Steps 1111–1140, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1111 | VLESS URI evidence | Audit v2rayN BaseFmt and transport constants. |
| 1112 | Encryption default | Default missing/empty encryption to none. |
| 1113 | Network default | Default missing type to raw. |
| 1114 | TCP alias | Normalize type=tcp to network=raw. |
| 1115 | Raw network | Preserve raw transport. |
| 1116 | XHTTP | Recognize xhttp. |
| 1117 | KCP | Recognize kcp. |
| 1118 | gRPC | Recognize grpc. |
| 1119 | WebSocket | Recognize ws. |
| 1120 | HTTPUpgrade | Recognize httpupgrade. |
| 1121 | XDrive | Recognize xdrive. |
| 1122 | Unknown type | Fall back to raw while retaining source_type. |
| 1123 | Header type | Add canonical header_type alias. |
| 1124 | Raw/KCP header default | Default headerType to none when omitted. |
| 1125 | WS path default | Default path to /. |
| 1126 | HTTPUpgrade path default | Default path to /. |
| 1127 | XHTTP path default | Default path to /. |
| 1128 | gRPC mode default | Default mode to gun. |
| 1129 | gRPC service name | Add grpc_service_name alias. |
| 1130 | gRPC authority | Add grpc_authority alias. |
| 1131 | KCP seed | Add kcp_seed alias. |
| 1132 | KCP MTU | Add kcp_mtu alias. |
| 1133 | XHTTP mode | Add xhttp_mode alias. |
| 1134 | XHTTP extra | Parse valid JSON extra into xhttp_extra. |
| 1135 | Flow | Preserve VLESS flow query. |
| 1136 | TLS/REALITY | Preserve security/SNI/ALPN/fingerprint/public-key/short-ID fields. |
| 1137 | FinalMask | Keep fm normalization and structured JSON. |
| 1138 | Query retention | Preserve original query entries and unknown fields. |
| 1139 | Regression | Cover raw/TCP, WS, gRPC, XHTTP, REALITY and fallback. |
| 1140 | Documentation | Record source-client defaults and adapter boundary. |


## Step 40 — Trojan URI TLS and transport normalization (Steps 1141–1170, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1141 | Trojan source | Audit v2rayN TrojanFmt and BaseFmt. |
| 1142 | Password | Preserve Trojan URI userinfo password as secret. |
| 1143 | Security | Preserve security query as TLS/REALITY mode. |
| 1144 | SNI | Preserve SNI query. |
| 1145 | ALPN | Percent-decode ALPN and preserve list string. |
| 1146 | Fingerprint | Preserve fp. |
| 1147 | Public key | Preserve pbk. |
| 1148 | Short ID | Preserve sid. |
| 1149 | SpiderX | Preserve spx. |
| 1150 | ML-DSA verify | Preserve pqv. |
| 1151 | ECH | Preserve ech. |
| 1152 | Verify peer name | Preserve vcn. |
| 1153 | Certificate pins | Preserve pcs. |
| 1154 | FinalMask | Preserve fm as structured JSON where valid. |
| 1155 | Insecure alias | Recognize allowInsecure=1. |
| 1156 | Insecure alias | Recognize insecure=1. |
| 1157 | Normalized flag | Add boolean insecure=true for either alias. |
| 1158 | False/default | Do not enable insecure for other values. |
| 1159 | Network default | Default type to raw. |
| 1160 | TCP alias | Normalize tcp to raw. |
| 1161 | Transport registry | Recognize v2rayN-supported network names. |
| 1162 | Unknown transport | Fall back to raw while retaining source_type. |
| 1163 | Raw/KCP header | Default headerType to none. |
| 1164 | WS/HTTPUpgrade/XHTTP path | Default path to /. |
| 1165 | gRPC mode | Default mode to gun. |
| 1166 | Canonical aliases | Add network/header_type/grpc/KCP/XHTTP canonical fields. |
| 1167 | Original query | Preserve all original query entries and repeats. |
| 1168 | Credentials | Keep password in SecretString. |
| 1169 | Runtime boundary | Do not establish TLS/Trojan connection. |
| 1170 | Regression and docs | Cover insecure aliases and transport defaults. |


## Step 41 — TUIC URI credentials and TLS options (Steps 1171–1200, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1171 | TUIC source | Audit v2rayN TuicFmt and BaseFmt. |
| 1172 | Userinfo | Split UUID and password once. |
| 1173 | Identity | Store UUID in identity. |
| 1174 | Secret | Store password in SecretString. |
| 1175 | Security | Preserve security query. |
| 1176 | SNI | Preserve SNI. |
| 1177 | ALPN | Preserve ALPN. |
| 1178 | Fingerprint | Preserve fp. |
| 1179 | Public key | Preserve pbk. |
| 1180 | Short ID | Preserve sid. |
| 1181 | SpiderX | Preserve spx. |
| 1182 | ML-DSA verify | Preserve pqv. |
| 1183 | ECH | Preserve ech. |
| 1184 | Verify peer name | Preserve vcn. |
| 1185 | Certificate pins | Preserve pcs. |
| 1186 | FinalMask | Preserve fm structured JSON. |
| 1187 | Insecure option | Recognize allow_insecure=1. |
| 1188 | Insecure normalization | Add boolean insecure=true. |
| 1189 | Secure/default | Do not enable insecure for allow_insecure=0/other values. |
| 1190 | Congestion control | Preserve congestion_control. |
| 1191 | Network defaults | Apply shared BaseFmt raw network default. |
| 1192 | Header defaults | Apply raw headerType none default. |
| 1193 | Query order | Preserve all original query entries and repeats. |
| 1194 | Percent decoding | Decode query values once and preserve literal plus. |
| 1195 | Fragment | Preserve display name. |
| 1196 | IPv6 | Preserve bracketed IPv6 endpoints. |
| 1197 | Port | Require explicit nonzero port. |
| 1198 | Adapter boundary | Do not claim destination TUIC settings are activated. |
| 1199 | Regression | Cover UUID/password, TLS, ALPN, insecure and congestion. |
| 1200 | Documentation | Record exact v2rayN compatibility behavior. |


## Step 42 — Hysteria2 URI options and aliases (Steps 1201–1230, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1201 | Upstream source | Audit v2rayN Hysteria2Fmt URI query handling. |
| 1202 | Insecure | Normalize insecure=1 to boolean true. |
| 1203 | Pin alias | Map pinSHA256 to cert_sha256 when pcs is absent. |
| 1204 | Pin precedence | Prefer explicit pcs over pinSHA256. |
| 1205 | Pin security behavior | Auto-enable insecure when pinSHA256 fallback is used. |
| 1206 | Explicit pin behavior | Do not infer insecure from pcs alone. |
| 1207 | Obfs password | Add obfs_password alias for obfs-password. |
| 1208 | Port hopping query | Add uri_hop_ports alias for mport. |
| 1209 | Port normalization | Convert legacy colon separators to hyphen. |
| 1210 | Gecko mode | Recognize obfs=gecko. |
| 1211 | Gecko minimum | Preserve minPacketSize. |
| 1212 | Gecko maximum | Preserve maxPacketSize. |
| 1213 | Gecko default minimum | Default to 512 when missing. |
| 1214 | Gecko default maximum | Default to 1200 when missing. |
| 1215 | Salamander | Preserve obfs-password without assuming Gecko. |
| 1216 | ECH | Preserve ech config list. |
| 1217 | Realm compatibility | Apply same TLS/obfs query aliases to Realm URI. |
| 1218 | Query retention | Keep original pin/insecure/obfs/mport entries. |
| 1219 | Repeated query | Preserve repeated source query entries. |
| 1220 | Secret handling | Keep auth password in SecretString. |
| 1221 | Pin source | Do not cryptographically verify certificate pins. |
| 1222 | Pin collision | Cover pcs plus pinSHA256 precedence. |
| 1223 | Insecure fixture | Cover insecure=1. |
| 1224 | Gecko fixture | Cover custom minimum and default maximum. |
| 1225 | Port fixture | Cover mport colon normalization. |
| 1226 | Default fixture | Cover gecko 512/1200 defaults. |
| 1227 | Runtime boundary | Do not open QUIC/Hysteria socket. |
| 1228 | Compatibility | Keep standard Hysteria2 default port and Realm credential handling. |
| 1229 | Documentation | Record source client compatibility behavior. |
| 1230 | Regression and docs | Add option alias tests. |


## Step 43 — Hysteria v1 URI semantics (Steps 1231–1260, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1231 | Official source | Audit Hysteria v1 URI scheme documentation. |
| 1232 | Protocol distinction | Keep hysteria:// distinct from hysteria2://. |
| 1233 | Auth | Read auth query as secret. |
| 1234 | Protocol default | Default protocol to udp. |
| 1235 | Protocol enum | Preserve udp/wechat-video/faketcp. |
| 1236 | Up bandwidth | Map upmbps to up_mbps. |
| 1237 | Down bandwidth | Map downmbps to down_mbps. |
| 1238 | Legacy aliases | Accept up/down aliases. |
| 1239 | Required bandwidth | Warn when up_mbps/down_mbps missing or non-positive. |
| 1240 | Peer | Normalize peer to SNI. |
| 1241 | Insecure | Normalize insecure=1 to boolean true. |
| 1242 | ALPN | Preserve ALPN list string. |
| 1243 | Obfs | Preserve xplus obfuscation. |
| 1244 | Obfs parameter | Normalize obfsParam to obfs_param. |
| 1245 | Unknown protocol | Warn for values outside documented protocol enum. |
| 1246 | Unknown obfs | Warn for non-empty obfs values outside xplus. |
| 1247 | Query order | Preserve source query entries. |
| 1248 | Percent encoding | Decode values once and preserve literal plus. |
| 1249 | Fragment | Preserve display name. |
| 1250 | Host | Require valid host and explicit port. |
| 1251 | Port | Enforce nonzero uint16. |
| 1252 | Auth safety | Store auth in SecretString. |
| 1253 | Query fallback | Preserve auth_str legacy alias. |
| 1254 | Bandwidth fixture | Cover required up/down fields. |
| 1255 | Default fixture | Cover protocol=udp. |
| 1256 | SNI fixture | Cover peer alias. |
| 1257 | Obfs fixture | Cover xplus/obfsParam. |
| 1258 | Warning fixture | Cover missing/invalid bandwidth/protocol/obfs. |
| 1259 | Runtime boundary | Do not connect or test QUIC. |
| 1260 | Regression and docs | Add URI normalization and report warnings. |


## Step 44 — SOCKS URI aliases and legacy v2rayN Base64 links (Steps 1261–1290, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1261 | Upstream source | Audit v2rayN SocksFmt direct and legacy formats. |
| 1262 | Generic socks | Default socks:// to SOCKS5. |
| 1263 | SOCKS4 | Preserve explicit version 4. |
| 1264 | SOCKS4a | Preserve explicit version 4a. |
| 1265 | SOCKS5 | Preserve explicit version 5. |
| 1266 | SOCKS5h | Preserve version 5 and remote DNS. |
| 1267 | HTTP/HTTPS | Keep HTTP proxy and TLS-protected HTTPS proxy distinct. |
| 1268 | Legacy format | Recognize socks://Base64(user:pass@host:port). |
| 1269 | URL-safe Base64 | Decode URL-safe padded payload. |
| 1270 | URL-safe unpadded | Decode URL-safe unpadded payload. |
| 1271 | Standard Base64 | Accept standard padded payload. |
| 1272 | Standard unpadded | Accept standard unpadded payload. |
| 1273 | Credentials | Split username/password once. |
| 1274 | Secret safety | Store password in SecretString. |
| 1275 | Server | Parse host including IPv6 last-colon boundary. |
| 1276 | Port | Enforce nonzero uint16. |
| 1277 | Fragment | Decode display name. |
| 1278 | Original URL | Preserve complete source URI. |
| 1279 | Direct URI precedence | Keep normal userinfo URL parser first. |
| 1280 | Fallback | Attempt legacy decoder only after direct URI parse fails. |
| 1281 | Invalid payload | Reject malformed Base64/UTF-8. |
| 1282 | Invalid credentials | Reject missing @ or missing username/password separator. |
| 1283 | Invalid endpoint | Reject missing host/port, zero and malformed port. |
| 1284 | Extra separators | Reject additional raw @ or credential colons as v2rayN parser does. |
| 1285 | Query | Reject unexpected query suffix on legacy Base64 payload. |
| 1286 | Detection | Recognize legacy links through normal importer detection. |
| 1287 | Subscription | Support legacy SOCKS links inside Base64 subscriptions. |
| 1288 | SOCKS version | Mark legacy v2rayN SOCKS links as SOCKS5. |
| 1289 | No protocol inference | Do not infer SOCKS4/4a from legacy format. |
| 1290 | Regression and docs | Cover direct aliases and Base64 legacy format. |


## Step 45 — HTTP/HTTPS proxy URI defaults (Steps 1291–1320, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1291 | HTTP URI | Recognize http:// as HTTP proxy. |
| 1292 | HTTPS URI | Recognize https:// as HTTP proxy over TLS. |
| 1293 | HTTP port | Apply default port 80 when omitted. |
| 1294 | HTTPS port | Apply default port 443 when omitted. |
| 1295 | HTTP TLS | Add tls=false source metadata. |
| 1296 | HTTPS TLS | Add tls=true source metadata. |
| 1297 | Explicit TLS | Allow explicit tls query to override scheme default. |
| 1298 | Username | Preserve percent-decoded username. |
| 1299 | Password | Preserve percent-decoded password as SecretString. |
| 1300 | No credentials | Permit unauthenticated HTTP proxy URLs. |
| 1301 | Explicit port | Preserve user-supplied port. |
| 1302 | Port zero | Reject explicit zero port. |
| 1303 | IPv4 | Preserve IPv4 endpoint. |
| 1304 | Hostname | Preserve hostname endpoint. |
| 1305 | IPv6 | Preserve bracketed IPv6 endpoint. |
| 1306 | Fragment | Preserve display name. |
| 1307 | Query | Preserve additional proxy query parameters. |
| 1308 | Query decoding | Percent-decode once and preserve literal plus. |
| 1309 | TLS precedence | Keep explicit tls value when present. |
| 1310 | Scheme case | Keep case-insensitive scheme handling. |
| 1311 | URL validation | Keep malformed authority/port errors. |
| 1312 | HTTP fixture | Cover port 80 and tls false. |
| 1313 | HTTPS fixture | Cover port 443 and tls true. |
| 1314 | Override fixture | Cover explicit tls=false on HTTPS. |
| 1315 | Credential fixture | Cover username/password. |
| 1316 | Runtime boundary | Do not connect to HTTP proxy. |
| 1317 | Privacy | Keep credentials in SecretString. |
| 1318 | Original URL | Preserve full source URI. |
| 1319 | Matrix | Update HTTP/HTTPS scheme coverage. |
| 1320 | Regression and docs | Add default-port and TLS tests. |


## Step 46 — Shadowsocks URI credential and authority edge cases (Steps 1321–1350, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1321 | SIP002 source | Reconfirm SIP002 URI credential encodings. |
| 1322 | Scheme case | Accept case-insensitive ss scheme. |
| 1323 | Base64 standard | Keep standard padded/unpadded decoding. |
| 1324 | Base64 URL-safe | Keep URL-safe padded/unpadded decoding. |
| 1325 | Userinfo percent encoding | Decode percent-encoded base64 padding and delimiters once. |
| 1326 | Whole payload | Keep whole-payload Base64 form. |
| 1327 | Method | Require non-empty bounded cipher/method. |
| 1328 | Password | Require non-empty bounded password. |
| 1329 | Secret controls | Reject control-bearing method/password. |
| 1330 | Password colon | Preserve colons after first method/password separator. |
| 1331 | IPv4/domain | Preserve normal endpoint parsing. |
| 1332 | IPv6 | Preserve bracketed IPv6 authority. |
| 1333 | Port | Require explicit nonzero uint16 port. |
| 1334 | Fragment | Decode display name once. |
| 1335 | Plus fragment | Preserve literal plus in fragment. |
| 1336 | Query | Preserve query parameters and duplicates. |
| 1337 | Literal plus query | Preserve literal plus in URI query values. |
| 1338 | Plugin | Keep SIP003 plugin structured parsing. |
| 1339 | Escaped plugin delimiters | Keep escaped semicolon/equal/colon/backslash behavior. |
| 1340 | Credentials | Keep method in identity and password in SecretString. |
| 1341 | Invalid empty method | Reject empty cipher. |
| 1342 | Invalid empty password | Reject empty secret. |
| 1343 | Control characters | Reject control-bearing credentials. |
| 1344 | Base64 invalid | Reject malformed Base64/UTF-8. |
| 1345 | Duplicate query | Preserve repeated OptionEntry values. |
| 1346 | Plugin duplicates | Preserve repeated plugin entries. |
| 1347 | Original URL | Preserve complete source URL. |
| 1348 | Runtime boundary | Do not instantiate cipher or plugin. |
| 1349 | Regression | Cover uppercase scheme, IPv6 and colon password. |
| 1350 | Documentation | Record SIP002 edge-case handling. |


## Step 47 — ShadowsocksR URI validation and scheme casing (Steps 1351–1380, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1351 | Scheme case | Accept case-insensitive ssr scheme. |
| 1352 | Base64 | Keep standard/URL-safe padded/unpadded outer decoding. |
| 1353 | Authority | Preserve domain/IPv4/IPv6 parsing. |
| 1354 | Server | Reject empty/whitespace/control-bearing server. |
| 1355 | Port | Require nonzero uint16. |
| 1356 | Protocol | Keep origin default for empty protocol. |
| 1357 | Method | Require non-empty method. |
| 1358 | Method bounds | Bound method length and reject controls. |
| 1359 | Obfs | Keep plain default for empty obfs. |
| 1360 | Password Base64 | Decode inner password. |
| 1361 | Password UTF-8 | Require valid UTF-8 password. |
| 1362 | Password empty | Reject empty password. |
| 1363 | Password bounds | Enforce bounded password length. |
| 1364 | Password controls | Reject control-bearing password. |
| 1365 | Delimiter | Strip exactly one trailing slash. |
| 1366 | Standard Base64 slash | Keep Base64 trailing slash intact. |
| 1367 | Query split | Preserve optional /? query. |
| 1368 | Query decode | Keep one-pass form decoding and Base64 decoding. |
| 1369 | Remarks | Decode display name. |
| 1370 | Obfs/protocol params | Preserve decoded params. |
| 1371 | Over-TLS | Preserve ot_domain/ot_path and flags. |
| 1372 | Group | Keep decoded group out of node options. |
| 1373 | Query order | Preserve repeated source option entries. |
| 1374 | Invalid method | Cover empty method. |
| 1375 | Invalid password | Cover empty/control password. |
| 1376 | Case fixture | Cover uppercase scheme. |
| 1377 | Port fixture | Cover zero/malformed port. |
| 1378 | Original URL | Preserve complete source URI. |
| 1379 | Runtime boundary | Do not activate SSR obfuscation/transport. |
| 1380 | Regression and docs | Add scheme/credential tests. |


## Step 48 — Userinfo credential preservation and AnyTLS defaults (Steps 1381–1410, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1381 | Hysteria2 auth | Treat full userinfo as auth string. |
| 1382 | Hysteria2 colon | Rejoin URL-split username/password with colon. |
| 1383 | Hysteria2 percent colon | Preserve percent-encoded colon in single component. |
| 1384 | Trojan auth | Treat full userinfo as password. |
| 1385 | Trojan colon | Preserve colon-containing password. |
| 1386 | AnyTLS auth | Treat full userinfo as password. |
| 1387 | AnyTLS colon | Preserve colon-containing password. |
| 1388 | AnyTLS default port | Apply port 443 when omitted. |
| 1389 | AnyTLS explicit port | Preserve explicit port. |
| 1390 | AnyTLS insecure | Normalize insecure=1 to boolean true. |
| 1391 | AnyTLS secure | Do not enable insecure for other values. |
| 1392 | AnyTLS peer alias | Keep peer-to-SNI behavior. |
| 1393 | Hysteria2 port | Keep default 443. |
| 1394 | Trojan port | Keep explicit port requirement. |
| 1395 | Userinfo decoding | Percent-decode credentials once. |
| 1396 | Empty auth | Preserve protocol-specific empty-auth validation. |
| 1397 | Secret safety | Keep combined auth in SecretString. |
| 1398 | URL authority | Keep host/IPv6 parsing unchanged. |
| 1399 | Query retention | Preserve original query values. |
| 1400 | Fragment | Preserve display name. |
| 1401 | Realm mode | Keep separate token/query auth handling. |
| 1402 | TUIC | Keep UUID/password split semantics distinct. |
| 1403 | SOCKS/HTTP | Keep username/password split semantics. |
| 1404 | Regression | Cover raw colon in Hysteria2/Trojan/AnyTLS. |
| 1405 | Regression | Cover percent-encoded colon. |
| 1406 | Regression | Cover AnyTLS default port. |
| 1407 | Regression | Cover AnyTLS insecure option. |
| 1408 | Compatibility | Follow current v2rayN full-UserInfo behavior. |
| 1409 | Runtime boundary | Do not attempt protocol authentication. |
| 1410 | Documentation | Record credential semantics and defaults. |


## Step 49 — NaiveProxy HTTPS/QUIC URI semantics (Steps 1411–1440, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1411 | Upstream source | Audit NaiveFmt and its URI/userinfo tests. |
| 1412 | HTTPS scheme | Recognize naive+https. |
| 1413 | QUIC scheme | Recognize naive+quic. |
| 1414 | Default port | Apply 443 when omitted. |
| 1415 | Explicit port | Preserve explicit port. |
| 1416 | Transport metadata | Distinguish HTTPS and QUIC schemes. |
| 1417 | QUIC flag | Add naive_quic=true for naive+quic. |
| 1418 | Userinfo split | Split raw userinfo before percent decoding. |
| 1419 | Username | Preserve username when colon separator exists. |
| 1420 | Password | Preserve password in SecretString. |
| 1421 | Single userinfo | Treat one component as password, not username. |
| 1422 | Encoded colon | Keep percent-encoded colon inside a single component. |
| 1423 | Password colon | Preserve colon-containing password after first separator. |
| 1424 | Padding | Preserve padding query option. |
| 1425 | Insecure concurrency | Parse positive insecure-concurrency as numeric option. |
| 1426 | Invalid concurrency | Preserve raw invalid/zero value without enabling feature. |
| 1427 | Fragment | Preserve display name. |
| 1428 | Query | Preserve other URI query parameters. |
| 1429 | Percent encoding | Decode values once and preserve literal plus. |
| 1430 | Scheme casing | Keep case-insensitive scheme handling. |
| 1431 | Host | Preserve hostname/IPv6. |
| 1432 | Port zero | Reject explicit zero. |
| 1433 | Credentials | Preserve empty/malformed auth according to parser boundaries. |
| 1434 | HTTPS fixture | Cover user/pass and port default. |
| 1435 | QUIC fixture | Cover user/pass, QUIC flag and concurrency. |
| 1436 | Single component fixture | Cover password-only userinfo. |
| 1437 | Encoded colon fixture | Cover encoded separator. |
| 1438 | Adapter boundary | Do not claim destination Naive engine support. |
| 1439 | Runtime boundary | Do not connect or test endpoint. |
| 1440 | Documentation | Record URI and userinfo behavior. |


## Step 50 — Juicity URI schema and TLS options (Steps 1441–1470, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1441 | Official source | Audit Juicity README/link and client config. |
| 1442 | URI shape | Parse uuid:password@host:port. |
| 1443 | UUID | Require canonical UUID syntax. |
| 1444 | Password | Require non-empty password. |
| 1445 | Identity | Store UUID in identity. |
| 1446 | Secret | Store password in SecretString. |
| 1447 | Port | Require explicit nonzero uint16 port. |
| 1448 | Congestion default | Default congestion_control to bbr. |
| 1449 | BBR | Accept bbr. |
| 1450 | Cubic | Accept cubic. |
| 1451 | NewReno | Accept new_reno. |
| 1452 | Unknown congestion | Reject unsupported congestion controller. |
| 1453 | SNI | Preserve sni. |
| 1454 | Peer alias | Map peer to sni when explicit sni is absent. |
| 1455 | SNI precedence | Explicit non-empty sni wins over peer. |
| 1456 | Allow insecure | Validate allow_insecure as 0/1. |
| 1457 | Secure default | Normalize missing/0 to insecure=false. |
| 1458 | Insecure | Normalize 1 to insecure=true. |
| 1459 | Certificate pin | Preserve pinned_certchain_sha256. |
| 1460 | Base64 pin | Accept Base64 32-byte digest. |
| 1461 | URL-safe pin | Accept URL-safe Base64 32-byte digest. |
| 1462 | Hex pin | Accept 64-character hexadecimal digest. |
| 1463 | Invalid pin | Reject malformed digest. |
| 1464 | Query | Preserve other source query fields and repeats. |
| 1465 | Percent encoding | Decode values once and preserve literal plus. |
| 1466 | Fragment | Preserve display name. |
| 1467 | IPv6 | Preserve bracketed IPv6 authority. |
| 1468 | Runtime boundary | Do not connect or verify certificate chain. |
| 1469 | Regression | Cover credentials, defaults, pin and aliases. |
| 1470 | Documentation | Record exact Juicity link behavior. |


## Step 51 — Share-link list BOM/CRLF and Base64 subscription robustness (Steps 1471–1500, 2026-12-20)

**Status:** implementation and regression coverage committed; local maintainer verification pending.

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1471 | UTF-8 BOM | Strip BOM at beginning of first line. |
| 1472 | Per-line BOM | Strip BOM at beginning of later lines. |
| 1473 | Detection | Apply BOM handling during scheme detection. |
| 1474 | Parseability | Apply BOM handling during parseable-link checks. |
| 1475 | Import | Apply BOM handling before parsing each line. |
| 1476 | Base64 decoded BOM | Recognize decoded payload with BOM. |
| 1477 | Base64 outer BOM | Keep outer BOM stripping before Base64 detection. |
| 1478 | CRLF | Support CRLF line endings. |
| 1479 | LF | Support LF line endings. |
| 1480 | Blank lines | Ignore empty lines. |
| 1481 | Comments | Ignore full-line # comments. |
| 1482 | Comment numbering | Keep original line numbers in diagnostics. |
| 1483 | Base64 whitespace | Remove ASCII whitespace from encoded subscription. |
| 1484 | Standard Base64 | Support standard padded Base64. |
| 1485 | Standard unpadded | Support standard unpadded Base64. |
| 1486 | URL-safe Base64 | Support URL-safe padded Base64. |
| 1487 | URL-safe unpadded | Support URL-safe unpadded Base64. |
| 1488 | UTF-8 | Require valid UTF-8 decoded text. |
| 1489 | Scheme detection | Require at least one supported scheme after decoding. |
| 1490 | Resource limit | Retain 32 MiB Base64 subscription predecode cap. |
| 1491 | Input limit | Retain ImportOptions max_input_bytes enforcement. |
| 1492 | Mixed links | Preserve mixed protocol lists. |
| 1493 | Unsupported lines | Keep per-line skipped diagnostics. |
| 1494 | Import counts | Count parsed and skipped entries accurately. |
| 1495 | Detection confidence | Cover plain and Base64 list confidence. |
| 1496 | Source metadata | Preserve list vs Base64 subscription source format. |
| 1497 | No remote fetch | Do not fetch subscription URLs. |
| 1498 | Regression | Cover BOM and CRLF in plain lists. |
| 1499 | Regression | Cover BOM and CRLF inside Base64 subscription. |
| 1500 | Documentation | Record line-list and Base64 behavior. |


## Local compiler-feedback corrections — 2026-12-21

Applied the maintainer's reported compile/Clippy corrections in two focused commits:

- Share-link parser: preserve the optional legacy SOCKS fragment as Option<&str>, import the public DetectionConfidence API used by detection tests, and assert the current DetectionResult.confidence field rather than the removed certainty field. Commit: 99bed0eb.
- sing-box structured importer: group the HTTP-client version predicate before combining it with the Apple-engine restrictions, and remove the unused ACME DNS-01 local field list. Commit: 4a50819a.

These are compile/API/style corrections only; no format acceptance rules were relaxed. Maintainer verification is pending. Re-run formatting, focused share-link and structured tests, workspace all-target/all-feature tests, and warning-denied workspace Clippy before marking the affected steps verified.


## Maintainer feedback follow-up — URI regression tests and Clippy (2026-12-21)

The next local run exposed assertions that treated `option_entries` as query-only even though URI normalization intentionally appends derived defaults and convenience aliases. Updated those regressions to select and verify the original source keys while retaining their repeated values and order. The scheme-alias fixtures now provide the required Realm path and authentication instead of using incomplete Realm URLs. The Hysteria v1 fixture explicitly verifies that the source `insecure=0` value remains preserved. Shadowsocks repeated-plugin coverage now asserts the two original `plugin` entries independently of the derived plugin metadata.

Clippy follow-up: moved `DetectionConfidence` into the test module, adopted char-array patterns, simplified the sing-box OpenVPN DNS predicate, collapsed the nested route-data check, removed an unused origin-CA TLS validator, simplified the ACME/Tailscale boolean expressions, and removed a needless SIP008 test borrow. Commits: 701da90e, eb7b830e, 90eeee0b, ac88fc11, 22d21716, 3faab92a. No source query entries are discarded and no sing-box validation constraints were relaxed. Maintainer verification remains pending.


### 2026-12-21 URI path preservation correction

The maintainer's focused run showed that `url::Url::path()` reports `/` even when an authority-only URI omits a path. Source-native path retention now inspects the original URI text, stores only non-root paths exactly as supplied (including percent-encoding), and leaves both omitted and explicit root paths absent. Added regression coverage for the explicit-root case. Commits: `7c0fa039` and `c30e37d4`. Maintainer verification is pending.


## Maintainer feedback follow-up — sing-box root-section validation (2026-12-21)

The six workspace failures were traced to a mixture of invalid fixtures and one missing documented sentinel:

- Route fixture no longer combines `default_interface` with `default_network_strategy`; the v1.14.11 documentation explicitly marks them conflicting.
- DNS fixture now uses the current HTTPS server form rather than an incomplete legacy address-only shape.
- Root archive fixture now supplies the required ACME domain, HTTP-client tag, and supported network-namespace tag/path fields.
- Certificate-provider archive fixture now supplies the ACME domain and Tailscale endpoint required by their respective schemas.
- ACME DNS-01 propagation timeout accepts the documented exact string `-1` sentinel; other duration fields retain strict Go-duration validation.
- Service validation now checks type-specific allowlists and field types for the currently covered API, Resolved and SSM API subset, while retaining type/tag-only envelopes for Hysteria Realm, DERP, OOM killer and USB/IP services. Duplicate tags and unknown fields remain rejected. This is a partial nested-schema increment, not complete service coverage.

Implementation and regression commits: `2f3c3320`, `44424060`, `e2d6b5ba`. External schema references: [Route](https://sing-box.sagernet.org/configuration/route/), [DNS Server](https://sing-box.sagernet.org/configuration/dns/server/), [ACME DNS-01 Challenge](https://sing-box.sagernet.org/configuration/shared/dns01_challenge/), [API service](https://sing-box.sagernet.org/configuration/service/api/), [Resolved service](https://sing-box.sagernet.org/configuration/service/resolved/), and [SSM API service](https://sing-box.sagernet.org/configuration/service/ssm-api/). Maintainer formatting, focused tests, workspace tests and warning-denied Clippy are pending; do not mark the affected steps verified until the maintainer reports clean local results.


## HTTP/3 client regression follow-up — 2026-12-21

Maintainer's failing negative case exposed that the shared HTTP client validator accepted HTTP/2 tuning fields with `version: 3`. Upstream defines HTTP/3 as replacing HTTP/2 fields with QUIC fields. Validation now rejects HTTP/2 fields for version 3; the Cloudflare Origin CA fixture was corrected to use QUIC-only fields. Commits: `333117b9`, `7a4ddfbe`. Maintainer reports focused and full-workspace tests passed.


## HTTP/3 client fixture correction — 2026-12-21

The maintainer's next workspace run exposed an invalid shared-registry fixture: its `version: 3` client combined HTTP/2 `idle_timeout` / `max_concurrent_streams` with QUIC fields. The fixture now uses QUIC-only fields, asserts the archived QUIC setting, and includes a negative case rejecting HTTP/2 fields for version 3. The upstream notes were corrected to state that HTTP/3 replaces HTTP/2 fields. Commits: `994a2180`, `9bf48d8d`, `22c17606`. The maintainer reports the focused structured test, full workspace all-target/all-feature tests, formatting and warning-denied Clippy passed.


## Deferred preliminary mobile work — Step 52 (Steps 1501–1530)

**Status:** implementation and regression work completed; the maintainer confirmed focused tests, full-workspace tests, formatting and warning-denied Clippy passed. Deferred from the active roadmap until Mihomo, sing-box (both version tracks), and Xray core coverage is complete. This does not mean the mobile-format roadmap is complete.

Scope: complete a source-backed audit of the existing NapsternetV NPVS Gen-1/Gen-2 creator-passphrase decoder before widening mobile-format claims. Preserve the current fail-closed boundary: no AppKey recovery, recipient-private-key unlock, producer-signature bypass, or device-lock bypass. The 30 acceptance checks are:

| Step | Scope | Acceptance focus |
|---:|---|---|
| 1501 | Evidence pin | Reconfirm the maintained MIT NPVS format reference and exact documented generations. |
| 1502 | Generation marker | Validate supported NPVS generation markers independently of file extensions. |
| 1503 | Header length | Enforce bounded, overflow-safe header framing. |
| 1504 | Gen-1 metadata | Validate the JSON header and creator-passphrase metadata shape. |
| 1505 | Gen-1/Gen-2 KDF | Validate PBKDF2-HMAC-SHA256 and enforce a documented importer work ceiling distinct from source-format validity. |
| 1506 | Gen-1 salt | Require the documented 16-byte salt. |
| 1507 | Gen-1 wrapped key | Validate nonce plus authenticated wrapped-DEK length. |
| 1508 | Gen-1 body | Validate nonce, declared ciphertext length and exact trailer boundary. |
| 1509 | Gen-1 AAD | Confirm header bytes are authenticated as associated data. |
| 1510 | Gen-1 password | Cover wrong-password and authentication failure behavior without exposing secrets. |
| 1511 | Gen-2 metadata version | Reject unknown metadata versions before key derivation. |
| 1512 | Gen-2 key method | Support only creator-passphrase method 1; distinguish method 0 recipient-private-key and method 2 AppKey diagnostics. |
| 1513 | Recipient table | Validate count, fixed record size and all offset arithmetic. |
| 1514 | Gen-2 KDF | Validate PBKDF2 iteration and salt constraints. |
| 1515 | Gen-2 wrapped key | Validate wrapped DEK framing and authentication. |
| 1516 | Metadata length | Enforce minimum and exact header metadata boundary. |
| 1517 | Metadata AAD | Verify the exact prefix is authenticated as metadata AAD. |
| 1518 | Content identifier | Validate the field-table content identifier boundary. |
| 1519 | Field table count | Enforce bounded record count and complete consumption. |
| 1520 | Field flags | Reject unknown record flags. |
| 1521 | Field sequence | Reject duplicate sequence IDs. |
| 1522 | Field ciphertext | Validate sealed length and per-field authentication. |
| 1523 | Field KDF | Confirm per-field HKDF context and sequence binding. |
| 1524 | Field AAD | Confirm content ID, sequence and plaintext length binding. |
| 1525 | Config sentinel | Require and validate the designated configuration record. |
| 1526 | Substitution | Bound recursion and prevent reserved numeric config fields being substituted. |
| 1527 | Marker decoding | Validate `npvs1:` Base64/UTF-8 decoding and length limits. |
| 1528 | Metadata archive | Preserve decrypted policy/lock metadata without treating it as enforceable runtime policy. |
| 1529 | Trailing data | Verify documented optional trailer semantics; reject all other trailing bytes. |
| 1530 | Regression/docs | Add missing synthetic positive/negative/boundary tests and update matrix/status/research notes. |

The audit must distinguish format facts from implementation assumptions. Any unresolved signature/digest semantics remain explicitly unsupported; do not silently discard or claim verification of them.


### Step 52 progress — NPVS unlock-method distinction (2026-12-21)

Pinned the maintained MIT NPVS developer guide at commit `7c2c37460eef62aa3ead5c8b5025eb577d816be4`. Its Gen-2 v5 method byte is 0 for recipient-private-key, 1 for creator passphrase, and 2 for AppKey. The importer supports method 1 only; method 0 and 2 now have distinct diagnostics and cannot trigger password fallback. Implementation/test commit: `4f1669a5`. This is one targeted increment in Steps 1501–1530; remaining structural and cryptographic audit checks are still in progress.


### Step 52 progress — bounded NPVS passphrase KDF (2026-12-21)

The importer keeps a 2,000,000-iteration local PBKDF2 work ceiling (below the maintained reference inspector's 10,000,000 structural ceiling). Exceeding the importer limit now returns `ResourceLimitExceeded` during password-method preflight instead of being mislabeled as malformed/unsupported; zero iterations remain invalid. Added a synthetic Gen-2 preflight and helper-boundary regression. Commits: `e2db3da4`, `ae0d480a`. The maintainer subsequently confirmed focused and full-workspace tests passed.


### Step 52 progress — NPVS Gen-2 authentication and framing tests (2026-12-21)

Added synthetic regressions for metadata and per-field AEAD tampering, nonzero NPF flags, duplicate sequence IDs, and post-record trailer lengths (0 and 32 accepted; 31 rejected). The 32-byte trailer's semantics remain unverified. Commits: `abd9824d`, `8013664f`. The maintainer subsequently confirmed focused and full-workspace tests, formatting and warning-denied Clippy passed.


### Mihomo batch 1 compiler correction — 2026-12-21

Corrected three Rust character-literal mistakes in the CR/LF compatibility paths for Hysteria auth control-character handling, VLESS encryption key decoding, and AmneziaWG v3 header-protection-key decoding. The intended behavior is unchanged: accept CR and LF exactly where the pinned Go Base64 decoder ignores them; do not broaden acceptance to spaces or other whitespace. Commit: `bafc42994da62066b648196ff4208ce2c65f40cc`. This is a compile correction only. Focused tests, formatting, full workspace tests, warning-denied Clippy and native Mihomo validation remain pending maintainer execution.


## Mihomo-only completion batch 2 — 30 AmneziaWG field-level checks

This batch continues the Mihomo v1.19.34 audit. It must be completed before moving to sing-box. Source pins: Mihomo tag `v1.19.34`; its `go.mod` pins `github.com/metacubex/amneziawg-go v0.0.0-20260908071407-0c1c6f40ecd7`. The legacy and v3 generators are different parsers and must not be merged into one grammar.

| Check | Coverage | Status |
|---|---|---|
| M2-01 | Legacy I1 tag parsing and empty-value behavior | Implemented; maintainer verified 2026-12-22 |
| M2-02 | Legacy I2 tag parsing | Implemented; maintainer verified 2026-12-22 |
| M2-03 | Legacy I3 tag parsing | Implemented; maintainer verified 2026-12-22 |
| M2-04 | Legacy I4 tag parsing | Implemented; maintainer verified 2026-12-22 |
| M2-05 | Legacy I5 tag parsing | Implemented; maintainer verified 2026-12-22 |
| M2-06 | v3 I1 obfuscation-chain grammar | Implemented; maintainer verified 2026-12-22 |
| M2-07 | v3 I2 obfuscation-chain grammar | Implemented; maintainer verified 2026-12-22 |
| M2-08 | v3 I3 obfuscation-chain grammar | Implemented; maintainer verified 2026-12-22 |
| M2-09 | v3 I4 obfuscation-chain grammar | Implemented; maintainer verified 2026-12-22 |
| M2-10 | v3 I5 obfuscation-chain grammar | Implemented; maintainer verified 2026-12-22 |
| M2-11 | Legacy I1-I5 independent field admission and sparse-slot behavior | Implemented; maintainer verified 2026-12-22 |
| M2-12 | v3 I1-I5 sparse slot preservation | Implemented; maintainer verified 2026-12-22 |
| M2-13 | Legacy J1 tag parsing | Implemented; maintainer verified 2026-12-22 |
| M2-14 | Legacy J2 tag parsing | Implemented; maintainer verified 2026-12-22 |
| M2-15 | Legacy J3 tag parsing | Implemented; maintainer verified 2026-12-22 |
| M2-16 | Legacy J1-J3 independent field admission and sparse-slot behavior | Implemented; maintainer verified 2026-12-22 |
| M2-17 | Legacy static-byte tag: 0x/0X and odd-hex normalization | Implemented; maintainer verified 2026-12-22 |
| M2-18 | v3 static-byte tag: lowercase 0x, nonempty even-length hex | Implemented; maintainer verified 2026-12-22 |
| M2-19 | Legacy packet-counter tag: no argument and uniqueness | Implemented; maintainer verified 2026-12-22 |
| M2-20 | Timestamp tag: uniqueness and legacy/v3 output widths | Implemented; maintainer verified 2026-12-22 |
| M2-21 | Random-byte tag and per-generator size bounds | Implemented; maintainer verified 2026-12-22 |
| M2-22 | Random-character tag and source alphabet semantics | Implemented; maintainer verified 2026-12-22 |
| M2-23 | Random-digit tag and decimal output semantics | Implemented; maintainer verified 2026-12-22 |
| M2-24 | Legacy wait-timeout tag and 5,000 ms boundary | Implemented; maintainer verified 2026-12-22 |
| M2-25 | v3 dynamic data, Base64 data-string and data-size tags | Implemented; maintainer verified 2026-12-22 |
| M2-26 | Unsupported tags, malformed delimiters, extra arguments and ignored trailing text | Implemented; maintainer verified 2026-12-22 |
| M2-27 | Tag-count, per-tag and aggregate generated-size resource limits | Implemented; maintainer verified 2026-12-22 |
| M2-28 | Jc source integer width, nonnegative behavior and importer resource policy | Implemented; maintainer verified 2026-12-22 |
| M2-29 | Jmin/Jmax source bounds, ordering, equal-range and zero-count edges | Implemented; maintainer verified 2026-12-22 |
| M2-30 | S1-S4 uint16 bounds, message-size ceilings and effective-size collisions | Implemented; maintainer verified 2026-12-22 |

The generator parser work is in commits `be4bcdd1`, `878680ab`, `1dda899f`, `da637fd8` and `f4e12042`. It deliberately applies bounded, strict parsing rather than inheriting upstream panic/ignored-input behavior: negative lengths, unsupported tags, malformed syntax, excess arguments, non-whitespace trailing text and oversized aggregate generated packets are rejected. Legacy I/J fields are parsed independently and appended in the fixed I1-I5/J1-J3 emission order; gaps are accepted. V3 I fields are likewise independently admitted in their fixed slot order. Do not mark M2 verified until the maintainer runs focused tests, formatting, workspace tests, warning-denied Clippy and native Mihomo validation.


### Mihomo batch 2 numeric audit progress — 2026-12-21

Completed M2-28 through M2-30 against the pinned v1.19.34 dependency:

- Jc is an integer count (legacy UAPI parses an int and rejects negative counts; v3 parses uint32). The importer applies a 4,096-packet resource ceiling.
- Jmin/Jmax are checked as an ordered range. Legacy equality with a nonzero Jc causes upstream to increment Jmax before range generation; the importer accounts for that edge at its configured size ceiling. The v3 UAPI parses uint32 values but does not validate min/max ordering; the importer rejects reversed ranges when `jc > 0`, but accepts them when `jc == 0` because `JunkPackets` does not read either bound when the generation count is zero.
- S1-S4 are uint16 in v3. When a nonzero header-protection key is configured, every padding must be at least 12 bytes. Legacy validation checks the effective packet lengths (148+S1, 92+S2, 64+S3, 32+S4) against MaxSegmentSize and requires those four lengths to be distinct.
- MaxSegmentSize is target-dependent in the pinned dependency: 65,535 bytes for default/Android, 2,016 for Windows, and 1,700 for iOS. The importer now uses the corresponding compile target value, also applies its generated-junk resource ceilings, and bounds effective packet sizes for v3 as a safety rule.

Implementation commits: `f5773431`, `2d5f4aea`, `89794c30`, `5b46e128`, `6f9027e1`. Verification remains pending maintainer execution.


### Mihomo batch 2 edge-case follow-up — 2026-12-21

The numeric implementation was tightened after checking the exact UAPI paths:

- The importer applies a 1 MiB upper bound to `Jc × effective Jmax` (including the legacy equal-bound increment) in addition to the 4,096 count and per-packet ceilings.
- V3 header-protection padding enforcement is activated only when the decoded 32-byte key is nonzero. An all-zero key is treated as disabled by the pinned device implementation and does not require S1-S4 >= 12.
- Target-specific segment sizes are taken from the pinned dependency's build-tagged constants; boundary tests calculate limits for the actual Rust test target.

Follow-up commits: `af304ded`, `3d7216ba`, `a7621a19`, `f2bfe5d2`, `e8f77d75`, `7791f283`. M2 remains locally unverified.


### Mihomo batch 2 source-contract correction — 2026-12-22

A deeper read of the exact pinned legacy UAPI corrected two compatibility assumptions:

- Legacy `device_v1/uapi.go` handles each `i1`-`i5` and `j1`-`j3` key independently. For every nonempty value it parses a generator and calls `AppendGenerator`; there is no field-index contiguity check. Mihomo emits the fields in fixed numeric order, so sparse values such as only `i5`, only `j2`, or `i1` plus `i3` are valid. The importer now accepts these rather than rejecting them.
- Mihomo's tagged `AmneziaWGOption.Version` comment and runtime branch are explicit: exactly version 3 selects the v3 device; every other integer selects the legacy device. The importer previously rejected values outside 0–3, which did not match that dispatch. It now mirrors the exact branch and tests versions 4 and -1 as legacy selections. Version-dependent field grammars still use the legacy/v3 split and the v1.x/v2+ H1-H4 range rules.

Pinned evidence: `MetaCubeX/mihomo/adapter/outbound/wireguard.go` at `v1.19.34`; `MetaCubeX/amneziawg-go/device_v1/uapi.go` at `0c1c6f40ecd7`, where the individual I/J cases call `AppendGenerator` without checking preceding indices.

Implementation commits: `15c09ad8`, `053098ee`, `927655e5`, `b6071857`, `4f0c505b`, `eca7a39d`. Focused tests and full maintainer verification are pending.

## Mihomo-only completion batch 3 — 30 TLSMirror traffic-generator checks

This batch closes the explicit Step 45 nested TLSMirror traffic-generator gap against Mihomo v1.19.34. The pinned source is `adapter/outbound/tlsmirror.go`, `adapter/outbound/vmess.go`, and `transport/tlsmirror/{config,traffic,conn}.go`.

| Check | Coverage | Status |
|---|---|---|
| M3-01 | TLSMirror primary-key standard Base64 CR/LF compatibility and exact 32-byte length | Implemented; maintainer verified 2026-12-22 |
| M3-02 | Top-level defer time fields as unsigned 64-bit nanoseconds | Implemented; maintainer verified 2026-12-22 |
| M3-03 | Top-level time maximum-duration and addition-overflow safety | Implemented; maintainer verified 2026-12-22 |
| M3-04 | Embedded traffic generator object/steps schema and unknown-key rejection | Implemented; maintainer verified 2026-12-22 |
| M3-05 | Missing/empty steps disable the generator without imposing carrier ALPN constraints | Implemented; maintainer verified 2026-12-22 |
| M3-06 | Step-count resource bound | Implemented; maintainer verified 2026-12-22 |
| M3-07 | Step field allowlist and optional name validation | Implemented; maintainer verified 2026-12-22 |
| M3-08 | Required non-empty request host | Implemented; maintainer verified 2026-12-22 |
| M3-09 | Domain, IPv4, bracketed IPv6 and IDN host validation | Implemented; maintainer verified 2026-12-22 |
| M3-10 | Host-with-port semantics and port bounds | Implemented; maintainer verified 2026-12-22 |
| M3-11 | Path type, length, control characters and origin-form constraints | Implemented; maintainer verified 2026-12-22 |
| M3-12 | OPTIONS asterisk-form request target | Implemented; maintainer verified 2026-12-22 |
| M3-13 | HTTP method token validation and empty-method default | Implemented; maintainer verified 2026-12-22 |
| M3-14 | Header-list shape and count bound | Implemented; maintainer verified 2026-12-22 |
| M3-15 | Header item allowlist and HTTP token names | Implemented; maintainer verified 2026-12-22 |
| M3-16 | Single-value and multi-value header shapes | Implemented; maintainer verified 2026-12-22 |
| M3-17 | Header value control-character/injection rejection | Implemented; maintainer verified 2026-12-22 |
| M3-18 | Preserve the complete TLSMirror object, simultaneous value/values fields and header order in the imported node | Implemented; maintainer verified 2026-12-22 |
| M3-19 | Connection-ready, connection-recall-exit, H2 download, transport-padding and sequence-watermarking flags using Mihomo weak-bool decoding (bool or integer zero/nonzero) | Implemented; prior maintainer verification 2026-12-22; 2026-12-27 source-audit correction awaits rerun |
| M3-20 | Per-step wait-time schema and duration overflow | Implemented; maintainer verified 2026-12-22 |
| M3-21 | Next-step sequence shape and candidate-count bound | Implemented; maintainer verified 2026-12-22 |
| M3-22 | Candidate field allowlist | Implemented; maintainer verified 2026-12-22 |
| M3-23 | Positive int32 candidate weights | Implemented; maintainer verified 2026-12-22 |
| M3-24 | int32 total-weight overflow prevention | Implemented; maintainer verified 2026-12-22 |
| M3-25 | Zero-based goto-location bounds | Implemented; maintainer verified 2026-12-22 |
| M3-26 | Sequential fallback, valid self-loop and empty next-step behavior | Covered by source-compatible acceptance; local verification pending |
| M3-27 | Carrier ALPN restricted to empty, h2 or http/1.1 when steps are active | Implemented; maintainer verified 2026-12-22 |
| M3-28 | Resolve effective ALPN from top-level or nested TLS options | Implemented; maintainer verified 2026-12-22 |
| M3-29 | VMess security-mode exclusivity across ShadowTLS, Restls, JLS, REALITY and TLSMirror | Implemented; maintainer verified 2026-12-22 |
| M3-30 | Resource ceilings for steps, headers, header values, candidates, ALPN entries and nested strings | Implemented; maintainer verified 2026-12-22 |

The 256-item collection limits and string-size limits are importer resource policy, not upstream schema maxima. The runtime accepts empty `steps` by building no traffic generator. A configured generator only supports the selected ALPN values `h2`, `http/1.1`, or no ALPN; other negotiated protocols make the runtime transport fail. Weighted candidates must be positive and target an existing zero-based step. All M3 changes await maintainer-side focused tests, formatting, workspace tests, warning-denied Clippy and native Mihomo validation.


Batch 3 code commits: `25fd8763`, `570f7e46`, `51b6d312`, `809a8aba`, `ea097a81`, `dfd82f37`, `2af3d2cb`, `efaad056`, `38f6a83f`, `3b83d2ee`, `25f96f83`, `c9d29219`, `9ebb3e56`, `3701bb56`, `cbabd3da`, `a773837e`, `42a9410f`, `8b1dfae3`.

The complete validated `tlsmirror-opts` object is now stored as `tlsmirror_opts` on the imported node; validation no longer silently drops it. VMess security-mode counting now rejects any combination of ShadowTLS, Restls, JLS, REALITY and TLSMirror, not only combinations involving TLSMirror. Active traffic generators also cap ALPN lists at 32 entries and TLSMirror primary-key strings at 256 bytes. These are importer limits. M3 is implementation-complete but unverified locally.


Maintainer verification follow-up — 2026-12-22: the first post-pull workspace run reported 15 Mihomo test failures and 17 warning-denied Clippy findings. The failure clusters exposed an H2 transport-selector collision, an outdated WebSocket fixture that omitted the required network selector, null WebSocket header handling, XHTTP download client-certificate validation leaking into TLS-disabled settings, top-level WireGuard pre-shared-key validation leaking into multi-peer mode, and numeric WireGuard fields being stringified. Follow-up commits 4a2b7e6b, a45b90f3 and d5185211 address those implementation defects; c4ca4321, 395e050d and 7ac28cd8 correct YAML fixtures and assertions. The maintainer must rerun focused Mihomo tests, fmt, workspace tests, Clippy and native Mihomo validation. Do not mark batches 4–6 verified until a clean rerun is reported.



**M3 weak-bool source-audit correction (2026-12-27):** `adapter/parser.go` enables `WeaklyTypedInput` for all Mihomo outbound structs, and `common/structure.Decoder.decodeBool` accepts booleans plus signed/unsigned integer zero/nonzero values. The TLSMirror source fields `SequenceWatermarkingEnabled`, `TransportLayerPadding.Enabled`, and the three traffic-step flags are bools; the importer had required YAML booleans. These checks now use the shared weak-bool decoder while still rejecting string values such as `yes`/`'true'`. Added integer-value regressions for top-level, nested and per-step flags. Source: `adapter/parser.go`, `common/structure/structure.go`, `adapter/outbound/tlsmirror.go` at v1.19.34. Commits: `4334fe4a`, `9ab86ccd`, `e38f0e14`. Local Rust verification remains pending.
## Mihomo-only completion batch 4 — 30 common transport checks

This batch audits the v1.19.34 HTTP, HTTP/2, gRPC and WebSocket option structs and their transport construction paths. It corrects importer behavior where the source runtime has defaults or precedence rules that differ from the earlier validator.

| Check | Coverage | Status |
|---|---|---|
| M4-01 | Empty HTTP method follows source GET default | Implemented; maintainer verified 2026-12-22 |
| M4-02 | Non-empty HTTP method must be a bounded HTTP token | Implemented; maintainer verified 2026-12-22 |
| M4-03 | HTTP `path` is `[]string`: accept sequence form and reject scalar-string coercion | Implemented; prior maintainer verification 2026-12-22; 2026-12-27 source-audit correction awaits rerun |
| M4-04 | Empty/null HTTP path list follows source / default | Implemented; maintainer verified 2026-12-22 |
| M4-05 | HTTP path count and string-size bounds | Implemented; maintainer verified 2026-12-22 |
| M4-06 | HTTP * request target is admitted only with OPTIONS | Implemented; maintainer verified 2026-12-22 |
| M4-07 | HTTP header-map count and token-name validation | Implemented; maintainer verified 2026-12-22 |
| M4-08 | HTTP header scalar and string-sequence value forms | Implemented; maintainer verified 2026-12-22 |
| M4-09 | Empty header value lists are inert; null option objects/maps/lists use source defaults | Implemented; maintainer verified 2026-12-22 |
| M4-10 | HTTP header values reject CR/LF/control injection and oversized values | Implemented; maintainer verified 2026-12-22 |
| M4-11 | HTTP Host values validate host/port syntax while allowing IDN | Implemented; maintainer verified 2026-12-22 |
| M4-12 | Preserve complete HTTP options and ordered path/header value arrays | Implemented; maintainer verified 2026-12-22 |
| M4-13 | WebSocket options require network: ws; omitted network defaults to TCP upstream | Implemented; maintainer verified 2026-12-22 |
| M4-14 | WebSocket path size/control and URL path/fragment escape validation | Implemented; maintainer verified 2026-12-22 |
| M4-15 | Parse WebSocket path-query ed override using form decoding | Implemented; maintainer verified 2026-12-22 |
| M4-16 | First ed value wins; successful override removes every ed pair | Implemented; maintainer verified 2026-12-22 |
| M4-17 | Percent-encoded ed keys/values and Go-compatible sorted query re-encoding | Implemented; maintainer verified 2026-12-22 |
| M4-18 | Invalid/empty ed values retain the original path and configured early-data fields | Implemented; maintainer verified 2026-12-22 |
| M4-19 | WebSocket header names/values, count and size validation | Implemented; maintainer verified 2026-12-22 |
| M4-20 | WebSocket Host override supports IDN and valid port forms | Implemented; maintainer verified 2026-12-22 |
| M4-21 | Early-data header name is a token; configured max-early-data is bounded | Implemented; maintainer verified 2026-12-22 |
| M4-22 | Both HTTP-upgrade flags are typed; FastOpen remains preserved even when source runtime ignores it without upgrade | Implemented; maintainer verified 2026-12-22 |
| M4-23 | Preserve full raw ws-opts while emitting normalized path/ed/eh projections | Implemented; maintainer verified 2026-12-22 |
| M4-24 | gRPC options require network: grpc | Implemented; maintainer verified 2026-12-22 |
| M4-25 | gRPC service name is bounded/control-free and retains source path semantics | Implemented; maintainer verified 2026-12-22 |
| M4-26 | gRPC user-agent is a bounded safe HTTP header value | Implemented; maintainer verified 2026-12-22 |
| M4-27 | Ping interval is bounded to a safe unsigned seconds range before duration conversion | Implemented; maintainer verified 2026-12-22 |
| M4-28 | Max-connections/min-streams/max-streams may coexist; preserve source runtime precedence | Implemented; maintainer verified 2026-12-22 |
| M4-29 | Reject unsupported grpc-mode; archive http-upgrade-opts without inventing a Mihomo transport | Implemented; maintainer verified 2026-12-22 |
| M4-30 | Require network: h2; `host` is `[]string` (scalar rejected); preserve list/order, apply www.example.com empty-list default and validate path | Implemented; prior maintainer verification 2026-12-22; 2026-12-27 source-audit correction awaits rerun |

Explicit null option objects and scalar/map/slice fields are treated as their Go zero values where the source does so. The complete raw HTTP/WS/gRPC/H2 option objects are retained, while normalized projections omit null scalar values. Batch 4 implementation commits: 342db88d, 303010bf, bca12e39, 2f36aad5, e6d7b5ba, 9cbca7a0, 14b9483b, a943ce5a, 1f62dd4e, 268d463e, 887ec344, 866bd7f1, 739ca3c3, 5ecb4b54, ed56acd9, 414f6546, 23fb5a44, c3ebfa2d, 9a8393a5, 7e1fdcb3, 15c39f77, 6b33d68e, 24e3684a, 87cc6600, 0ce1021f, c2996eb1, 61049626, e1587e9e, 4b10721e, 6a2e253a, 0e403efb. Follow-up regression fixes: 4a2b7e6b, a45b90f3, d5185211, 07033581, 2d450926.

M4 implementation is complete at code/documentation level. Focused tests, fmt, full workspace tests, warning-denied Clippy and native Mihomo validation remain pending maintainer execution.




**M4 slice-decoder source-audit correction (2026-12-27):** pinned `adapter/outbound/vmess.go` declares both `HTTPOptions.Path` and `HTTP2Options.Host` as `[]string`. `common/structure.Decoder.decodeSlice` rejects scalar strings for non-byte slices; the importer had accepted a scalar HTTP path and scalar H2 host. Both validators now require sequence input, with negative regressions for `path: /` and `host: h2.fixture.invalid`. Empty/null defaults and sequence preservation are unchanged. Source: `adapter/outbound/vmess.go` and `common/structure/structure.go` at v1.19.34. Commits: `1350d8b5`, `fd5268c9`. Local Rust verification remains pending.
## Mihomo-only completion batch 5 — 30 TLS identity and certificate checks

This batch audits the distinction between the server-certificate SHA-256 pin (fingerprint) and the uTLS ClientHello profile (client-fingerprint), then follows the source TLS activation gates rather than validating dormant fields as if they were active.

| Check | Coverage | Status |
|---|---|---|
| M5-01 | Keep certificate fingerprint and client-fingerprint as distinct source fields | Implemented; maintainer verified 2026-12-22 |
| M5-02 | Empty/null certificate fingerprint means no certificate pin | Implemented; maintainer verified 2026-12-22 |
| M5-03 | Trim outer whitespace using source behavior | Implemented; maintainer verified 2026-12-22 |
| M5-04 | Remove colon separators before decoding | Implemented; maintainer verified 2026-12-22 |
| M5-05 | Require exactly 32 decoded SHA-256 bytes / 64 hex digits | Implemented; maintainer verified 2026-12-22 |
| M5-06 | Accept upper- and lower-case hexadecimal | Implemented; maintainer verified 2026-12-22 |
| M5-07 | Reject malformed hexadecimal | Implemented; maintainer verified 2026-12-22 |
| M5-08 | Reject short and overlong certificate pins | Implemented; maintainer verified 2026-12-22 |
| M5-09 | Reject whitespace-only and colon-only non-empty pin values | Implemented; maintainer verified 2026-12-22 |
| M5-10 | Reject browser profile labels such as chrome as certificate pins | Implemented; maintainer verified 2026-12-22 |
| M5-11 | Validate VLESS certificate pins only when TLS is enabled | Implemented; maintainer verified 2026-12-22 |
| M5-12 | Validate VMess certificate pins only when TLS is enabled | Implemented; maintainer verified 2026-12-22 |
| M5-13 | Preserve but do not activate malformed VLESS/VMess TLS fields when TLS is disabled | Implemented; maintainer verified 2026-12-22 |
| M5-14 | Validate always-active Trojan certificate pins | Implemented; maintainer verified 2026-12-22 |
| M5-15 | Validate Hysteria v1 certificate pins | Implemented; maintainer verified 2026-12-22 |
| M5-16 | Validate Hysteria2 certificate pins | Implemented; maintainer verified 2026-12-22 |
| M5-17 | Validate TUIC certificate pins | Implemented; maintainer verified 2026-12-22 |
| M5-18 | Validate AnyTLS certificate pins | Implemented; maintainer verified 2026-12-22 |
| M5-19 | Validate TrustTunnel certificate pins | Implemented; maintainer verified 2026-12-22 |
| M5-20 | Validate Hysteria2 realm fingerprint/client-certificate fields only when realm Enable is true | Implemented; maintainer verified 2026-12-22 |
| M5-21 | Validate XHTTP download fingerprint/client-fingerprint/client-certificate fields only when download TLS is true | Implemented; maintainer verified 2026-12-22 |
| M5-22 | Reject unsupported Hysteria2 per-proxy ca and ca-str fields | Implemented; maintainer verified 2026-12-22 |
| M5-23 | Empty, null and none client-fingerprint values disable uTLS profile selection | Implemented; maintainer verified 2026-12-22 |
| M5-24 | Match the source's case-sensitive profile names, including lowercase ios | Implemented; maintainer verified 2026-12-22 |
| M5-25 | Accept source profiles chrome120, firefox120 and safari16 | Implemented; maintainer verified 2026-12-22 |
| M5-26 | Retain deprecated-but-still-mapped PSK/PQ client profile names | Implemented; maintainer verified 2026-12-22 |
| M5-27 | Preserve the distinct random and randomized source behaviors | Implemented; maintainer verified 2026-12-22 |
| M5-28 | Normalize weakly typed numeric 360 and 360.0 to the source string 360 | Implemented; maintainer verified 2026-12-22 |
| M5-29 | Apply client-fingerprint only in active TLS contexts: VLESS/VMess TLS, Trojan/AnyTLS/TrustTunnel, Snell TLS obfs modes, and Shadowsocks shadow-tls/restls/jls plugins | Implemented; maintainer verified 2026-12-22 |
| M5-30 | Match client-certificate pair semantics: null/empty pairs are unset; one-sided pairs fail only when the corresponding TLS context is active | Implemented; maintainer verified 2026-12-22 |

The certificate pin validator follows component/ca/config.go. The client profile allowlist follows component/tls/utls.go. Inactive VLESS/VMess, Hysteria2 realm and XHTTP download TLS fields remain preserved without being treated as active TLS configuration. Client certificate paths/PEM remain opaque: the importer checks pair semantics but does not read local files or parse certificates.

M5 implementation commits: d052655c, 64c8dcbe, 6053587a, d54a7397, f6ebef3d, 44985238, 9e8bf0d4, 1cfd009a, 86ad5704, 4475849e, f683e8ed, 0f8e374f, 273dd2ec, ae4ff754, 624363f1, 8e6a125f, 31c7ab57, 4542abb8, 0d398c38, f11eee65, eeeb4c72, 22b6c9e4, 872a92a3, 05b7ee26, a756b69c, 52d11541, ce4126f3, 67df855e, 1d524a33, f7ec233e, 0e658607, 2dfdf80f. Follow-up regression fixes: 4a2b7e6b, c4ca4321, 395e050d, 7ac28cd8.

M5 implementation is complete at code/documentation level. Focused tests, fmt, full workspace tests, warning-denied Clippy and native Mihomo validation remain pending maintainer execution.


## Mihomo-only completion batch 6 — 30 Shadowsocks v2ray/gost plugin checks

This batch completes the two websocket plugin schemas that were not covered by the earlier obfs, ShadowTLS, REALITY, Restls and JLS work. The upstream constructors initialize Host to bing.com and Mux to true, but Mode has no default and must explicitly equal websocket. TLS-only semantics are gated by the plugin TLS boolean.

| Check | Coverage | Status |
|---|---|---|
| M6-01 | Recognize the v2ray-plugin SIP003 plugin | Implemented; maintainer verified 2026-12-22 |
| M6-02 | Require plugin-opts and an explicit mode | Implemented; maintainer verified 2026-12-22 |
| M6-03 | Accept only mode websocket | Implemented; maintainer verified 2026-12-22 |
| M6-04 | Reject missing plugin-opts/mode rather than inventing a websocket default | Implemented; maintainer verified 2026-12-22 |
| M6-05 | Apply source Host default bing.com | Implemented; maintainer verified 2026-12-22 |
| M6-06 | Apply source Mux default true | Implemented; maintainer verified 2026-12-22 |
| M6-07 | Preserve explicit host/path/mux in the normalized plugin option | Implemented; maintainer verified 2026-12-22 |
| M6-08 | Validate request path shape, length and controls | Implemented; maintainer verified 2026-12-22 |
| M6-09 | Reject host/path delimiter injection into the semicolon plugin string | Implemented; maintainer verified 2026-12-22 |
| M6-10 | Default TLS to false and activate TLS-only validation only when true | Implemented; maintainer verified 2026-12-22 |
| M6-11 | Mirror Mihomo integer/unsigned weak boolean decoding (zero false, nonzero true) | Implemented; maintainer verified 2026-12-22 |
| M6-12 | Reject string and floating-point boolean coercions not supported by the source decoder | Implemented; maintainer verified 2026-12-22 |
| M6-13 | Validate skip-cert-verify type and preserve numeric boolean semantics | Implemented; maintainer verified 2026-12-22 |
| M6-14 | Validate v2ray-http-upgrade and restrict it to v2ray-plugin | Implemented; maintainer verified 2026-12-22 |
| M6-15 | Validate v2ray-http-upgrade-fast-open and restrict it to v2ray-plugin | Implemented; maintainer verified 2026-12-22 |
| M6-16 | Validate Headers as a string map (or null) | Implemented; maintainer verified 2026-12-22 |
| M6-17 | Validate HTTP header names as tokens | Implemented; maintainer verified 2026-12-22 |
| M6-18 | Reject CR/LF and invalid control characters in header values | Implemented; maintainer verified 2026-12-22 |
| M6-19 | Bound header count, individual value size and aggregate bytes | Implemented; maintainer verified 2026-12-22 |
| M6-20 | Validate certificate fingerprint only when plugin TLS is enabled | Implemented; maintainer verified 2026-12-22 |
| M6-21 | Validate certificate/private-key pairing only when plugin TLS is enabled | Implemented; maintainer verified 2026-12-22 |
| M6-22 | Apply null/empty client-certificate zero-value semantics | Implemented; maintainer verified 2026-12-22 |
| M6-23 | Validate name-cert-verify only in the active TLS context | Implemented; maintainer verified 2026-12-22 |
| M6-24 | Validate ECH option shape even when plugin TLS is disabled | Implemented; maintainer verified 2026-12-22 |
| M6-25 | Parse/validate ECH configuration only when plugin TLS is enabled | Implemented; maintainer verified 2026-12-22 |
| M6-26 | Recognize the gost-plugin SIP003 plugin | Implemented; maintainer verified 2026-12-22 |
| M6-27 | Require gost-plugin mode websocket and reject other modes | Implemented; maintainer verified 2026-12-22 |
| M6-28 | Apply gost-plugin Host/Mux defaults and shared TLS validation | Implemented; maintainer verified 2026-12-22 |
| M6-29 | Preserve the complete original plugin-opts object alongside the normalized plugin string | Implemented; maintainer verified 2026-12-22 |
| M6-30 | Reject unknown plugin keys and v2ray-only options on gost-plugin | Implemented; maintainer verified 2026-12-22 |

The importer now retains plugin_opts as a structured option for supported Shadowsocks plugin families. It still emits the normalized plugin string for the established common fields. TLS-only source fields remain available in plugin_opts instead of being silently discarded. Mihomo's weak decoder converts integer/unsigned values to booleans; this batch mirrors that behavior. Text-valued fields remain canonical YAML strings in the importer rather than using implicit numeric-to-string coercion.

M6 implementation commits: a359e142, 21454592, 81cbca8e, d4c634f3, 6cf1b480, 06141a40, 6cbf70d5, 5cb2d9af. Follow-up regression fixes: c4ca4321, 395e050d, 7ac28cd8.

M6 implementation is complete at code/documentation level. Focused tests, fmt, full workspace tests, warning-denied Clippy and native Mihomo validation remain pending maintainer execution.


A further null-default audit (2026-12-22) followed the pinned Mihomo `common/structure/structure.go` decoder: `isNil(data)` returns without assigning, leaving each struct field at its Go zero value. Therefore explicit nulls in AmneziaWG's optional integer, string, and boolean fields are inert defaults, including v3-only fields when a non-v3 version is selected. The importer now treats null as absent for Version, JC/JMin/JMax, S1-S4, H1-H4, I/J generator fields, itime, HeaderProtectionKey, v3 timing strings, RandomTrailers and DisableCookies. Added legacy and v3 null-field regression fixtures. Source: https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/structure/structure.go. Commits: `d5fb141f`, `472ebdb3`, `141b2969`. Maintainer verification pending.


M2 v3 inactive-junk edge correction (2026-12-22): pinned `device/noise-protocol.go` loops over `JunkPacketCount` before evaluating `max-min`. Therefore reversed v3 `jmin`/`jmax` values are harmless and unused when `jc == 0`; the importer now accepts that case and still rejects reversed ranges when `jc > 0`. Legacy retains unconditional ordering validation because its `handlePostConfig` checks the pair regardless of `jc`. Regression cases cover both v3 branches. Commits: `c9f167eb`, `de284e09`. Maintainer verification pending.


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


**M1 WireGuard null-default audit correction (2026-12-27):** review of the current validator against the existing `mihomo_wireguard_runtime_options_are_typed_and_bounded` fixture found that `valid_wireguard_fields` rejected explicit null for `mtu`, `workers`, `persistent-keepalive` and `refresh-server-ip-interval`, even though the pinned `common/structure.Decoder` leaves optional scalar value fields at zero. The same decoder converts null elements in weakly typed numeric slices to zero, so `[null, 2, 3]` is accepted as reserved bytes `[0, 2, 3]`. The validator now accepts these defaults and has a dedicated regression. Source: `common/structure/structure.go` and `adapter/outbound/wireguard.go` at v1.19.34. Commits: `b211eadb`, `971838c0`, `87df6d07`, `0cdd24b6`. Maintainer-local verification remains pending.
Common Mihomo option decoder correction (2026-12-27): the pinned `BasicOption`/outbound structs declare boolean `skip-cert-verify`, `udp`, and (where present) `tls` selectors; the shared structure decoder applies weak bool conversion, accepting integer zero/nonzero. The importer now uses the same conversion for supported TLS selectors, normalizes `skip-cert-verify` to the internal `insecure` option, and validates supported `udp`/`remote-dns-resolve` fields with weak-bool conversion while preserving their original source scalars in `OptionEntry`. It does not invent a TLS selector for protocols whose native option struct has no `tls` field; unsupported top-level TLS flags remain opaque instead of being reinterpreted. Only VLESS/VMess use native `servername`; other outbound structs use their own `sni` field, so the importer no longer lets an unrelated `sni` alias override VLESS/VMess `servername`. UDP on an outbound with no native UDP field (for example HTTP) is rejected by the importer's stricter protocol allowlist even though Mihomo's structure decoder ignores unknown keys. `remote-dns-resolve` is also weak-bool decoded for WireGuard/Masque/OpenVPN. Their `dns` fields are `[]string`: null and empty sequences are valid zero/empty values, while scalar strings and non-string list items are not. Source: `adapter/outbound/base.go`, `vless.go`, `trojan.go`, `hysteria.go`, `hysteria2.go`, `tuic.go`, `anytls.go`, `socks5.go`, `http.go`, `wireguard.go`, `adapter/parser.go` and `common/structure/structure.go` at v1.19.34. Regression tests cover integer TLS/skip-verify/UDP values and malformed string booleans; maintainer verification pending.


XHTTP parent/reuse null-default correction — 2026-12-22: the pinned `XHTTPOptions` is a value struct, so a null options object and null scalar/map fields leave zero values. Its nested `XHTTPReuseSettings` fields likewise default when null; `DownloadSettings` is a pointer and null means no override. The importer now accepts null parent XHTTP options, null string/range/bool/receive-buffer fields, null header values, and null reuse settings fields while preserving validation for non-null values. Added regression coverage. Commits: `e7325044`, `07b10b87`, `08670f83`. Maintainer verification pending.


M6 numeric TLS activation correction — 2026-12-22: the pinned Shadowsocks websocket plugin decoder applies Mihomo's weak boolean conversion to `tls`, so any nonzero integer (including negative values) activates TLS. The importer previously validated the numeric value but detected active TLS using only a YAML boolean, allowing malformed fingerprints or one-sided certificates through when `tls: 1`. It now uses the same weak boolean helper for activation and adds numeric-positive/negative regressions. Commits: `5623755f`, `760a083d`. Maintainer verification pending.


Mihomo transport header null-value defaults — 2026-12-22: HTTP transport headers are `map[string][]string` (null values become nil slices and null list elements become empty strings); WebSocket/plugin/XHTTP headers are string maps (null values become empty strings). TLSMirror header `Value`/ `Values` likewise default to empty string/nil slice. The importer now mirrors these defaults without weakening name/value validation for non-null entries. Added HTTP, WS and TLSMirror regression cases. Commits: `ad5e3059`, `fc408a6f`. Maintainer verification pending.


HTTP Host override validation follow-up — 2026-12-22: nonempty `Host` values in WebSocket, XHTTP, Shadowsocks websocket-plugin and TLSMirror traffic-generator header maps now use the same host/port/IPv6/IDN validation as their dedicated host fields. Empty/null Host values remain inert defaults. Header names are validated even when their values are null. Commits: `425c21ea`, `8595cb5d`. Maintainer verification pending.


## Maintainer-directed Mihomo checkpoint — 2026-12-22

- **M1-01–M1-30: marked passed at the maintainer's explicit direction.** The last test output shared before that instruction was 94/95, followed by the Realm certificate-fixture correction and a positive disabled-Realm regression. No subsequent clean 95/95 output was supplied in chat, so this is a maintainer-directed acceptance status rather than an independently observed final test run.
- **M2–M6: maintainer verification passed (2026-12-22).** The maintainer reports the Mihomo focused tests, workspace tests, formatting and warning-denied Clippy passed after the final TLSMirror null-ALPN and Clippy correction (21c3728f). This is importer test/lint verification; native Mihomo validation remains a separate acceptance item.
- **Next stage: Mihomo-only completion batch 7.** Continue source-pinned field coverage; do not begin sing-box, Xray, VPN-format expansion or mobile formats until the Mihomo audit and adapter-disposition review are complete.



XHTTP header Host validation compile correction — 2026-12-22: `valid_xhttp_headers` now binds each mapping key to a local `name` before checking its value. This keeps the case-insensitive Host-specific hostname validation inside the key's lexical scope and removes the unresolved-name compiler error. The regression fixture now includes a valid XHTTP Host override and the invalid-input set includes a Host value containing whitespace. Upstream schema remains pinned to Mihomo v1.19.34 `XHTTPOptions.Headers map[string]string` / `XHTTPDownloadSettings.Headers *map[string]string` in `adapter/outbound/vless.go`. Commits: `1ce1c6a4`, `1170fdda`. Maintainer verification pending.


TLSMirror null-ALPN common-validator correction — 2026-12-22: the TLSMirror-specific traffic-generator validator already treated null ALPN as absent, but the shared VMess option validator rejected `Some(Value::Null)` before that logic ran. Mihomo's VMess option declares `ALPN []string`, so YAML null decodes to a nil slice and is equivalent to no configured ALPN. `optional_string_or_sequence` now accepts null as an absent/default value; the existing active TLSMirror null-ALPN regression exercises the full import path. Also resolved the two Rust 1.100 `collapsible_if` Clippy findings without changing conditions. Commit: `21c3728f`. Maintainer verification pending.


## Mihomo-only completion batch 7 — 30 AnyTLS outbound field checks

**Active stage:** Mihomo v1.19.34 AnyTLS outbound only. This batch closes the un-audited AnyTLS option struct and constructor behavior before moving to another protocol family. Keep source schema parsing separate from Proxyctl runtime compatibility; do not infer that normalized fields are executable by every core.

**Pinned evidence:** Mihomo v1.19.34 `adapter/outbound/anytls.go` and `AnyTLSOption`, the v1.19.34 outbound package type declaration, and MetaCubeX's AnyTLS configuration documentation. The source struct declares BasicOption, name/server/port/password, ALPN, SNI/ECH, ShadowTLS/ResTLS/JLS, client fingerprint, certificate validation and client certificate fields, UDP, client metadata, session-pool controls and disable-reuse. AnyTLS+REALITY is not supported.

| Check | Field / behavior | Acceptance target |
|---|---|---|
| M7-01 | AnyTLS required password | Require a non-empty string; reject missing, null, wrong type and exact-empty credentials. Preserve whitespace-only values byte-for-byte: the pinned constructor hashes the exact password bytes without trimming. |
| M7-02 | Password preservation | Keep the exact source secret in the secret-bearing normalized field; never trim or expose it in diagnostics. |
| M7-03 | AnyTLS TLS baseline | Treat TLS as inherent to AnyTLS; do not model the nonexistent tls field as a plaintext transport selector. Mihomo's AnyTLSOption does not declare this key, so it must not alter TLS activation. |
| M7-04 | ALPN container | Accept only absent/null or a sequence of strings; reject scalar and mixed-type values. |
| M7-05 | ALPN empty/default semantics | Match the tagged constructor's nil/empty behavior; preserve explicit empty-list versus absent only if the shared model can distinguish them. |
| M7-06 | ALPN element validation | Bound list length and element size/control characters without inventing a protocol allowlist not enforced upstream. |
| M7-07 | SNI field | Validate string/null zero-value behavior and preserve explicit source value. |
| M7-08 | ECH object shape | Reuse the pinned ECH schema validator and its enable-gated config decoding. |
| M7-09 | ECH query-server-name | Reuse hostname/DNS-discovery validation and preserve the source field. |
| M7-10 | ECH/TLS activation | Confirm ECH is interpreted in the inherent AnyTLS TLS context; no VMess/VLESS tls: true gate may leak into AnyTLS. |
| M7-11 | ShadowTLS object | Validate the nested schema and exact inactive/default semantics. |
| M7-12 | ResTLS object | Validate the nested schema, version-hint and script field semantics. |
| M7-13 | JLS object | Validate the nested username/password schema and inactive/default semantics. |
| M7-14 | Security-mode activation | Count only constructor-active ShadowTLS/ResTLS/JLS configurations; empty/null option objects remain inert. |
| M7-15 | Security-mode exclusivity | Reject multiple simultaneously active modes; preserve allowed single-mode combinations. |
| M7-16 | REALITY incompatibility | Reject active REALITY on AnyTLS; do not treat an empty REALITY object as active. |
| M7-17 | Client fingerprint type | Require the tagged string type (with null zero-value behavior where the decoder allows it). |
| M7-18 | Client fingerprint registry | Apply the exact v1.19.34 profile registry and case behavior already audited in M5. |
| M7-19 | Certificate fingerprint type | Validate as a string and distinguish it from the uTLS client-fingerprint selector. |
| M7-20 | Certificate fingerprint semantics | Reuse the exact SHA-256 certificate pin decoder and active TLS behavior; AnyTLS TLS is always active. |
| M7-21 | skip-cert-verify | Require a boolean with source null/default semantics. |
| M7-22 | name-cert-verify | Validate a bounded, control-free hostname override and preserve it separately from SNI. |
| M7-23 | Client certificate | Require string/null source shape and preserve PEM/path as opaque sensitive input. |
| M7-24 | Private key | Require string/null source shape and preserve PEM/path as opaque sensitive input. |
| M7-25 | Client certificate pairing | Enforce both-or-neither semantics using the tagged loader's exact empty-string behavior. |
| M7-26 | UDP flag | Require boolean with source null/default behavior; preserve it as a typed option. |
| M7-27 | Client metadata | Validate bounded string/control rules; preserve explicit empty versus absent semantics where representable. |
| M7-28 | Idle-session check interval | Validate signed Go-int input and safe duration conversion; preserve zero as runtime default. |
| M7-29 | Idle-session timeout and minimum idle sessions | Validate signed integer ranges and zero/default semantics independently; do not invent cross-field constraints. |
| M7-30 | Disable-reuse and option retention | Validate boolean/default behavior and ensure every accepted AnyTLS field survives normalization without secret leakage. |

**Batch 7 verification — maintainer confirmed passed (2026-12-22):** the maintainer reports that the integrated Mihomo crate tests, formatting, full workspace all-target/all-feature tests, and warning-denied Clippy all passed after the AnyTLS password-byte correction and constructor-parity fixture updates. M7 is closed for importer implementation and local Rust verification. Native Mihomo configuration validation was not reported and remains separate evidence; no Proxyctl runtime compatibility is implied.


**M7 source-parity correction (2026-12-22):** the pinned v1.19.34 `transport/anytls/client.go` computes SHA-256 directly over `config.Password` and does not trim it. The importer now rejects absent/null/wrong-type/exact-empty password values but accepts whitespace-only password bytes unchanged. Regression coverage verifies exact secret preservation and `SecretString` Debug redaction. This corrects the earlier over-restrictive whitespace-only rejection; it does not claim that a remote server will authenticate the value.


## Mihomo-only completion batch 8 — 30 Trojan Shadowsocks-fallback checks

**Active stage:** Mihomo v1.19.34 Trojan outbound's nested `ss-opts` configuration only. Keep the primary Trojan password distinct from the optional Shadowsocks fallback password. Preserve the nested object as source data and keep both credentials redacted in Debug output. Do not infer native adapter or connection support from importer parsing.

**Maintainer execution target (2026-12-22):** continue for 50 additional sequential Mihomo-only batches, beginning with M8 and provisionally numbered M8–M57. Each batch targets 30 source-backed field/behavior checks. The count is a work target, not permission to invent unsupported fields: if a batch finds fewer than 30 meaningful checks in its scoped source family, document the gap and choose the next evidence-backed family. Keep each batch independently testable and do not advance past an unverified batch.

**Pinned evidence:**
- Mihomo v1.19.34 `adapter/outbound/trojan.go`: `TrojanOption.SSOpts`, `TrojanSSOption`, and `NewTrojan()`.
- Mihomo v1.19.34 `transport/shadowsocks/core/cipher.go`: `PickCipher()`, `aeadList`, and `streamList`.
- Mihomo v1.19.34 `common/structure/structure.go`: null handling and weakly typed decoder behavior.

| Check | Field / behavior | Acceptance target |
|---|---|---|
| M8-01 | `ss-opts` absent | Accept; constructor uses the zero-value disabled configuration. |
| M8-02 | `ss-opts: null` | Accept as the value-struct zero value. |
| M8-03 | Empty mapping | Accept as disabled fallback. |
| M8-04 | Root container type | Reject scalar, sequence and other non-mapping non-null values. |
| M8-05 | Nested key boundary | Recognize only `enabled`, `method`, and `password`; reject unknown keys rather than silently losing them. |
| M8-06 | Enabled default | Missing `enabled` is false. |
| M8-07 | Enabled null | Null leaves the bool zero value false. |
| M8-08 | Boolean enabled | Accept true/false and preserve the original nested object. |
| M8-09 | Weak integer enabled | Match the pinned decoder's integer-to-bool conversion, including negative nonzero values. |
| M8-10 | String enabled | Reject string boolean coercion. |
| M8-11 | Float enabled | Reject float-to-bool coercion. |
| M8-12 | Method type | Require a string or null; the importer intentionally keeps credential/cipher text stricter than the decoder's generic numeric-to-string coercion. |
| M8-13 | Method null | Treat as the empty source default. |
| M8-14 | Method empty | When enabled, match `NewTrojan` defaulting empty method to `AES-128-GCM`. |
| M8-15 | Method numeric | Reject rather than stringify a non-string cipher selector. |
| M8-16 | Password type | Require a string or null; do not stringify numbers or other YAML values into credentials. |
| M8-17 | Password null | Treat as empty source default. |
| M8-18 | Disabled without password | Accept; constructor does not initialize the fallback cipher. |
| M8-19 | Enabled without password | Reject, matching the constructor's explicit empty-password error. |
| M8-20 | Exact-empty password | Reject only exact empty when enabled. |
| M8-21 | Whitespace password | Preserve non-empty whitespace bytes; do not trim. |
| M8-22 | Cipher case | Match `PickCipher` uppercasing behavior for method lookup. |
| M8-23 | Default cipher | Accept the constructor's `AES-128-GCM` default. |
| M8-24 | AEAD registry | Cover every pinned AEAD canonical name and accepted alias. |
| M8-25 | Stream registry | Cover every pinned stream-cipher name. |
| M8-26 | Dummy cipher | Accept `DUMMY`, which is explicitly supported by `PickCipher`. |
| M8-27 | Alias handling | Accept only the aliases implemented by the pinned `PickCipher`; do not invent extra spellings. |
| M8-28 | Unknown active cipher | Reject a method that `PickCipher` cannot resolve when fallback is enabled. |
| M8-29 | Unknown inactive cipher | Preserve a string method while disabled because the constructor does not call `PickCipher` in that state. |
| M8-30 | Preservation and redaction | Retain the complete `ss-opts` object, including its independent password, while ensuring ProxyNode Debug output reveals neither Trojan nor fallback credentials. |

**Verification status — maintainer confirmed passed (2026-12-22):** the maintainer reports M8 focused Mihomo tests, formatting, full workspace tests, and warning-denied Clippy passed. M8 is closed for importer implementation and local Rust verification.  The validator mirrors integer weak-bool activation, exact-empty password semantics, the default cipher, case-insensitive lookup, and the complete v1.19.34 `PickCipher` registry. It deliberately rejects non-string method/password values and unknown nested fields as importer strictness boundaries; it does not perform key derivation, instantiate a cipher, or validate a live connection. Native Mihomo validation remains separate and unverified.

## Phase MH-FINAL — Mihomo v1.19.34 completion and acceptance

**Phase status:** active; M1–M8 implementation batches are complete and maintainer-verified for importer tests/formatting/workspace tests/Clippy as recorded in the latest checkpoints. Native Mihomo validation and the remaining protocol/field audit are still open. This phase is the only active structured-core phase until its exit criteria are met.

**Scope lock:** Mihomo tag `v1.19.34`. Do not mix later Mihomo fields into this schema. Keep source parsing and source-constructor validation distinct from Proxyctl runtime-core compatibility. A preserved option is not automatically normalized, executable, or accepted by another core.

### Phase exit criteria

- Every outbound protocol accepted by the Mihomo importer has a documented disposition: schema-validated and normalized; schema-validated and preserved source-native; preserved with a specific warning; or explicitly rejected/skipped with a reason.
- Every declared field in the pinned outbound option structs and relevant nested option structs has been classified. Unknown fields must not be silently discarded.
- Shared `BasicOption`/dialer fields, protocol-specific fields, plugin registries, aliases, defaults, weak decoding, null semantics, and constructor activation rules have source-backed tests.
- Secrets remain redacted in Debug output and diagnostics; no tests contain real credentials.
- The normalized output and structured `OptionEntry` archive preserve all meaningful supported source data without relying on the lossy convenience map.
- Differential/native validation is recorded against an exact Mihomo v1.19.34 binary for representative valid and invalid profiles. A missing binary or unavailable feature/build tag is recorded as unverified, never inferred from Rust tests.
- The final matrix distinguishes importer validation, native Mihomo validation, and Proxyctl runtime adapter support.
- Maintainer runs: `cargo fmt --all -- --check`, `cargo test -p proxy-import-mihomo --all-features -q`, `cargo test --workspace --all-targets --all-features -q`, and `cargo clippy --workspace --all-targets --all-features -- -D warnings`.

### Remaining batch sequence

The batch numbers continue from M8. Each implementation batch targets up to 30 source-backed checks; 30 is a planning ceiling, not a reason to invent unsupported checks. Every batch must update this plan, `FORMAT_STATUS.md`, the coverage matrix, and upstream notes when new source contracts are established.

| Batch | Planned focus | Main evidence / acceptance |
|---|---|---|
| **M9** | Shadowsocks outbound core schema | `ShadowSocksOption`, `NewShadowSocks`, cipher registry and defaults; required endpoint/credential/cipher semantics, aliases, UDP/UOT/version behavior, null/weak decoding, common fields, structured preservation and redaction. |
| **M10** | Remaining Shadowsocks plugin families and dispatch | Audit simple-obfs, ShadowTLS, Restls, JLS and kcptun plugin schemas/defaults/activation; verify plugin-specific allowlists, TLS/ECH/certificate semantics, client-fingerprint scope, unsupported plugin behavior and constructor-only constraints. M6 already covers v2ray-plugin/gost-plugin; avoid duplicating it except for cross-plugin interactions. |
| **M11** | ShadowsocksR outbound | `ShadowSocksROption`, cipher restrictions, `none`→`dummy` compatibility, protocol and obfs registries, parameter semantics, UDP behavior, stream-cipher requirements and common dial fields. |
| **M12** | SOCKS and HTTP(S) outbound | Dedicated option structs/constructors, auth defaults, TLS activation, UDP/UDP-over-TCP behavior, remote DNS semantics, credential preservation and invalid-type handling. |
| **M13** | Remaining protocol-specific outbound schemas | Reconcile every accepted protocol against its exact option struct and constructor; prioritize Trojan follow-ups, Hysteria/Hysteria2, TUIC, Snell, Mieru, SSH, OpenVPN, WireGuard/AmneziaWG, AnyTLS, MASQUE, TrustTunnel, ShadowQUIC and Sudoku. Only add checks where the current matrix/source comparison identifies a real gap. |
| **M14** | Shared BasicOption and dialer/socket fields | Audit name/provider, UDP, TFO/MPTCP, interface, routing mark, IP preference, dialer-proxy references, address/port coercion, defaulting and invalid combinations across all relevant outbounds. |
| **M15** | Cross-protocol TLS, transport and nested-option consistency | Reconcile TLS/ECH/pins/client certificates/fingerprints and transport headers/paths/service names/mux/UOT across protocols; test activation, mutual exclusion, inheritance, null defaults and source-specific preservation. |
| **M16** | Protocol registry and unsupported/overlay disposition | Compare importer admission with v1.19.34 outbound registrations and constructors. Explicitly classify overlay/service outbounds, unsupported protocols, plugin aliases and entries that cannot safely become standalone `ProxyNode` records. |
| **M17** | Native differential validation and final matrix closure | Run representative valid/invalid YAML against the exact v1.19.34 `-t` validator; reconcile every matrix row, record build-tag/dependency limits, close or explicitly defer every known gap, and publish the Mihomo phase acceptance checkpoint. |

### M9 execution checklist — Shadowsocks core

The first implementation batch must start with source review, not assumptions from SIP003 share-link behavior. Pin and inspect `adapter/outbound/shadowsocks.go`, `transport/shadowsocks/core/cipher.go`, the actual cipher implementation selected by the tag, `common/structure/structure.go`, and the embedded `BasicOption`/dialer declarations.

1. Compare every `ShadowSocksOption` field with the importer allowlist and normalized output.
2. Establish required versus optional endpoint, password and cipher fields from the tagged decoder/constructor.
3. Match exact host/port scalar coercion and bounds.
4. Enumerate `PickCipher` aliases and canonical names from v1.19.34, including DUMMY and AEAD/stream families.
5. Distinguish constructor-accepted cipher names from ciphers that can actually initialize with the selected dependency/build.
6. Verify password byte preservation and exact-empty versus whitespace behavior without exposing secrets.
7. Verify cipher case normalization and alias normalization.
8. Verify UDP default and explicit false/true semantics.
9. Verify `udp-over-tcp` activation and its relationship to plugin behavior.
10. Verify accepted `udp-over-tcp-version` values and zero/default behavior.
11. Verify unknown UOT versions are rejected by the source constructor.
12. Verify client-fingerprint is only meaningful for plugin modes that consume it.
13. Verify absent/null `plugin` and `plugin-opts` behavior.
14. Verify plugin options are not accidentally interpreted as core Shadowsocks fields.
15. Mirror the pinned structure decoder's supported weak boolean conversions.
16. Preserve explicit null/default semantics for value fields.
17. Reject wrong scalar/container types that the pinned decoder cannot decode.
18. Preserve source-native plugin options as structured data where supported.
19. Preserve repeated/structured options without relying on the convenience map.
20. Verify common BasicOption fields are retained and not shadowed by protocol-specific fields.
21. Verify name/provider metadata behavior.
22. Verify dialer-proxy and interface/routing metadata disposition.
23. Verify no source field is silently dropped during normalization.
24. Verify cipher/password/plugin secrets are redacted from Debug output.
25. Add positive fixtures for representative AEAD and stream cipher names.
26. Add negative fixtures for unknown/unsupported cipher names.
27. Add alias/case regression fixtures.
28. Add UOT default, supported-version and unsupported-version fixtures.
29. Add absent/null/false/zero and wrong-type fixtures for optional fields.
30. Reconcile M9 findings in the matrix and status log; keep native validation explicitly pending until run.

**M9 non-goals:** do not implement or claim a Shadowsocks client, derive/verify live credentials, connect to a server, validate plugin binaries, or infer destination-core support. Plugin-family schemas belong to M10.

### Working rules for this phase

- Research the exact tagged source and dependency behavior before each code change; record file paths and commit/tag links.
- Implement directly on the repository's default branch in reviewable commits; do not introduce CI workflows or `gh` automation.
- Do not mark a batch verified based on code review or an agent's report alone. Record maintainer-reported checks accurately and distinguish them from independently observed output.
- After each batch, wait for the maintainer's local test result before marking it passed and starting the next batch.
- Do not begin sing-box, Xray, VPN-format expansion or mobile formats until M17 phase acceptance is complete.


### M9 implementation checkpoint — partial slice landed (2026-12-22)

- [x] Add pinned cipher-method registry admission for Shadowsocks (classic AEAD, stream, 2022 methods, and the registered `none` passthrough method); `none` does not require a password.
- [x] Add regression coverage for all registered names, case sensitivity, unknown methods, optional UDP/UOT scalar types, and exact-empty versus whitespace-only password behavior.
- [ ] Complete UOT version numeric/default parity after tracing the exact constants in the pinned sing v0.5.9 dependency.
- [ ] Audit client-fingerprint, plugin activation boundaries and BasicOption/dialer fields in their assigned batches.
- [ ] Maintainer local tests and formatting/Clippy/workspace verification; native Mihomo validation remains separate.

Commits: 3c2dba7f (validator), 103d33d6 (regressions). This checkpoint is not M9 closure.




**M9 source-registry correction (2026-12-27):** direct inspection of `sing-shadowsocks2 v0.2.8` `cipher/method_none.go` showed that `none` is registered by `CreateMethod` and returns a no-encryption passthrough without consulting `MethodOptions.Password`. The importer had incorrectly excluded `none` and required a nonempty password for every cipher. It now admits the exact lowercase `none` registry entry with missing/null/empty/whitespace password values, while all encrypted methods still require a nonempty string. `NONE` remains invalid because registry lookup is case-sensitive. This is native source acceptance, not a recommendation to use an unencrypted proxy. Commits: `9247f1c4`, `4fe96450`, `0275bd74`. Local Rust verification remains pending.
### M10 execution checklist — remaining Shadowsocks plugins

1. Re-read the pinned Shadowsocks constructor dispatch and all plugin option structs.
2. Keep M6 v2ray-plugin/gost-plugin schema work separate; test only shared activation interactions here.
3. Confirm exact supported plugin identifiers; do not silently alias unknown plugin names.
4. Match absent plugin-opts behavior for every plugin constructor.
5. Match null plugin-opts behavior separately from absent plugin-opts.
6. Validate simple-obfs mode as a required string.
7. Validate simple-obfs host shape and default behavior.
8. Preserve simple-obfs host/mode without delimiter injection.
9. Confirm simple-obfs constructor accepts only http and tls.
10. Audit shadow-tls host optionality and normalized representation.
11. Match shadow-tls password optional/default behavior.
12. Match shadow-tls version zero/default and supported range 1–3.
13. Validate shadow-tls fingerprint field shape and pinned CA semantics.
14. Validate shadow-tls certificate/private-key pair semantics.
15. Validate shadow-tls skip-cert-verify weak boolean conversion.
16. Validate shadow-tls name-cert-verify type and hostname constraints.
17. Validate shadow-tls ALPN sequence shape, including explicit empty arrays.
18. Preserve plugin-native TLS fields in structured plugin_opts.
19. Ensure client-fingerprint is only promoted for plugins that consume it.
20. Validate kcptun's complete option-key allowlist from kcpTunOption.
21. Validate kcptun string fields key/crypt/mode without inventing unsupported enum rejection.
22. Validate kcptun weak integer conversion for every integer field.
23. Validate kcptun weak boolean conversion for nocomp and acknodelay.
24. Preserve kcptun secrets only in structured options and keep Debug redaction.
25. Match kcptun omitted plugin-opts defaults.
26. Force UDP-over-TCP on for kcptun regardless of the source udp-over-tcp flag.
27. Preserve kcptun mode/crypt fallback behavior from Config.FillDefaults/NewBlock.
28. Reject unknown plugin option keys rather than silently dropping them.
29. Add positive/negative fixtures for each remaining plugin family and activation edge.
30. Reconcile M10 dispositions and leave native Mihomo validation explicitly pending.

### M10 implementation checkpoint — partial slice landed (2026-12-22)

- [x] Add full ShadowTLS plugin option allowlist and typed validation for version, ALPN, TLS verification, fingerprint and client certificate fields.
- [x] Add kcptun option allowlist and scalar validation for its string, integer and boolean fields.
- [x] Preserve kcptun plugin options as structured data and force normalized udp-over-tcp to true as Mihomo does.
- [x] Require plugin-opts for plugins whose constructors require meaningful option structs; retain kcptun's zero-value/default path.
- [x] Remove simple-obfs aliases not dispatched by the pinned constructor.
- [x] Add regression fixtures for ShadowTLS, kcptun, absent options, unsupported aliases and malformed fields.
- [ ] Complete null/weak scalar parity and simple-obfs host/default audit.
- [ ] Maintainer local test/format/Clippy/workspace verification; native Mihomo validation remains separate.

Commits: fd14d63e, a1ec6e34, 2a278ced, 7caa646e, c788d54e, 4dedbccc, a40617bb. This checkpoint is not M10 closure.


### M10 follow-up — ShadowTLS decoder parity (2026-12-22)

A follow-up corrected two source-parity details found during review: ShadowTLS host is optional in the pinned option struct/constructor and is no longer required by the importer; version accepts absent/null as the constructor default (2), and weakly typed numeric strings are parsed while malformed containers are rejected. Added a regression for omitted host and a quoted numeric version. Commits: adbf4562 (implementation), 702af8d8 (test). These are still pending maintainer execution.


### M10 maintainer verification and carry-forward — 2026-12-22

The maintainer reports that the M10 focused Mihomo tests, workspace tests, formatting and warning-denied Clippy all pass, including the follow-up ShadowTLS decoder-parity cases and the Clippy correction in commit `59b417a5`. This verifies the landed M10 implementation slice. It does not erase the remaining source-audit item for simple-obfs null/host defaults; retain that item for the cross-plugin consistency review in M15 rather than claiming the entire plugin family audit is closed. Native Mihomo validation remains separate.

### M11 source baseline — ShadowsocksR outbound

Pinned to MetaCubeX Mihomo tag `v1.19.34`.

Primary source references:
- [`adapter/outbound/shadowsocksr.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/shadowsocksr.go)
- [`transport/shadowsocks/core/cipher.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/shadowsocks/core/cipher.go)
- [`transport/ssr/protocol/protocol.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/ssr/protocol/protocol.go)
- [`transport/ssr/obfs/obfs.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/transport/ssr/obfs/obfs.go)
- [`adapter/outbound/base.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/base.go)

The v1.19.34 `ShadowSocksROption` embeds `BasicOption` and declares `name`, `server`, `port`, `password`, `cipher`, `obfs`, `obfs-param`, `protocol`, `protocol-param`, and `udp`. The constructor rewrites only the exact cipher spelling `none` to `dummy`, delegates cipher lookup to `core.PickCipher`, and rejects any resulting cipher that is not `*core.StreamCipher` unless it is the dummy cipher. Consequently, the effective SSR cipher set is DUMMY plus the ten registered stream ciphers; AEAD methods are not accepted. `PickCipher` uppercases normal cipher names, but the pre-lookup `none` rewrite is case-sensitive.

The protocol registry is exact/case-sensitive: `origin`, `auth_sha1_v4`, `auth_aes128_md5`, `auth_aes128_sha1`, `auth_chain_a`, and `auth_chain_b`. The obfuscation registry is exact/case-sensitive: `plain`, `http_simple`, `http_post`, `random_head`, `tls1.2_ticket_auth`, and `tls1.2_ticket_fastauth`. Empty or unknown protocol/obfs names fail constructor selection; there is no constructor default for either field.

Password is a Go string with no explicit nonempty check in `NewShadowSocksR`; the dummy path derives a key from the supplied bytes, and stream-cipher key derivation likewise does not trim. The importer therefore must preserve absent/null/empty and whitespace password bytes rather than imposing a nonempty credential rule. The optional protocol/obfs parameters are passed through as strings. For the auth-aes128 and auth-chain families, malformed user-id prefixes produce a warning and fall back to the cipher key/random user ID; do not reject or rewrite the parameter string based on a speculative grammar. UDP is a Go bool and controls the adapter's UDP capability. UOT is not a field in `ShadowSocksROption`; preserving a source-side `uot` extension is not evidence that Mihomo's SSR constructor consumes it.

### M11 execution checklist — ShadowsocksR

1. Compare every `ShadowSocksROption` field with the importer mapping and preserved option entries.
2. Confirm `BasicOption` inheritance and defer shared dialer semantics to M14 without dropping the fields.
3. Require a string cipher and reject unsupported cipher/container types.
4. Mirror exact `none` → `dummy` compatibility (not a case-insensitive alias).
5. Accept `dummy` through the constructor's cipher registry.
6. Enumerate the complete v1.19.34 stream cipher registry.
7. Match `PickCipher` case normalization for normal cipher names.
8. Reject AEAD and Shadowsocks-2022 ciphers for SSR after the constructor's stream-cipher assertion.
9. Keep cipher validation distinct from key derivation/cryptographic initialization.
10. Require a protocol name and match the exact protocol registry.
11. Test all six registered protocol names.
12. Reject unknown and differently cased protocol names.
13. Require an obfs name and match the exact obfs registry.
14. Test all six registered obfs names.
15. Reject unknown and differently cased obfs names.
16. Preserve absent/null/empty password behavior from the Go string zero value.
17. Preserve whitespace password bytes without trimming.
18. Do not claim server-side credential validity or perform a handshake.
19. Validate optional `protocol-param` as string/null and preserve its exact bytes.
20. Validate optional `obfs-param` as string/null and preserve its exact bytes.
21. Audit auth-aes128/auth-chain parameter parsing, including malformed-prefix warning/fallback behavior.
22. Do not invent a universal parameter grammar for protocol families that ignore the field.
23. Validate `udp` using the pinned weak-bool decoder semantics.
24. Preserve omitted/null UDP as the Go false zero value.
25. Verify explicit true/false UDP values remain typed and preserved.
26. Keep UDP capability separate from UOT; SSR has no `uot` member in its option struct.
27. Preserve unknown source extensions only as opaque data and do not claim constructor activation.
28. Verify password and parameter values remain redacted in Debug output.
29. Add positive/negative fixtures for ciphers, protocols, obfs, parameters and UDP scalar types.
30. Reconcile SSR matrix/status dispositions and keep native Mihomo validation explicitly pending.

**M11 non-goals:** do not implement an SSR transport, derive keys for live use, validate remote credentials, connect to a server, or infer destination-core support from importer parsing.


### M11 implementation checkpoint — partial slice landed (2026-12-22)

- [x] Add constructor-derived SSR cipher validation: exact lowercase `none` compatibility, DUMMY, the ten stream cipher names and case-normalized ordinary cipher lookup; reject AEAD methods.
- [x] Add exact protocol and obfs registry validation with positive and negative case-sensitivity tests.
- [x] Preserve absent/null/empty/whitespace password semantics and optional parameter strings without inventing parameter grammars.
- [x] Preserve SSR option-entry JSON types, including UDP booleans and explicit nulls; retain `uot` only as an opaque extension because it is not in the pinned SSR option struct.
- [x] Add regression coverage for malformed auth parameter fallback and Debug redaction of parameter/password material.
- [ ] Complete remaining source decoder parity, cross-check shared BasicOption/dialer fields in M14, and reconcile every SSR field in the matrix.
- [ ] Maintainer local formatting, focused tests, workspace tests and warning-denied Clippy.
- [ ] Native Mihomo v1.19.34 differential validation remains a separate M17 requirement.

Commits: `09c07ca1`, `9c77a443`, `d8021c14`, `b510bde0`, `59527d96`, `2457503d`. This checkpoint is not M11 closure.


M11 UDP normalization correction — 2026-12-22: the SSR `udp` option now uses Mihomo's weak-bool conversion when it is a non-null scalar, so integer zero/nonzero values are normalized to boolean false/true. Explicit null remains null in the preserved source option entry, while omitted UDP remains absent (the source struct's false zero value). Regression commit: `4ea93c5a`. Maintainer verification pending.


M11 follow-up commits — 2026-12-22: `aa37a239` fixes the SSR credential match-arm syntax; `4ea93c5a` normalizes non-null weakly decoded UDP values to bool while retaining explicit null; `6ad9be89` and `af65cab1` apply formatting to the validator and regression assertions. These changes are included in the pending maintainer verification set.


M11 null UDP fixture correction (2026-12-22): the maintainer's first run exposed an overbroad test assumption. The pinned SSR field is a Go bool and the importer decoder does not admit explicit YAML null for `udp`; null parameter strings remain accepted as zero-value strings. The fixture now tests null protocol/obfs parameters with UDP omitted, and separately expects `udp: null` to be skipped. This is a decoder admission distinction, not a change to the SSR constructor. Regression correction: `cc702625`. Maintainer rerun pending.


## Mihomo M12 source baseline — SOCKS5 and HTTP(S) outbound (2026-12-22)

Pinned to MetaCubeX Mihomo tag `v1.19.34`.

Primary source references:
- [`adapter/outbound/socks5.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/socks5.go) — `Socks5Option`, `NewSocks5`, stream/TLS handshake and UDP ASSOCIATE.
- [`adapter/outbound/http.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/http.go) — `HttpOption`, `NewHttp`, CONNECT request, headers and Basic authentication.
- [`adapter/outbound/base.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/base.go) — `BasicOption`, `BaseOption`, UDP support and dialer behavior.
- [`common/structure/structure.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/structure/structure.go) — weak scalar conversion and null behavior.

### Constructor-derived behavior

**SOCKS5** `Socks5Option` embeds `BasicOption` and declares name/server/port, username/password, TLS, UDP, skip-cert-verify, name-cert-verify, fingerprint, certificate and private-key. TLS is constructed only when `tls` is true; its default TLS ServerName is the server address, with no separate SNI field. The SOCKS authentication object is supplied only when username is nonempty; a password without username is ignored by the handshake. UDP support is the explicit Base UDP flag (zero-value false). UDP ASSOCIATE resolves an unresolved destination locally through `ResolveUDP`; this is not a source option that selects remote DNS.

**HTTP** `HttpOption` embeds `BasicOption` and declares name/server/port, username/password, TLS, SNI, skip-cert-verify, name-cert-verify, fingerprint, certificate/private-key and `headers map[string]string`. TLS is constructed only when `tls` is true; SNI defaults to server and a nonempty explicit `sni` overrides it. The CONNECT request adds Basic Proxy-Authorization only when both username and password are nonempty. Custom headers are copied into the CONNECT request map and can override generated defaults, including Host/User-Agent/Proxy-Connection/Proxy-Authorization. HTTP does not declare or enable UDP support.

**Shared decoder semantics:** null scalar values are ignored and leave Go zero values. Weakly typed string decoding accepts strings and numeric scalar inputs (integer/unsigned/float) but not booleans. Weak bool decoding accepts booleans and signed/unsigned integers, with every nonzero integer true; it does not accept numeric strings. A map field requires a mapping; each non-null value must decode to its declared string type (numeric values are weakly converted, null map values are decoder errors). These are decoder facts, not a requirement to weaken importer resource/security policy.

**Credential distinction:** SOCKS5 username controls whether RFC 1929 credentials are sent; password alone has no effect. HTTP sends Basic authentication only if both username and password are nonempty. Do not normalize these two constructors to one shared credential rule. Preserve original secret bytes and ensure Debug/diagnostics do not reveal either field.

**TLS distinction:** certificate/key, fingerprint, name-cert-verify and skip-cert-verify are decoded even when TLS is disabled, but the constructors only build/use the TLS config when `tls` is active. The importer must distinguish type/schema admission from active TLS semantic validation and must not claim a handshake or certificate validation.

### M12 execution checklist — 50 checks

1. Compare every SOCKS5 option field with the importer mapping.
2. Compare every HTTP option field with the importer mapping.
3. Confirm both embed the exact v1.19.34 `BasicOption`.
4. Keep shared dialer semantics assigned to M14.
5. Require a nonempty server and valid nonzero port under the existing endpoint policy.
6. Confirm source decoder behavior for omitted server/port.
7. Confirm source decoder weak numeric port conversion and importer policy.
8. Validate username scalar shape.
9. Validate password scalar shape.
10. Preserve username bytes without trimming.
11. Preserve password bytes without trimming.
12. Keep username/password out of Debug and diagnostics.
13. Test absent username/password.
14. Test explicit null username/password.
15. Test empty username/password.
16. Test whitespace-only username/password.
17. Test numeric username/password conversion behavior or document deliberate stricter importer policy.
18. Confirm SOCKS auth is enabled only by nonempty username.
19. Confirm SOCKS password-only configuration does not activate authentication.
20. Confirm SOCKS username with empty password still supplies an auth object.
21. Confirm HTTP auth requires both username and password nonempty.
22. Confirm HTTP username-only configuration sends no Basic auth.
23. Confirm HTTP password-only configuration sends no Basic auth.
24. Validate TLS bool weak-decoder parity.
25. Test TLS false with otherwise well-typed TLS options.
26. Test TLS true activation.
27. Test integer zero/nonzero TLS values.
28. Test numeric-string TLS rejection by source decoder.
29. Validate skip-cert-verify bool/null behavior.
30. Validate name-cert-verify string/null behavior.
31. Validate fingerprint string/null behavior and source-specific semantics.
32. Validate certificate string/null behavior.
33. Validate private-key string/null behavior.
34. Validate certificate/private-key one-sided behavior without inventing a constructor rejection.
35. Confirm SOCKS5 TLS ServerName defaults to server.
36. Confirm SOCKS5 has no independent SNI field.
37. Confirm HTTP SNI defaults to server.
38. Confirm explicit HTTP SNI overrides server for TLS.
39. Confirm SNI is inert when TLS is disabled.
40. Validate HTTP headers mapping shape.
41. Validate HTTP header names and values without unsafe control injection.
42. Preserve header case and source values where semantically meaningful.
43. Test null/empty headers map defaults.
44. Test null header values against pinned map decoder behavior.
45. Confirm custom headers can override generated CONNECT headers; do not silently rewrite them.
46. Confirm SOCKS UDP defaults false and only explicit UDP activates Base UDP support.
47. Confirm HTTP has no UDP option; an opaque source udp key must never be projected as HTTP UDP capability (current importer preserves a well-typed bool as opaque data).
48. Confirm SOCKS UDP ASSOCIATE performs local unresolved-destination resolution; do not mislabel it as remote DNS.
49. Confirm `remote-dns-resolve`/`dns` are not fields in either pinned option struct unless another explicit importer layer owns them.
50. Add positive/negative/default/redaction regressions, reconcile matrix/status, then run focused crate, formatting, workspace and warning-denied Clippy checks.

**M12 non-goals:** no live SOCKS/HTTP authentication, TLS handshake, UDP relay, remote-DNS behavior invention, native runtime support claim, or duplication of M14 shared dialer validation. Native Mihomo `-t` validation remains part of M17.

**M12 status — maintainer-verified (2026-12-22):** the 50-check audit and implementation/regression slice are complete for the scoped SOCKS5/HTTP fields. The maintainer reports focused SOCKS5/HTTP regressions, `cargo fmt --all -- --check`, the full workspace all-target/all-feature test suite, and warning-denied workspace Clippy all passed. Coverage includes credential activation distinctions, secret redaction, weak bool normalization, active/inactive TLS semantics, certificate pins and client-certificate pairing, SNI defaults, HTTP CONNECT header validation/precedence, and SOCKS-only UDP semantics. Native Mihomo `-t` validation remains M17; shared BasicOption/dialer fields remain M14.


### M12 TLS pin and client-certificate clarification

The SOCKS5 and HTTP `fingerprint` fields are certificate SHA-256 pins, not browser/client fingerprints. The pinned `component/ca/fingerprint.go` rejects browser names such as `chrome` with an explicit instruction to use `client-fingerprint`; neither option struct declares `client-fingerprint`. When TLS is active, validate a nonempty pin as 32-byte SHA-256 hex (colon separators accepted). The shared CA loader only creates a client-certificate loader when certificate or private-key is nonempty; an incomplete pair fails key-pair/path loading. When TLS is inactive, these fields are decoded but not used by the constructor, so preserve them without applying active TLS semantics.


M12 importer type-policy note: Mihomo's generic weak string decoder can coerce numeric username/password/SNI/certificate/key and HTTP header map values to strings. This importer intentionally requires canonical YAML strings for credentials, TLS names/material and header names/values rather than silently converting numbers into secrets or wire headers. Boolean fields retain the constructor decoder's bool/integer compatibility and are normalized to booleans. This is a deliberate stricter importer admission policy, not a claim that Mihomo's decoder rejects numeric strings or numbers for string-typed fields.


## Mihomo M13 source audit baseline — remaining protocol-specific outbounds (2026-12-22)

Pinned source: MetaCubeX Mihomo v1.19.34. This is a source-schema audit, not a claim that every field is fully validated or supported by Proxyctl adapters.

The first pass confirmed that the importer already has dedicated validators and regression tests for most M13 protocol families. Existing validator entry points include Trojan fallback options; Hysteria v1/v2; TUIC; Snell; Mieru; SSH; OpenVPN; WireGuard/AmneziaWG; AnyTLS; MASQUE; TrustTunnel; ShadowQUIC; and Sudoku. Their existence is not sufficient evidence of field-complete parity: M13 must reconcile every YAML tag and constructor default against normalization, secret handling, nested values, null/weak-decoder behavior, and tests.

Authoritative v1.19.34 option-struct sources:
- [TrojanOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/trojan.go)
- [HysteriaOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria.go) and [Hysteria2Option](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria2.go)
- [TuicOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/tuic.go)
- [SnellOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/snell.go)
- [MieruOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/mieru.go)
- [SshOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/ssh.go)
- [OpenVPNOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/openvpn.go)
- [WireGuardOption and WireGuardPeerOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/wireguard.go)
- [AnyTLSOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/anytls.go)
- [MasqueOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/masque.go)
- [TrustTunnelOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/trusttunnel.go)
- [ShadowQuicOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/shadowquic.go)
- [SudokuOption](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/sudoku.go)
- [Adapter registration and protocol identifiers](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/constant/adapters.go)

### M13 execution slices

1. **M13-A — Trojan, Hysteria v1/v2, TUIC:** compare all option tags, auth/credential activation, speed/port-hop parsing, QUIC/UDP modes, TLS/ECH/certificate semantics, constructor defaults and preservation.
2. **M13-B — Snell, Mieru, SSH:** compare version-gated Snell obfs/PSK behavior, Mieru transport/port-range/traffic-pattern defaults, SSH auth/key/host-key behavior and secret redaction.
3. **M13-C — OpenVPN and WireGuard/AmneziaWG:** compare OpenVPN credential/certificate/TLS-key alternatives, peer-info/IP-stack/DNS options, WireGuard simplified-vs-peer forms, peer field isolation, key formats, Amnezia generations and runtime-only fields.
4. **M13-D — AnyTLS and MASQUE:** reconcile nested TLS/obfs/session fields, key/address families, network modes, IP-stack, DNS and fields that represent a tunnel lifecycle rather than a standalone node.
5. **M13-E — TrustTunnel, ShadowQUIC and Sudoku:** reconcile optional auth, QUIC/reuse options, HTTP-mask generations, multiplexing and constructor-only constraints.
6. **M13-F — cross-protocol reconciliation:** compare every M13 field against generic exclusion/preservation lists and normalized_options; add positive, negative, default/null, round-trip and Debug-redaction tests only for evidenced gaps.

For each slice, keep three dispositions separate: (a) accepted and normalized, (b) accepted and preserved source-native, and (c) rejected/diagnosed because unsupported or unsafe to flatten. Do not silently drop a field and do not infer runtime support from parser acceptance. Shared BasicOption/dialer fields remain M14; cross-protocol TLS/transport interactions remain M15; exact Mihomo native validation remains M17.

**M13 status:** source inventory and initial parser/test map recorded. Dedicated validators already exist for the protocol families above; field-by-field audit and maintainer verification have not yet been completed. First implementation slice is M13-A.


### M13-A finding — Hysteria port-hopping-only endpoints (2026-12-22)

The pinned Hysteria v1 and Hysteria2 option structs both allow an optional fixed Port alongside a Ports hopping range. Hysteria2's constructor explicitly rejects only when Port is zero and no server port range was parsed; Hysteria v1 passes the range into its UDP hopping transport. The shared ProxyNode model requires one non-zero u16 port, so mapping a range-only source entry to a node would require inventing a fixed endpoint. The importer continues to skip these entries rather than fabricate a port, but now reports a protocol-specific explanation instead of the generic missing server/port/credential reason. Regression covers Hysteria v1 and Hysteria2 range-only entries. Implementation commit: 88fabd0890f5987dbd9c1f58e783887bf0652027. Maintainer verification pending.

M13-A implementation slice (2026-12-22): added constructor-contract regressions for Hysteria v1 auth/speed/protocol fields, Hysteria2 password/obfuscation/port-hop/TLS-adjacent fields, and TUIC token/UDP relay/UDP-over-stream normalization, including invalid auth, missing obfs password, and conflicting token+UUID cases. The port-hop-only endpoint diagnostic is covered for both Hysteria generations. Commits: 88fabd0890f5987dbd9c1f58e783887bf0652027, d22a304a6735cef7a4cb5c8c8bea03f036fe237c, a1b9cf9f7deb8e132a8148fa4eba8e5a612bce8. Maintainer verification pending.

M13-A follow-up (2026-12-22): the constructor audit found that TUIC's signed integer fields for request timeout, UDP relay packet size, open streams, congestion window, receive windows and datagram frame size were type-checked but accepted negative values. Mihomo passes receive windows into uint64 QUIC fields and uses the other values in QUIC/packet-limit calculations, so negative inputs are not safe source values. The importer now rejects negatives for those seven fields while retaining zero because the constructor uses zero as a default sentinel. Regression fixtures cover each negative field. The pinned constructor also treats non-positive heartbeat interval as its default, so heartbeat remains outside this negative-rejection list. Maintainer verification completed on 2026-12-22: the focused constructor-contract regression, `cargo fmt --all -- --check`, the full Mihomo crate all-feature tests, workspace all-target/all-feature tests, and warning-denied workspace Clippy passed after the branch was reconciled with `origin/main`. This closes the verification checkpoint for the implemented M13-A changes, not the full Trojan/Hysteria/TUIC field audit; remaining option-tag and TLS/transport reconciliation stays open. Commits: 148c48558fed4c938c5d38cd5c87b1b7f15122dd, eba4964af95291bf7831d7746de02a29e01151be, fc925f5987f004cf72b18a00a51ee503b97cc724.

M13-A source-parity correction (2026-12-22): the pinned Mihomo `NewHysteria2` constructor parses `hop-interval` through `utils.NewUnsignedRange`, whose `NewRange` normalizes reversed endpoints; the constructor then maps a zero start to the 10-second default and clamps an end below that default. The importer previously rejected zero, zero-start ranges, and reversed ranges even though Mihomo accepts and normalizes them. Updated validation to accept the upstream unsigned scalar/range grammar (including empty/default and bracket/space-trimmed endpoints), while still rejecting malformed/multi-range and negative values. Added positive regression cases for `0`, `0-30`, `30-15`, `15-30`, and empty input; malformed range coverage remains negative. Code/test commits: `a330774e`, `453081a8`, `496fa2e3`. Maintainer verification pending.

M13-A TUIC authentication parity (2026-12-22): v1.19.34 selects token authentication only when `Token` is non-empty; otherwise it falls back to UUID/password authentication. The importer previously treated the mere presence of `token`, including an empty string or YAML null, as token mode and rejected a valid UUID/password fallback. Validation and identity extraction now use the same non-empty-token rule; non-empty token plus competing UUID/password remains rejected to avoid ambiguous credential loss. Added a synthetic empty-token fallback regression asserting both identity and secret. Commits: `9e32b24c`, `f0852ed5`, `48e60822`. Maintainer verification pending.


## M13-A verification checkpoint and M14 start — 2026-12-22

The maintainer reports that the Hysteria2 hop-interval normalization regression, TUIC empty-token UUID/password fallback regression, the full Mihomo all-feature crate suite, the workspace all-target/all-feature suite, and warning-denied workspace Clippy all pass after the stale reversed-range negative fixture was removed. This verifies the current M13-A implementation increment; it does not close the full Trojan/Hysteria/TUIC field audit or the remaining M13-B through M13-F work. Native Mihomo validation remains assigned to M17.

**M14 source baseline:** pinned to Mihomo v1.19.34 adapter/outbound/base.go (BasicOption, BaseOption, Base.NewBase, Base.DialOptions, BasicOption.NewDialer/NewTunnel) and common/structure/structure.go (tag decoding, key replacement, weak scalar conversion and null handling). BasicOption declares tfo and mptcp booleans, interface-name string, routing-mark Go int, ip-version DNSPrefer, and dialer-proxy string. DialerForAPI, TunnelForAPI, and ProviderName are internal-only (proxy:"-"), not YAML fields. BaseOption consumes name, adapter address/type, provider name and UDP plus the shared socket/dial preferences. DialOptions applies interface, nonzero routing mark, the four concrete IPv4/IPv6 preference modes, TFO and MPTCP; dual and unknown/default preference add no preference option. NewDialer gives the internal API dialer precedence, otherwise resolves a non-empty dialer-proxy by name, otherwise creates a direct dialer. Importer work must preserve source values/references and must not resolve chains, instantiate dialers, or claim OS/kernel support.

**M14 audit order:** (1) inventory every accepted outbound embedding BasicOption and separate internal-only BaseOption/provider metadata; (2) compare weak/null decoder behavior and aliases against the current strict validator; (3) reconcile UDP field presence and constructor defaults per protocol; (4) verify TFO/MPTCP/interface/routing-mark/IP-version types, ranges and preservation; (5) verify dialer-proxy non-empty string semantics and reference preservation without graph resolution; (6) reconcile name/provider/address/port decoding and zero/default behavior across all accepted outbounds; (7) add protocol-spanning positive, negative, null and conflicting-field regressions; (8) update matrix and source notes. Existing tests for dialer-proxy, interface/routing/TCP flags and IP-version are partial coverage, not M14 completion.


M14-B1 finding (2026-12-22): Mihomo v1.19.34 constant.DNSPrefer implements encoding.TextUnmarshaler and lowercases input before looking up dual/ipv4/ipv6/ipv4-prefer/ipv6-prefer. The importer previously admitted only lowercase spellings, rejecting mixed/uppercase spellings that Mihomo accepts. The validator now compares the five recognized values case-insensitively while retaining the original source spelling in the option archive; unknown strings remain rejected rather than inheriting Mihomo's decoder fallback to dual. Added positive regressions for mixed/uppercase spellings and retained the unknown/type negative cases. Commits: 90d985a48e137992e74ccbe8ef26adfd74019b29, 0eb0bd9ddf00caa084b633c5144fc292630d22d1. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.

M14-B1 is the first targeted shared-option correction, not completion of M14. Continue auditing all BasicOption embeddings, weak/null conversions, UDP defaults, provider/name handling, address/port conversion and dialer-proxy semantics.


M14-B2 finding (2026-12-22): Mihomo v1.19.34 common/structure/structure.go returns immediately for nil input before decoding the destination field, so explicit YAML null leaves the struct's existing zero/default value unchanged. The shared outbound importer had rejected null for UDP, dialer-proxy, interface-name, routing-mark, tfo, mptcp and ip-version. Validation now ignores null for these shared fields while retaining the original null in the structured source-option archive; malformed non-null values remain rejected. Added a VLESS regression asserting the node remains importable and all seven source nulls remain archived as null. Commits: 67534ae1b676f72f8074e73ff6659bbc1d7e00cd, b8f7c443928b39886ee74d6e6b2ae13706369a7e. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.

M14-B2 does not settle weakly typed non-null scalar conversions, UDP's protocol-specific defaults, or address/port coercion; those remain open.


M14-B3 finding (2026-12-22): adapter/parser.go constructs the v1.19.34 structure decoder with WeaklyTypedInput=true for every outbound. Its bool decoder accepts bool values and signed/unsigned integer values (zero=false, nonzero=true), but does not accept strings or floats. The shared UDP, TFO and MPTCP validators now use the same bool conversion contract for all relevant outbound protocols; null remains ignored as recorded in M14-B2. Regression coverage verifies integer 1/0 acceptance and source-type archival, while quoted string booleans and YAML string-like values remain invalid. Commits: 72b8155dea5adfadadaa72e1fd11c2f2d3015010, 94f9af6528665b302a99fb15b9e4fb18c00a105d. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.

M14 follow-up status after B4–B8: weak Go-int routing-mark decoding, explicit strict-string divergences, per-protocol UDP field/default behavior, endpoint/name policy, and case-insensitive underscore/hyphen key aliases have implementation and regression commits. The remaining M14 gate is final source-to-validator review, maintainer execution of focused Mihomo tests plus formatting/full workspace tests/Clippy, and correction of any resulting failures. Do not mark M14 complete until that verification is reported.


M14-B3 fixture correction (2026-12-22): maintainer testing found three stale negative assertions after the shared weak/null decoder parity changes. The pinned structure decoder accepts integer `1` as boolean true and skips explicit null values, leaving zero-value defaults intact. Updated the dialer-proxy null regression to expect a valid node with no active dialer-proxy option, the UDP integer regression to expect normalized `true`, and the ShadowsocksR null-UDP regression to expect a valid node with UDP left at its zero-value false default. Malformed non-null string/container inputs remain negative. Test-only commit: `15e194e499e4a0a8079f567b09ba43bc40a50e98`. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.


M14-B3 assertion correction (2026-12-22): the importer intentionally preserves source-native values in `ProxyNode::option`; Mihomo's weak decoder acceptance is a validation/compatibility rule, not a request to rewrite the archived source YAML. Therefore explicit null remains present as JSON null in the option archive, and integer `1` remains JSON number `1` rather than being rewritten to boolean true. Corrected the three assertions accordingly: dialer-proxy null, UDP integer 1, and ShadowsocksR UDP null. This preserves the distinction between source representation and Mihomo's decoded runtime value. Commit: `3782fcdd07bfefcf15004f66a875b64bfdc677d8`. Maintainer-verified (2026-12-22): maintainer reports focused Mihomo tests, formatting, full workspace all-target/all-feature tests and warning-denied workspace Clippy passed.

M14-B4 implementation (2026-12-22): the pinned structure.Decoder decodes Go int fields from signed/unsigned integers, floats (truncated by Go's numeric conversion), and base-0 integer strings when WeaklyTypedInput is enabled. The routing-mark validator now accepts these source forms, including negative values and values above uint32, while rejecting malformed/non-scalar values; the original YAML scalar remains source-native in the option archive. Added focused regression cases for signed integers, base-0 strings, floats and malformed inputs, and removed stale uint32/negative rejection expectations. Commits: f407e28bbe515dd8ab24a44e3cbdd445a51b586e, 0cbc30d8de76551cf146f1c17db1a917578de54c, 4053065032b298e9a0a1caacca69e588d9391cac, 15bd58558e4c1ed29821e31a957425fc2f819f22, d9376f93c92a23f9b05614bbe5de25253989e6b0. Maintainer verification pending. This slice does not yet settle the OS-level interpretation of negative/large routing marks or complete the interface-name/dialer-proxy weak-string policy. The current parser intentionally does not implement Go's base-0 underscore separators; a quoted `1_000` remains rejected and is covered as a strict-importer divergence.

M14-B5 UDP field/constructor audit (2026-12-22): compared every outbound type currently accepted by this importer with the v1.19.34 option struct and NewBase call. UDP is a declared, copied option for VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, WireGuard, Snell, Mieru, TrustTunnel, MASQUE, AnyTLS and SOCKS5. OpenVPN declares UDP but its constructor hardcodes Base UDP support true, so the option does not control capability. Hysteria, Hysteria2, TUIC, ShadowQUIC and Sudoku hardcode UDP true and do not declare a UDP option; SSH hardcodes false and has no UDP field; HTTP has no UDP field and leaves Base UDP false. The importer now rejects UDP presence for protocol structs without that field instead of retaining a key that Mihomo's strict structure decoder would reject. Updated the HTTP regression to assert a skipped entry. Implementation/test commits: 7bf4b3f6b712f35734384ff352f1c368e2122409, 4a4accad57a852017b66b74095b7ebeff4a70303. Maintainer verification pending.

M14-B6 endpoint/name policy (2026-12-22): audited the v1.19.34 weak decoder against the importer endpoint model. Mihomo's generic string decoder can coerce numeric scalars into Go strings, and its uint16 port fields can receive weak integer conversions; the importer intentionally keeps endpoint identity canonical instead of reproducing surprising coercions/wrapping. Server and optional name must be YAML strings; a non-string name is now rejected rather than silently omitted. Ports accept positive decimal integer scalars, decimal numeric strings and integral floats only, within 1..=65535; booleans, negative/zero/fractional/out-of-range values and base-prefixed strings remain rejected. Existing regression coverage already exercises the numeric-string/integral-float and invalid port cases; added name/server type regression. Commit: ff4b0c75b310bc5130fe945e0e62f54fc3e32739, cb030e9be047b2c03f32c5d66c50868bf548b062, 7827a42ce0edbdca849a152bd15b212c7ae1e683, 5e2c4eda183c2da0aa7dba178a8e1904398ef990. Maintainer verification pending. OpenVPN's omitted port default remains 1194; Mieru uses the first endpoint in port-range; WireGuard derives its endpoint/port through the dedicated endpoint path.

M14-B7 common string-field divergence (2026-12-22): v1.19.34's weak string decoder converts numeric scalars to strings for interface-name and dialer-proxy. The importer deliberately requires a non-empty, control-free YAML string for both fields (null remains accepted as the decoder's zero/default behavior); empty dialer-proxy is rejected rather than silently treated as direct dialing, and numeric/float scalars are rejected rather than reinterpreted as interface or proxy names. Added numeric and float negative regressions alongside existing empty/container/type cases. This is a documented strict importer policy, not an upstream decoder limitation. Commit: 7289fe0fafa7fd69e183d07b0e841d9799c7e259. Maintainer verification pending. Numeric IP-version scalars are also rejected: Mihomo would weakly stringify them and then fall back to dual-stack for unknown text, while the importer requires one of the five explicit supported values.

M14-B8 shared-field key normalization (2026-12-22): v1.19.34's structure decoder applies DefaultKeyReplacer (underscore to hyphen) and case-insensitive field matching. The importer previously validated only exact lowercase hyphenated keys, leaving accepted aliases such as interface_name, routing_mark, ip_version and dialer_proxy outside the shared validators. Added a shared lookup that recognizes the upstream key normalization for UDP and every BasicOption field, rejects duplicate/colliding aliases as ambiguous, and retains source-native option keys/values. Added a cross-field alias regression and duplicate interface alias rejection. Commits: c64f105b8438baad6de3226d8687642fb2bec06f, 7c66d509ddf095bfc996b6619481adff532ceeca. Maintainer verification pending.

M14-B9 inheritance inventory: source review of the exact v1.19.34 option structs confirms every outbound currently accepted by this importer embeds BasicOption: VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, WireGuard, Snell, SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku, OpenVPN, Hysteria, Hysteria2, TUIC, AnyTLS, SOCKS5 and HTTP. DialerForAPI, TunnelForAPI and ProviderName remain internal-only fields excluded by the `proxy:"-"` tags; no YAML provider-name override is admitted. Shared validation is centralized in normalized_options, which runs for every accepted node. The importer archives the named dialer-proxy reference but does not resolve group/proxy graphs or create a dialer. This inventory closes the source-struct inheritance question; it does not certify native runtime activation. Source pin: Mihomo v1.19.34 adapter/outbound/*.go and adapter/parser.go.

M14-B4 test-fixture correction: the first authored regression fixture had over-escaped Rust newline/quoted-scalar literals; corrected the source literals so YAML receives actual line breaks and quoted base-0 integer strings. Test-only commit: 5cab10ec3f0eb6d27df3cbb269cc7cf8de1bf498. Maintainer verification pending.

M14 maintainer verification update (2026-12-22): maintainer reports the Mihomo test suite (128 tests) and full workspace test suites passed, including the package/integration suites shown in the run. Workspace Clippy then found one `collapsible_if` lint in the shared normalized-key lookup; fixed on main in 476aef047c9863620720ca91126fdcffabcff359. Re-run formatting and warning-denied workspace Clippy after pulling this fix; M14 was subsequently closed after the maintainer reran the full check set successfully; see the M14 acceptance update below.


## Combined Mihomo M15–M17 campaign — 2026-12-22

M15, M16 and M17 are being executed as one completion campaign while preserving their dependency order.

### M15 — cross-protocol TLS, transport and nested-option consistency

Reviewed the shared normalization path and its existing regression coverage. The current test suite has dedicated cases for TLS activation/inactive TLS fields, certificate SHA-256 pins versus client fingerprints, client-certificate pairing, ECH and REALITY modes, TLS names, nested TLS aliases/conflicts, WebSocket/HTTP/H2/gRPC/XHTTP/MKCP/Mekya settings, smux limits and mutual exclusion, plugin TLS activation, and source-native option preservation. Any source field accepted but not normalized must remain archived; parser acceptance does not imply runtime activation.

The exact pinned-source differential remains the acceptance criterion. M15 is not marked maintainer-verified until the post-campaign focused/workspace tests and Clippy pass.

### M16 — exact v1.19.34 outbound registry and importer disposition

Pinned `adapter/parser.go` registers 28 canonical types: `ss`, `ssr`, `socks5`, `http`, `vmess`, `vless`, `snell`, `trojan`, `hysteria`, `hysteria2`, `wireguard`, `tuic`, `shadowquic`, `gost-relay`, `direct`, `dns`, `reject`, `rematch`, `ssh`, `mieru`, `anytls`, `sudoku`, `masque`, `trusttunnel`, `openvpn`, `tailscale`, `zerotier`, and `easytier`.

The importer intentionally maps 20 canonical protocol families into standalone `ProxyNode` records. The remaining eight registered types are not silently flattened: `gost-relay`, `direct`, `dns`, `reject`, and `rematch` do not map to the standalone server/port node contract; Tailscale, ZeroTier and EasyTier require overlay identity/peer/route state. The parser also rejects the non-native aliases `shadowsocks`, `hy2`, and `socks`; only `ss`, `hysteria2`, and `socks5` are registered in the pinned parser. Type identifiers are case-sensitive in the upstream switch, so importer-side case folding was removed and uppercase spellings are now skipped. This corrected a previous importer over-acceptance. Regression coverage and safe skip reasons were updated.

Types absent from the pinned switch (including Naive, Juicity, OpenConnect, standalone ShadowTLS, AmneziaWG, DNSTT, VayDNS, MasterDNS, ping-tunnel and chain labels) remain explicitly unsupported by this source-core version. A protocol existing in the shared model or another core does not make it a Mihomo v1.19.34 outbound.

### M17 — native differential validation

Added [MIHOMO_NATIVE_VALIDATION.md](MIHOMO_NATIVE_VALIDATION.md), with an exact-version precondition, the positive TLS/WebSocket/gRPC smoke fixture, a negative wrong-type ALPN fixture (unknown fields are ignored by Mihomo's decoder), and an expanded M1 source-audit differential matrix for REALITY/VLESS, Hysteria v1, WireGuard and AmneziaWG. Native `mihomo -t -f` execution and the Rust focused/workspace acceptance commands remain pending.

**M17 remains pending** until the maintainer runs both fixtures with a binary identifying as v1.19.34 and reruns the focused tests, formatting, full workspace tests, and warning-denied Clippy after pulling the campaign commits. Do not mark Mihomo complete or start the next core importer until those results are recorded.


M14 maintainer acceptance (2026-12-22): maintainer reports the focused Mihomo tests, workspace all-target/all-feature tests, formatting check, and warning-denied workspace Clippy all passed after the final collapsible-if correction. M14 is complete and maintainer-verified. M15–M17 are the active combined campaign.


## sing-box dual-version completion — active schema campaign (2026-12-23)

The shared importer/version-track architecture and initial 1.14.10 / 1.15.0-beta.4 compatibility gates are in place. Continue source-driven completion in independently reviewable batches; do not mark sing-box complete until every registered schema family has an explicit validated, archived-only, unsupported, or build-profile-dependent disposition and native validation has been run against both exact binaries.

Current batch: nested DNS transport baseline. TCP, UDP, TLS, HTTPS, hosts, local, mDNS and FakeIP now have nested shape/type validation with version-aware dial bind-address handling. DNS rule objects and the platform/build-integrated transports still need dedicated validators. Beta-only IKEv2/SSTP DNS transport registration is not yet implemented. See SING_BOX_DUAL_VERSION_AUDIT.md for exact scope and remaining gaps.

Next batches, in order:
1. Complete remaining DNS transport schemas and DNS rule/action schemas, including beta-only IKEv2/SSTP registry gates.
2. Replace shallow inbound type/tag checks with exact per-inbound option schemas and version/build registry dispositions.
3. Complete endpoint schemas: IKEv2/SSTP/MASQUE for beta4, then re-audit shared OpenVPN/OpenConnect/WireGuard/Tailscale fields and cross-version deltas.
4. Complete services and certificate-provider schemas, including nested ACME/provider options and version-specific registries.
5. Complete route/rule-set schemas, rule/action discriminated unions, experimental/profile sections, certificate/log/NTP/network-namespace/http-client definitions.
6. Audit every accepted outbound's exact option fields, nested protocol/TLS/transport/multiplex/QUIC options, defaults, deprecated fields and constructor constraints under both tags.
7. Close cross-version differential fixtures and native checks with sing-box v1.14.11 and v1.15.0-beta.5. Native validation remains a separate acceptance gate.

Maintainer verification is pending for the newly committed DNS batch. Do not start mobile formats until sing-box and Xray core coverage are complete.

### 2026-12-23 sing-box DNS batch compiler correction

GitHub main received a focused compile-correction commit (`8c5caa653d065472901ba1a1bb0f3f5024b2044b`) for the active sing-box nested-DNS/schema work. It fixes the DNS port/list invalidity expression, makes the route-options validator visible to its parent module, uses a slice for the version-dependent 1.14/1.15 route-match allowlists, corrects the Go-duration helper argument, and repairs a missing match-arm comma. This is a source-level correction only. Maintainer formatting, focused tests for isolated 1.14 and 1.15, both-version/all-feature tests, and warning-denied workspace Clippy remain pending; do not mark the batch verified until the maintainer reports those results.


### SB-2 compile-feedback correction — rule-set tag lookup (2026-12-23)

Maintainer compilation of the SB-2 integration repair found an ambiguous `HashSet<String>::contains` lookup in TUN route-address-set reference validation. The iterator item is `&&str`; passing `tag.as_ref()` left the borrowed lookup type ambiguous. The lookup now passes `*tag`, explicitly querying by `&str` while preserving the same rule-set membership check. Commit: `ea3b5d45edf1e6e630262988fcf0b1161f2540d0`. Formatting, focused tests for both sing-box feature tracks, full workspace tests and warning-denied Clippy remain pending maintainer rerun; SB-2 remains open.


### SB-2 maintainer test-feedback repair — inbound dispatch restoration (2026-12-23)

The maintainer's first post-compile test run exposed that the temporary SB-2 dispatcher restoration still routed several supported inbound types through the permissive fallback. Restored the missing protocol-specific validators from the last complete inbound-schema snapshot and reconnected explicit dispatch for Naive, VLESS, AnyTLS, ShadowTLS, Hysteria, Hysteria2 and TUIC. The dispatcher now rejects any unhandled registered type rather than returning success by default. Also restored the version-specific detour shape rule: string detours remain accepted on 1.14, while 1.15 accepts either string or { "tag": ... } detours. Commit: 7b2a914b465829632df33c4f9591750c78397791.

The same run found Clippy's chunks_exact_to_as_chunks lint in UUID parsing; changed the fixed-width UUID byte loop to as_chunks::<2>() with explicit length/remainder checks. Commit: 72128b96e59eca92c3e5da5a314da0505ec9344.

The maintainer output also includes a remaining failure for the expanded direct-inbound fixture (192.0.2.1 plus interface/routing/keepalive options). That case remains under investigation; do not close SB-2 until it and the full 1.14/1.15 suites pass. The reported dead-code warning for valid_nonnegative_go_duration should disappear once the restored Hysteria/TUIC validators are compiled, but must be confirmed by the maintainer's rerun.

#### SB-2 inbound validator correction (2026-12-23)

The maintainer's latest feature-matrix run exposed five inbound-validator fixture failures across the 1.14, 1.15 beta, and all-feature builds. Corrected VMess user validation to require a non-empty user array and detect duplicate UUIDs across canonical/compact UUID spellings; corrected Trojan users to require a non-empty user array and present string passwords without incorrectly rejecting repeated passwords; updated the VLESS positive fixture to use distinct user IDs; changed the Tailcat positive fixture to a valid 32-byte Base64 private key; and declared the direct inbound fixture's referenced network namespace in its synthetic root profile. These are source/test corrections only. The maintainer must rerun the focused 1.14/1.15 tests, workspace tests, formatting and Clippy before SB-2 can be closed.

#### SB-2 follow-up fixture corrections (2026-12-23)

The next maintainer run isolated three remaining test-fixture problems. The VMess positive-format fixture now uses distinct UUID identities (the negative cases continue to cover duplicate normalized UUIDs). The minimal Tailcat positive fixture now specifies a non-zero DERP region, satisfying the inbound's DERP selection constraints. The shared basic-inbound profile fixture no longer injects the 1.15-only `network_namespaces` root option into both version tracks, and its common direct-inbound case no longer references a namespace; version-specific namespace-reference coverage remains in the dedicated 1.15 profile-reference tests. Await fresh local feature and workspace test results before closing SB-2.

### SB-3.3 implementation notes — source/diff audit complete, maintainer verification pending

The secondary standalone outbound schemas now have strict version-aware validation and regression coverage. Validators are applied both to individual ProxyNode parsing and to corresponding entries in profile-level outbounds, closing the earlier gap where malformed protocol objects could pass profile graph validation without passing their protocol schema.

- Snell validates the required v4/v6 discriminator, non-empty PSK, v4-only obfuscation fields and enum, v6-only mode enum, optional user key (including the upstream 255-byte limit), reuse and TCP/UDP network list. The exact sing-snell v4/v6 constructors and ParseObfsMode were checked.
- SSH validates server and the constructor default port semantics (omitted/zero port maps to 22), optional string credentials and paths, listable private/host keys and host-key algorithms/cipher/MAC/KEX preferences. Inline private key and path are mutually exclusive; a non-empty passphrase without either key source is rejected rather than ignored. Key material syntax and filesystem path availability remain native/runtime checks.
- SOCKS validates version 4/4a/5, optional credentials, TCP/UDP network list and bool/object UDP-over-TCP representation with version bounds.
- HTTP validates stable 1.14 base fields and beta5 version 0–3 transport variants independently. HTTP/2 and HTTP/3 receive-window/time/stream/packet options are beta-only and admitted only for the matching HTTP version; HTTP/3 requires TLS, HTTP/2 without TLS is rejected when fallback is disabled, and HTTP/2/3 reject HTTP/1-only path/Host options. Stable 1.14 rejects all beta-only version/transport fields.
- ShadowTLS validates default/version 1–3, required enabled TLS, v2-only ECH, and the v1 TLS 1.2 override semantics (conflicting min/max versions are rejected).
- AnyTLS validates required enabled TLS, server/port, timer strings, integer minimum idle session, metadata and the constructor TCP Fast Open incompatibility.
- Naive validates required enabled TLS and mirrors constructor-unsupported TLS options (SNI disable, insecure, ALPN, TLS min/max, cipher/curve preferences, client certificates/keys, fragmentation, kernel TLS, uTLS and REALITY). ECH remains supported; ignored duplicate certificate/ECH config sources and unsupported legacy ECH flags are rejected. Header values are limited to one because the upstream constructor consumes only the first value. Receive-window units, UDP-over-TCP and QUIC congestion enums are checked. The beta-only connection receive window and rotation interval remain rejected by stable 1.14.
- Naive is registered in both tags through either the real with_naive_outbound registration or the !with_naive_outbound error stub. Schema acceptance does not claim that a particular binary includes Naive runtime support.

Regression fixtures cover positive and negative forms for all seven protocols, profile-level schema enforcement, SSH auth/key list shapes and conflicts, Snell version/field conflicts, SOCKS auth/network/UoT, HTTP version and transport gates, ShadowTLS TLS/ECH/version rules, AnyTLS TLS/TFO/timer types, Naive TLS unsupported fields, header truncation, duplicate file/config sources, receive-window units and stable/beta boundaries.

Upstream references: [v1.14.11 registry](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/registry.go), [v1.15.0-beta.5 registry](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/include/registry.go), [Snell options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/snell.go), [Snell constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/snell/outbound.go), [SSH options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/ssh.go), [SSH constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/ssh/outbound.go), [SOCKS/HTTP options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/simple.go), [HTTP beta transport options](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/http.go), [SOCKS constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/socks/outbound.go), [HTTP constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/http/outbound.go), [ShadowTLS options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/shadowtls.go), [ShadowTLS constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/shadowtls/outbound.go), [AnyTLS options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/anytls.go), [AnyTLS constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/anytls/outbound.go), [pinned AnyTLS client](https://github.com/anytls/sing-anytls/tree/v0.0.11), [Naive options](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/naive.go), [Naive constructor](https://github.com/SagerNet/sing-box/blob/v1.14.11/protocol/naive/outbound.go), and [Naive real/stub registration](https://github.com/SagerNet/sing-box/blob/v1.14.11/include/naive_outbound.go).

Implementation commits: 201edc8 (initial secondary validator wiring), 55747c4 (Naive receive-window optionality), b8030cb and 0eea41a (protocol regressions), b762c8e (profile-level validator wiring), fd0f97e (profile-level regressions), ec8a917 and 3263af8 (constructor ignored-option constraints), and 6aa1a10/b031241 (duration and fixture corrections). Static audit found no duplicate top-level functions, confirmed both parser and profile-validation call sites, and confirmed the Naive receive-window calls and optional duration argument types. No Rust compilation or tests were run by the implementer; maintainer formatting, focused stable/beta feature-track tests, full workspace tests and warning-denied Clippy remain pending.

**2026-12-24 SB-3.4 QUIC outbound audit:** Compared both pinned `option/hysteria.go`, `option/hysteria2.go`, `option/tuic.go`, `option/http.go`, and `include/registry.go`/QUIC build helpers. Added strict Hysteria, Hysteria2 and TUIC validators with version-aware TLS/dialer handling, QUIC limits, credentials, obfuscation, bandwidth, port hopping, Hysteria Realm, and graph references. The source audit corrected four compatibility gaps: Hysteria's byte-rate fields take precedence over Mbps fallback fields (both may be present); a nonzero `server_port` conflicts with nonempty `server_ports`; syntactically valid hop intervals remain accepted when no port range is configured (the upstream client has no hop schedule to apply); and Hysteria2 Realm named HTTP-client references must resolve against root `http_clients`. Added positive/negative fixtures for each. SB-3.4 source audit complete; maintainer Rust verification remains deferred until SB-3.5 is complete.

**2026-12-24 SB-3.5 profile-preservation correction:** The final outbound audit confirmed that Hysteria/Hysteria2 port-hopping and Hysteria2 Realm configurations are schema-valid but have no single fixed destination server port. They are therefore validated and retained as profile-level outbound data rather than flattened into a `ProxyNode`. Added explicit skip dispositions and regression coverage. The audit also aligned Hysteria's `auth_str` precedence with its constructor, and Hysteria2 Realm port-mapping semantics with upstream: only an enabled mapping conflicts with IPv6, disabled mapping timers are inert, and nonpositive enabled timers select upstream defaults. SB-3.5 remains active for the remaining cross-protocol closure review.


### SB-3 maintainer verification follow-up — 2026-12-24

The latest maintainer run reduced the focused structured importer failures to seven assertions and exposed a dead-code warning after strict outbound-schema checks were separated from the production profile-reference path. Commit `21ace60` marks the strict combined validator as test-only (so production Clippy does not report it), tightens the SSH scalar-key/path conflict, and validates cache-file RDRC durations with the sing-box day suffix (`d`) while retaining ordinary Go duration parsing elsewhere. This is a partial correction only: the direct-detour negative fixture, QUIC/Realm validation, profile archival behavior, Snell parsing, and WireGuard endpoint acceptance still require targeted diagnosis and maintainer reruns. SB-3 remains open; no Rust tests or Clippy were run by the implementer.


Additional SB-3 corrections on 2026-12-24: `0ffa317` enforces the minimum 12-character Snell v6 PSK expected by the pinned constructor; `bb140c3` fixes the beta Naive rotation-interval fixture to include required TLS; `c8f900d` rejects a direct outbound detouring through a block sink; and `919d2d2` archives root `outbounds` so profile-only Hysteria2 Realm and port-hopping entries are not lost, while replacing all-zero WireGuard test keys with nonzero 32-byte fixtures. The earlier `21ace60` correction also handles the day suffix for experimental cache RDRC timeouts and removes the production dead-code warning. These changes are source-reviewed but not yet maintainer-verified; remaining QUIC/Realm assertions must be checked on the next local run.


**2026-12-24 SB-3 maintainer follow-up:** The latest all-features run passed Clippy but exposed five remaining structured-importer assertions. Follow-up commits e923e74 and f8ea1ac address the test findings: WireGuard endpoint peers now require nonempty allowed_ips as required by the pinned endpoint schema; the malformed STUN fixture now uses an explicitly bracketed IPv6 host with an invalid port (an unbracketed IPv6 literal ending in :3478 is itself a valid bare IPv6 address); SSH inline-key and key-path cases are tested separately because they are mutually exclusive key sources; and root outbounds remain archived without being counted as a skipped profile section, leaving rejected-entry counts to reflect actual unimported outbound entries. Static source review found no duplicate top-level functions and confirmed each changed branch. No Rust tests were run by the implementer; maintainer formatting, focused 1.14/1.15 tests, all-features tests and warning-denied Clippy remain pending.


### SB-3 maintainer follow-up — 2026-12-24 (second correction pass)

The next maintainer run exposed two schema/fixture failures across the focused 1.14/1.15 tracks and two profile-path/reporting failures in the combined all-feature matrix. Corrections committed on main: `60bed6e` permits beta WireGuard peers to omit `allowed_ips` (while stable 1.14 still requires it and mixed legacy/tagged peer modes remain rejected), and replaces the Hysteria2 negative STUN fixture with a malformed explicit port because a bare hostname is valid. `c1a6d93` and `7ccd7bf` make the legacy facade treat archived root `outbounds` like the versioned importer (not a skipped section), and make the non-mappable-outbound test fixtures satisfy their own valid group/Tor schemas so the test exercises skip disposition rather than malformed profile rejection. Static review only; maintainer formatting, focused 1.14/1.15 tests, all-feature tests and warning-denied Clippy reruns are pending. SB-3 remains unverified.

**2026-12-24 SB-3 Hysteria2 fixture correction:** Commit `5333234` replaces the invalid-case fixture that used a disabled Realm port-mapping object with a valid `10s` timeout. Upstream documents `10s` as the default timeout and permits the mapping object; the negative fixture now uses `not-a-duration` so it tests duration validation rather than rejecting a valid configuration. This is a test-only correction, source-reviewed but not yet maintainer-verified. SB-3 remains open pending focused and full local reruns.

**2026-12-24 SB-3 follow-up:** Commit `e5a131a` removes WireGuard `on_demand` from the unconditional malformed-endpoint fixtures and adds explicit versioned assertions: stable 1.14 rejects it, while 1.15 beta accepts it, matching the pinned endpoint schema. Commit `e9e3485` supplies valid server public/disco keys and a nonzero DERP region in the Tailcat outbound skip fixture; beta profile validation checks those required fields even when the outbound is intentionally not flattened. The selector/urltest fixture now supplies an explicit default and explicit interval/idle timeout so its skip-disposition assertions exercise valid group schemas. Source-reviewed only; maintainer formatting, focused 1.14/1.15 tests, all-features tests and warning-denied Clippy remain pending. SB-3 is not verified.

**SB-4 maintainer verification — CLOSED (2026-12-24):** the maintainer confirms the complete check set passed after commit `b25d5b13723f94ee329619bce29cdc04655f741c`: `cargo fmt --all -- --check`, `cargo test -p proxy-import-structured --all-features -q`, `cargo test --workspace --all-targets --all-features -q`, and `cargo clippy --workspace --all-targets --all-features -- -D warnings`. SB-4.1 through SB-4.6 are maintainer-verified on stable sing-box v1.14.11 and prerelease v1.15.0-beta.5. The phase covers the exact endpoint registry/envelope, existing endpoint differential, IKEv2, SSTP and MASQUE client/server schemas, and cross-endpoint dependency/reference graph. Endpoint records remain archived profile data and are not activated or flattened into standalone nodes. Native exact-binary sing-box validation remains a separate SB-7 requirement.


**SB-5 maintainer-test failure triage (2026-12-24):** corrected three stale/invalid regression fixtures exposed by the first full local test run. HTTP/3 (`version: 3`) accepts the embedded HTTP/2 fields, so the shared-client negative fixture now tests a malformed field type; Cloudflare Origin CA's inline HTTP/3 client fixture likewise now uses a malformed `max_concurrent_streams` type rather than a valid QUIC/HTTP2 option. The SSM API service fixture now declares the managed Shadowsocks inbound referenced by its path map, satisfying the cross-section reference contract while preserving the original service archive assertion. Refactored the HTTP-client reference validator to take a context struct, eliminating the Clippy `too_many_arguments` failure without suppressing the lint. Commits: `6386880`, `6ef220e`, `b8aebbc`. These are source-backed test/maintainability corrections; maintainer-local rerun of both stable/beta feature suites, formatting, workspace tests and warning-denied Clippy is still pending.


## SB-6 — Route root, route rules, match semantics and actions

**Pinned schema tracks:** stable sing-box v1.14.11 and prerelease v1.15.0-beta.5. The SB-6 route, rule-set, experimental-option, HTTPClient/Dialer/DomainResolve/TLS and OutboundReference source files were also diff-checked against v1.15.0-beta.6. Those option/runtime files are identical; the pinned github.com/sagernet/sing dependency is unchanged. experimental/clashapi/server.go only adds WebSocket-origin middleware, not a configuration schema or detour-binding change. Beta.5 remains the phase pin so this overlay does not silently change the target of earlier sing-box phases. This phase is schema/profile validation only; the importer does not instantiate a router, activate sniffers, apply routes, resolve DNS, fetch rule sets, or mutate interfaces.

| Sub-phase | Scope | Acceptance focus |
|---|---|---|
| **SB-6.1** | Route root and shared route options | Strict root fields, GeoIP/Geosite options, defaults, resolver and HTTP-client fields, scalar/list/map types, and exact reference-field shapes. |
| **SB-6.2** | Route rule schema | Default/logical discriminators, strict field allowlists, top-level actions, nested match-only rules, recursion and resource bounds. |
| **SB-6.3** | Route matcher semantics | Version-specific matcher fields and enums, IP/CIDR, ports/ranges, interface maps, domain matcher constraints and reference-bearing matchers. Go RE2 compilation remains native-only. |
| **SB-6.4** | Route action schemas | Route, bypass, route-options, reject, hijack-dns, sniff and resolve variants; field allowlists, version gates and constructor-facing constraints. |
| **SB-6.5** | Rule-set schemas | Inline/local/remote variants, headless rules, format inference, update and HTTP-client options. |
| **SB-6.6** | Route/rule-set reference closure | Outbound, inbound, DNS server, endpoint, rule-set, preferred-route and download-detour references, including nested logical rules. |
| **SB-6.7** | Experimental sections | Cache-file, Clash API, V2Ray API and debug option schemas, version/deprecation gates and side-effect boundaries. |
| **SB-6.8** | Closure audit | Reconcile every field against both tagged sources, close the positive/negative fixture matrix, review archival/preservation and document native-only checks. |

### SB-6.1–SB-6.4 implementation checkpoint (2026-12-24)

The existing route implementation was audited against the exact v1.14.11 and v1.15.0-beta.5 option structs, custom decoders and runtime action constructors. This was a gap-fix pass, not a rewrite.

- **SB-6.1:** route root validation covers the pinned RouteOptions, GeoIP/Geosite options, strict root keys, final/default fields, duration/mark/network forms and profile-level route references. Stable v1.14.11 accepts string references; beta5 retains those string forms and additionally accepts OutboundReference objects. The object form is beta-only; string compatibility is shared.
- **SB-6.2:** top-level default/logical route rules and nested match-only rules have strict versioned allowlists, logical recursion bounds, non-empty nested match conditions, and action separation. Unknown rule discriminators and action-bearing nested rules are rejected.
- **SB-6.3:** stable string CIDRs versus beta Prefixable CIDRs, versioned protocol/network enums, interface-address maps, beta-only gateway/DNS map matchers, listable ports and exact source port-range syntax are validated. Empty domain and domain_suffix entries are rejected. Go RE2 compilation for domain_regex, process_path_regex and package_name_regex remains an exact-binary native check.
- **SB-6.4:** all seven route action variants are validated with strict action-specific fields. Stable boolean versus beta enum/string tls_fragment, the beta-only resolve.route_only, legacy tls_record_fragment, reject constraints and sniff protocol registries are versioned. A source comparison found and fixed a missing constructor constraint: tls_spoof_method is invalid unless a non-empty tls_spoof value is also supplied. Upstream tlsspoof.ParseOptions enforces this in both pinned versions.

A second exact-tag source comparison confirmed that beta5 uses OutboundReference for route.final, GeoIP/Geosite download_detour, route-rule action outbound and remote RuleSet download_detour. The tagged OutboundReference.UnmarshalJSON accepts both legacy string tags and beta object forms; the importer preserves string compatibility on both tracks and accepts/resolves object forms only on beta.

Implementation commits: d8aee976d4eb6658678ff3833a33f99d06d41d82 (TLS spoof method dependency), 6594b30ce24820e000a1f7142d863c5fbab639d6 (initial route-root shape change), e960ef87c42d53fdbfb224d59fe285323e8f6291 (route reference regressions), and 82933b90e94f3ce9745d26d8d1fce1ed142a7116 (correct stable/beta root reference shape differential), 71d3428a6540983fae047e1dd6272323f10052a2 (route action version/constructor regressions), and a65afd5a6803811c01f9527f6a5411a7ad5522a9 (beta matcher registry regressions).

### SB-6.1–SB-6.4 maintainer verification (2026-12-24)

The maintainer reported that the requested stable-only, prerelease-only, combined-version, all-feature, workspace, formatting and warning-denied Clippy checks passed. SB-6.1–SB-6.4 are therefore maintainer-verified for the pinned stable v1.14.11 and prerelease v1.15.0-beta.5 schema tracks. This does not claim exact-binary native fixtures passed.

### SB-6.5–SB-6.8 implementation checkpoint (2026-12-24)

- **SB-6.5:** inline/local/remote RuleSet schemas and default/logical headless rules are covered. Format inference follows upstream URL/path extension behavior, including dotfiles and escaped path characters. Remote update intervals and nested HTTP-client, dialer, resolver and TLS durations use sing-box's custom duration grammar (including day units); HTTP/2/HTTP/3 receive windows use the exact MemoryBytes suffix table. HTTP-client version 0 defaults to HTTP/2, version 1/2/3 field allowlists are checked, and Apple-engine constructor restrictions are mirrored. Empty HTTPClientOptions values are distinguished from non-empty values for download-detour conflict checks; HTTP-client references are closed. String download_detours remain accepted on both tracks; beta additionally accepts OutboundReference object forms. Local/remote file contents remain native-only because import must not read user files or fetch URLs.
- **SB-6.6:** the reference graph now closes route final, GeoIP/Geosite and remote RuleSet download detours, route action targets, inbound matchers, DNS resolvers, endpoints, rule-set tags, preferred routes, shared/inline HTTP clients and Clash API external-UI download detours. Nested logical route/DNS rules are included; missing and duplicate targets are rejected. DNS client, optimistic DNS, DNS route-action and inbound Reality timeout fields use the tagged badoption.Duration grammar rather than standard time.ParseDuration.
- **SB-6.7:** experimental cache-file, Clash API, V2Ray API and debug options are reconciled with both tagged option structs and runtime constructors. Beta-only cache buffer/flush fields, exact MemoryBytes units, badoption.Duration day units, nullable pointer fields and deprecated Clash API cache fields are covered. `debug.oom_killer` is a nullable `*bool` at decode time, but the tagged `checkDebugOptions` rejects every non-null value (including `false`); only absent or explicit `null` is accepted. Clash API download detour retains string compatibility on both tracks and additionally accepts beta OutboundReference objects; all forms are reference-resolved. Import never starts services/listeners, performs cache I/O, or applies runtime debug changes.
- **SB-6.8:** source closure compared both pinned tags and the SB-6 beta.6 overlay; reviewed profile preservation and non-activation. route and experimental remain archived verbatim in the sing-box profile section, with explicit skipped reasons; no route, rule set, DNS or experimental service is activated. Go RE2 compilation, native rule-set file parsing, route-action constructor checks and service construction remain in the native validation guide.

SB-6.5 through SB-6.8 are implemented, source/diff-audited and maintainer-verified on 2026-12-25. The maintainer confirmed the stable v1.14, beta v1.15, combined-feature, all-feature, workspace all-targets/all-features, formatting and warning-denied Clippy checks passed after the final SB-6.7 archive-fixture correction. SB-6.8 confirms route and experimental profile sections are archived verbatim with explicit skipped reasons and remain inactive. Exact-binary native checks remain separately pending in SING_BOX_NATIVE_VALIDATION.md.

Implementation commits for SB-6.5–SB-6.7: 5f8b09ce, 5c1b7efb, 0dd6724f, 0b89b3ad, 81848df4, bfcf21ab, a69ecda8, 0d5eeff7, 249be380, 365420e9, 2926894a, 525ad409, 4a5f094b, 747334d0, a413b210, 56ea9100, 63b08e02, 047c9e6d, 67e49ccc, d16e011c, ba1f4dd0, 64046e6c, e3fab7c8, 33c1174f, df3e4b62, 24119466, d0ea4ad7, 682d525f, 05bac0c6, a7ea2a69, 7f60c23d, 6ab6e141, 44f9aab9, dd10dc11, b3a1e5e9, 301e5092, 74be2c9f and edd7501f.


### SB-6 closure and maintainer verification (2026-12-25)

SB-6.1 through SB-6.8 are implemented, source/diff-audited and maintainer-verified on 2026-12-25 against stable sing-box v1.14.11 and prerelease v1.15.0-beta.5. The maintainer confirmed the stable-only, beta-only, combined-feature, all-feature, workspace all-targets/all-features, formatting and warning-denied Clippy checks passed after the final SB-6.7 archive-fixture correction. SB-6.8 closure confirms route and experimental profile sections are retained verbatim with explicit skipped reasons and remain inactive; no routing, DNS, rule-set fetch/file access, cache I/O, API listener or runtime debug behavior is activated by import. Native exact-binary checks remain separate in SING_BOX_NATIVE_VALIDATION.md.

### SB-6 implementation progress log (2026-12-24)

SB-6.1–SB-6.4: maintainer reported all requested Rust checks passed; marked maintainer-verified. SB-6.5–SB-6.8: completed implementation/source-diff audit and regression additions for rule-set formats/durations, versioned download detours, experimental cache/Clash/V2Ray/debug options, cross-section reference closure, beta.6 source overlay and profile archive/non-activation. Code commits: 5f8b09ce, 5c1b7efb, 0dd6724f, 0b89b3ad, 81848df4, bfcf21ab, a69ecda8, 0d5eeff7, 249be380, 365420e9, 2926894a, 525ad409, 4a5f094b, 747334d0, a413b210, 56ea9100, 63b08e02, 047c9e6d, 67e49ccc, d16e011c, ba1f4dd0, 64046e6c, e3fab7c8, 33c1174f, df3e4b62, 24119466, d0ea4ad7, 682d525f, 05bac0c6, a7ea2a69, 7f60c23d, 6ab6e141, 44f9aab9, dd10dc11, b3a1e5e9, 301e5092, 74be2c9f and edd7501f. The final source correction confirms beta OutboundReference accepts both legacy strings and object forms. Maintainer verification of the latest changes and native exact-binary checks remain pending.

### SB-6.5/SB-6.6 maintainer test feedback correction (2026-12-25)

The first maintainer feature-matrix run exposed six failures. The follow-up source review against sing-box `v1.14.11` and `v1.15.0-beta.5` separated validator defects from incorrect regression expectations: nullable pointer route defaults are accepted; `DebugOptions.oom_killer` is a nullable boolean; Apple HTTP client version 2 is supported; multi-tag remote RuleSets need `{tag}` in `initial_path` only when `initial_path` is non-empty; and `connect_timeout` uses sing-box `badoption.Duration` (day units are valid), unlike Go `time.Duration` fields such as URL-test intervals. The positive experimental fixture also incorrectly enabled deprecated Clash API `store_selected`, which sing-box rejects at startup.

Corrections are committed in `eb62defbac59367e26388281b347da3aa0c6da4b` and `7e42762389553401dbae85ce4293f5309eabbe25`. SB-6.5/SB-6.6 remain implemented/source-audited but **maintainer verification is pending** until the stable, beta, combined-feature, workspace, formatting and warning-denied Clippy checks are rerun successfully.


### SB-6.5/SB-6.6 follow-up nullable-field correction (2026-12-25)

A second maintainer run isolated three remaining failures. Upstream `v1.14.11` and `v1.15.0-beta.5` both declare `DebugOptions.PanicOnFault` and `OOMKiller` as `*bool`, and `RuleSet.RemoteOptions.InitialPath` as a string that accepts JSON null through Go unmarshalling. The validator now accepts null for the two nullable debug booleans and nullable `initial_path`. The experimental archive fixture also now declares the `direct` outbound referenced by its `external_ui_download_detour`; reference closure correctly rejects a dangling detour. Commits: `f7062c8dd741ac5812cd63c828e7cd4e11dd83ce`, `77200177de6ef8cbf1248f5481efe43ec51f9d0d`. SB-6.5/SB-6.6 verification remains pending another maintainer test run.

### SB-6.5/SB-6.6 follow-up HTTP-client version gate (2026-12-25)

The next maintainer feature-matrix run isolated one remaining RuleSet regression: HTTP-client `version: 3` (HTTP/3/QUIC) was accepted by the stable v1.14 validator. The validator now rejects version 3 on v1.14 and retains it on the v1.15 beta track. Code commits: `3c62d414a40254f3ae6cb852f6cdfaa33375f03d`, `95720e2f2e8570634de88323b26de46a9ba241c9`. Maintainer verification remains pending; do not close SB-6.5/SB-6.6 until all feature, workspace, formatting and Clippy checks pass.

### SB-6.5/SB-6.6 follow-up HTTP-client schema correction (2026-12-25)

The maintainer's next matrix run showed the previous version-3 gate was incorrect. Rechecking the pinned upstream option/http.go files confirms HTTP client versions 0–3, including HTTP/3, exist in both sing-box v1.14.11 and v1.15.0-beta.5; HTTP/3 embeds the HTTP/2 option fields through QUICOptions. The gate was removed. The related RuleSet fixtures were corrected: badoption.Duration accepts day units for HTTP2/HTTP3 idle and keep-alive durations on both tracks; connection_rotation_interval is beta-only, so the zero-value Apple case is tested on beta rather than stable. Beta Apple rotation accepts zero and rejects nonzero. Upstream references: [v1.14.11 option/http.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/option/http.go) and [v1.15.0-beta.5 option/http.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/option/http.go). Regression correction commit: 5dbd162bf2d230678f48864a6de1483d3ac87940. Stable, beta, combined, all-feature, workspace, formatting and Clippy verification remain pending.


### SB-6.5/SB-6.6 maintainer verification and SB-6.7 constructor correction (2026-12-25)

The maintainer confirmed that the stable v1.14, beta v1.15, combined-feature, all-feature, workspace, formatting and warning-denied Clippy checks all passed for SB-6.5/SB-6.6. Those two sub-phases are now maintainer-verified. During the SB-6.7 source audit, the exact tagged `debug.go` files revealed that `checkDebugOptions` rejects `OOMKiller != nil`; therefore even an explicit `oom_killer: false` is invalid, while absent or JSON `null` is accepted. The previous validator incorrectly accepted both boolean values. The validator and regression fixtures now match the constructor on both tracks. Exact tagged sources: [v1.14.11 debug.go](https://github.com/SagerNet/sing-box/blob/v1.14.11/debug.go) and [v1.15.0-beta.5 debug.go](https://github.com/SagerNet/sing-box/blob/v1.15.0-beta.5/debug.go). Code commit: `6bda5af1e116873a42c9dfc8cff75be96077d4fa`. SB-6.7 focused and full maintainer verification is pending.


### SB-6.7 experimental archive fixture correction (2026-12-25)

The maintainer's feature-matrix run passed the focused stable/beta validator tests but exposed one archive integration fixture that still supplied `debug.oom_killer: false`. This correctly fails the newly aligned constructor validator because the option must be absent or null. Removed the invalid field from the positive archive fixture and added it to the malformed-import cases, preserving direct coverage of rejection through the full import/archive path. Code commit: `183de5e45f69536cbce3a501754d3f15f940feaf`. SB-6.7 verification remains pending the maintainer rerun.


## Xray v26.11.9 completion roadmap — XR-0 through XR-8

**Pinned source:** XTLS/Xray-core `v26.11.9`, peeled commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.  
**Current checkpoint (2026-12-25):** XR-0 baseline reconciliation is complete and recorded in [XRAY_COVERAGE_BASELINE.md](XRAY_COVERAGE_BASELINE.md). This is documentation/source inventory only; no Cargo or native Xray checks were run during XR-0. The baseline supersedes stale historical matrix/status statements where noted.

1. **XR-0 — Baseline and coverage reconciliation (COMPLETE):** pin upstream source; inventory current parser and inline tests; reconcile historical status contradictions; classify implemented, preserved-only, unsupported, unverified and native-only behavior; publish the exact XR-1–XR-8 checklist.
2. **XR-1 — Outbound registry and protocol schemas (COMPLETE; maintainer-verified 2026-12-25):** compare the exact `outboundConfigLoader` registry with the parser; validate VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, Hysteria v2 and MASQUE client settings; reject special-purpose/non-node protocols and non-native aliases. The Xray-specific registry allowlist closes the shared `hysteria2`/`hy2` mapper leak and rejects `socks5`; protocol-specific envelopes, credential/cardinality constraints, VLESS encryption/flow, Trojan flow, Shadowsocks cipher and source-only metadata regressions passed maintainer-local focused tests, feature tests, formatting, workspace tests and warning-denied Clippy. Xray mux enum/default semantics and XDrive mux activation remain explicitly deferred to XR-6.
3. **XR-2 — Transport registry and schemas (COMPLETE; maintainer-verified 2026-12-25):** compare `TransportProtocol.Build` and `StreamConfig` field-by-field. Cover RAW/TCP, WebSocket, gRPC, HTTPUpgrade, mKCP, XHTTP, `splithttp` alias and `splithttpSettings`, Hysteria, MASQUE and XDrive; retain removed HTTP/H2/H3/QUIC rejection; validate transport/method/security compatibility and cross-field conflicts. Closed on `f05f3dcb` after the maintainer confirmed all local checks passed.
4. **XR-3 — TLS, REALITY and ECH (COMPLETE; maintainer-verified 2026-12-25):** audit TLS/REALITY fields, types, defaults, aliases, fingerprint registry, comma-separated pins, certificate representations, ECH key/config/resolver forms, ALPN constraints, security/method compatibility and sensitive path/material boundaries. Implemented through `2b79aa6bb789fbce2aeae191104c802a6ef53253`; maintainer ran the full local check set and reported `all passed`. Sub-phases XR-3.1–XR-3.5 below. XR-4 (FinalMask completeness) is **COMPLETE and maintainer-verified**; the active phase is **XR-5 (Advanced stream settings)**. XR-5.1–XR-5.7 are complete, source/call-site audited and maintainer-verified.
5. **XR-4 — FinalMask completeness (COMPLETE; maintainer-verified 2026-12-25):** compare all registered TCP/UDP mask types and nested builders, QUIC parameters, byte/range semantics, Lua/noise expressions, custom packet decoding, XDNS domain/resolver behavior, filter geodata references and XMC Build semantics. Do not claim XMC texture-signature verification: the pinned `XMCProfile.Build` only requires non-empty texture value/signature strings. Implement safe bounded checks; explicitly classify Lua compilation and external geodata asset lookup as preserved-only/native-validation concerns.
6. **XR-5 — Advanced stream settings (COMPLETE; maintainer-verified 2026-12-25):** XR-5.1–XR-5.7 are implemented, source/call-site audited, and locally verified. This is Rust importer/schema verification, not runtime adapter support or native Xray acceptance.
7. **XR-6 — Socket options and cross-references:** audit all `sockopt` and ECH socket fields, `mux`, `dialerProxy`, `sendThrough`, `proxySettings`, `targetStrategy`, outbound references and profile graph boundaries. Preserve security boundaries; no socket, route, DNS, interface or process behavior is applied during import.
8. **XR-7 — Native Xray validation:** pin the exact v26.11.9 binary (version output, SHA-256, acquisition/build provenance); prepare synthetic positive/negative native fixtures; run only configuration validation, not service startup/network traffic; record accepted-but-inactive and native-only behavior.
9. **XR-8 — Final differential acceptance:** compare source registry/structs/builders, parser, fixture matrix, Rust tests, native results and diagnostics; run focused Xray tests, formatting, workspace tests and warning-denied Clippy locally; audit every changed file; update all coverage documents. Close Xray only when all rows have evidence and no silent loss remains.

**XR-0 findings and follow-ups:** (a) XR-1 closes the shared-mapper `hysteria2`/`hy2` leak and rejects `socks5`; (b) XR-2 now recognizes `splithttp`, `masque`, and `xdrive` methods and their corresponding settings objects, with deeper MASQUE/XDrive field validation assigned to XR-5; (c) older docs incorrectly classified Hysteria/MASQUE support and removed HTTP/H2 names; (d) source audit correction: exact v26.11.9 `OutboundDetourConfig` has `MuxSettings *MuxConfig` and calls `MuxConfig.Build()`; XR-1 currently retains the source mux object and checks int16 field widths, but does not yet mirror its defaulting/`xudpProxyUDP443` enum or activate its XDrive dependency. Those semantics are explicitly assigned to XR-6 (not ignored by upstream); (e) outbound dial/reference fields remain excluded by the strict root allowlist.

For each implementation subphase: inspect the plan and exact pinned source; add positive, negative, unknown-field and preservation tests; preserve full source objects where required; keep secrets out of fixtures/diagnostics; audit changed code and validator call sites; update status/matrix/upstream notes; then wait for maintainer-local focused tests, `cargo fmt --all`, full workspace all-target/all-feature tests and warning-denied Clippy before marking verification complete. Native Xray validation remains XR-7. Do not equate preserved-only data with normalized fields or runtime support.


### XR-1 implementation checkpoint — outbound registry and first protocol schemas (2026-12-25)

**Status:** COMPLETE — maintainer reported the Xray-only feature tests, all-features structured tests, embedded NapsternetV tests, workspace tests, formatting and warning-denied Clippy passed after the regression fixes.

Completed in the current implementation batch:
- Restrict Xray protocol dispatch to the pinned client outbound names `vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http`, `hysteria`, and `masque`. Shared mapper aliases `hysteria2`, `hy2`, and `socks5` are rejected on the Xray path.
- Explicitly test that `direct`, `freedom`, `block`, `blackhole`, `loopback`, `dns`, and device-level `wireguard` are not flattened into standalone ProxyNode records.
- Replace the broad shared settings key union with per-protocol flattened/nested allowlists for VLESS, VMess, Trojan, Shadowsocks, SOCKS and HTTP. Enforce one server, one VLESS/VMess user, and at most one optional SOCKS/HTTP user; reject malformed user containers and cross-protocol fields.
- Match the pinned Xray UUID parser's short-name behavior and validate UUID-shaped long IDs. Require VLESS encryption; validate `none` and the tagged ML-KEM format, and constrain VLESS Flow to the two values accepted by the v26.11.9 builder.
- Preserve VMess `experiments`; type-check user/server `level` against the source uint32/byte widths and retain `email`/`level` as `xrayEmail`/`xrayLevel` metadata.
- Add Xray HTTP outbound `headers` map validation and preserve it as `xrayHttpHeaders`.
- Validate legacy root `mux` field types and signed-int16 concurrency widths; preserve it as `xrayLegacyMux` because Proxyctl's adapter does not consume this source-specific object. The pinned Xray outbound builder does invoke `MuxConfig.Build`; full Xray mux default/enum parity and XDrive mux constraints remain XR-6.
- Update all affected VLESS integration fixtures to include the now-required `encryption: "none"` where the test is intended to exercise transport/security or another independent field.

New regression coverage is in `xray.rs` for registry aliases/non-node entries, VLESS UUID/encryption/Flow, protocol-specific fields and user shapes, HTTP headers, VMess experiments, level bounds, and legacy mux. Existing integration fixtures in `lib.rs` were adjusted for the required VLESS encryption field.

XR-1 implementation checklist:
1. **XR-1.1 registry closure:** implemented — pinned client outbound allowlist, shared alias rejection, and explicit non-node/special-purpose rejection.
2. **XR-1.2 protocol-specific envelopes:** implemented — per-protocol flattened/nested allowlists, required endpoint fields, single-server cardinality, VLESS/VMess exactly one user, optional SOCKS/HTTP user cardinality, and malformed-user/type rejection.
3. **XR-1.3 builder-facing constraints:** implemented in the importer subset — Xray UUID parsing behavior, required VLESS Encryption and supported Flow values, Trojan Flow/password rules, Shadowsocks method/password checks, source integer widths, Hysteria v2 version and MASQUE remote-DNS checks.
4. **XR-1.4 source-only metadata and legacy fields:** implemented — HTTP headers, VMess experiments, email/level, VLESS seed/reverse/testpre/testseed, legacy VMess alterId and the Xray mux object are retained under source-specific keys; the Proxyctl adapter does not consume them. Xray's own mux defaults/enum and XDrive mux prerequisites are deferred to XR-6.
5. **XR-1.5 final differential and local verification:** COMPLETE — final source/fixture audit committed; maintainer reported the Xray-only feature tests, all-features structured tests, embedded NapsternetV tests, workspace all-target/all-feature tests, formatting and warning-denied Clippy passed.

The exact-tag outbound registry and builder source review is recorded in `UPSTREAM_FORMAT_NOTES.md`. XR-1 is closed based on the maintainer's reported verification. XR-2 is now active; native executable acceptance remains XR-7.


**XR-1 follow-up correction (2026-12-25):** exact-tag `VMessAccount` has only `id`, `security`, and `experiments`; the old V2RayN `alterId` field is not native to Xray v26.11.9. The importer retains it as `xrayLegacyAlterId` rather than emitting generic `aid`. VLESS `seed`, `reverse`, `testpre`, and `testseed` are now schema-checked and retained source-specifically, with no adapter/runtime claim.

**XR-1 VLESS advanced-field update (2026-12-25):** flattened VLESS `seed`, `reverse`, `testpre`, and `testseed` are now type/schema checked and retained as `xrayVlessSeed`, `xrayVlessReverse`, `xrayVlessTestPre`, and `xrayVlessTestSeed`. The reverse sniffing object receives strict key/type checks. These are source-specific preservation fields, not proof of destination adapter/runtime support.

**XR-1.5 audit note (2026-12-25):** the outbound envelope type-checks `tag`; VLESS Reverse sniffing `destOverride` values are constrained to the v26.11.9-supported protocol names; legacy VMess `alterId` is source-specific in flattened and nested-user forms; server/user cardinality regressions cover VLESS and SOCKS. This earlier pending statement is superseded by the completed maintainer verification recorded above.

**XR-1.5 maintainer-test follow-up (2026-12-25):** the first `--no-default-features --features xray` run exposed that several Sing-box-only test functions were not feature-gated; those tests (including the shared Sing-box fixture and `skips_direct`) are now gated by `sing-box-core`, while an independent Xray config-array regression covers the Xray-only build. The same run found a real regression from the XR-1 parser rewrite: the dedicated Xray Hysteria v2 outbound path had been omitted; it is restored, preserving optional transport auth. The old generic `mux` assertion is updated to the intentionally source-specific `xrayLegacyMux` key, including the embedded NapsternetV test. The `url` dependency is now optional and activated by `sing-box-core`, avoiding an unused-dependency warning in Xray-only builds. These corrections are committed; the maintainer subsequently reported the focused Xray-only/all-feature tests, embedded NapsternetV tests, workspace tests, formatting and warning-denied Clippy all passed, closing XR-1.


### XR-2 implementation checkpoint — transport registry and method compatibility (2026-12-25)

**Status:** COMPLETE — maintainer reported all local verification checks passed on `f05f3dcb` (Xray-only tests, structured all-features tests, workspace all-target/all-feature tests, `cargo fmt --all -- --check`, and warning-denied Clippy) on 2026-12-25. XR-2.1–XR-2.5 are all maintainer-verified.

Pinned source reviewed:
- `infra/conf/transport_internet.go`: `TransportProtocol.Build`, `StreamConfig`, transport settings construction, TLS/REALITY constraints, and the XDrive/MASQUE outbound restrictions.
- `infra/conf/transport_method.go`: RAW/TCP, SplitHTTP, mKCP, gRPC, WebSocket, HTTPUpgrade, Hysteria, MASQUE, and XDrive settings builders.
- `infra/conf/xray.go`: `OutboundDetourConfig.Build` and `validateXDrive`.
- `infra/conf/masque.go`: MASQUE client endpoint requirements.

Committed in this increment:
- Normalize registered transport names case-insensitively and recognize the exact aliases: RAW/TCP, WS/WebSocket, KCP/mKCP, XHTTP/SplitHTTP, gRPC, HTTPUpgrade, Hysteria, MASQUE and XDrive.
- Accept `splithttpSettings` as the legacy alias for `xhttpSettings`; reject both aliases being present simultaneously.
- Apply a selected-settings allowlist so a transport cannot carry another method's settings object; preserve the RAW/TCP alias conflict rejection.
- Keep removed `http`, `h2`, `h3`, `quic` and legacy `xtls` methods rejected.
- Require TLS for Hysteria and MASQUE transports; restrict REALITY to RAW, XHTTP/SplitHTTP and gRPC; bind MASQUE transport to the MASQUE outbound and XDrive to VLESS.
- Parse the MASQUE outbound's registered `streamSettings` instead of rejecting it, and retain `masqueSettings` and `xdriveSettings` under source-specific keys.
- Enforce XDrive's VLESS encryption, Flow and TestPre restrictions from `validateXDrive`. XDrive mux prerequisites/defaults remain XR-6 work; detailed MASQUE/XDrive nested settings schemas remain XR-5 work.
- Add alias, wrong-settings, removed-method, MASQUE/TLS, XDrive/VLESS and XDrive account-constraint regressions; update the Hysteria transport fixture to include TLS as required by the pinned transport compatibility documentation.

**XR-2 checklist:**
1. **XR-2.1 registry and alias normalization:** implemented and maintainer-verified on `abc0d952` (2026-12-25).
2. **XR-2.2 selected settings object and method/security compatibility:** implemented for the current transport set and covered by the maintainer-verified `abc0d952` test run; cross-field/schema edge cases remain part of XR-2.3–XR-2.5 and mux-dependent XDrive behavior remains XR-6.
3. **XR-2.3 RAW/TCP, WS, gRPC, HTTPUpgrade and mKCP field-by-field audit:** implemented in `d44abc49` and maintainer-verified with XR-2 closure on `f05f3dcb` (2026-12-25).
4. **XR-2.4 Hysteria, MASQUE and XDrive transport envelopes:** implemented in `ba886c6f` and maintainer-verified with XR-2 closure on `f05f3dcb` (2026-12-25); detailed nested MASQUE/XDrive validation remains XR-5.
5. **XR-2.5 differential, diagnostics and maintainer verification:** COMPLETE — code/differential audit and regression matrix in `f05f3dcb`; agent-run checks and maintainer-local verification both passed on 2026-12-25.

The parser preserves MASQUE/XDrive transport objects only under Xray-specific option keys; this does not imply Proxyctl adapter or runtime support. Exact source behavior is recorded in `UPSTREAM_FORMAT_NOTES.md`. Native Xray validation remains XR-7.


### XR-2 implementation checkpoint — transport registry reconciliation (2026-12-25)

- Pinned source: [Xray-core v26.11.9 `infra/conf/transport_internet.go`](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go).
- The source accepts case-insensitive `raw`/`tcp`, `xhttp`/`splithttp`, `kcp`/`mkcp`, and `ws`/`websocket`; `grpc`, `httpupgrade`, `hysteria`, `masque`, and `xdrive` are distinct registered names. `http`, `h2`, `h3`, and `quic` are removed; `xtls` is removed security, not a transport.
- Important differential correction: when both `method` and legacy `network` are present, Xray assigns `Method` over `Network`; it does not reject disagreement. The importer now follows that precedence and has a regression fixture where `method: splithttp` overrides `network: ws`.
- Existing parser selection remains deliberately strict: one active transport-settings object is selected by the effective method; duplicate RAW/TCP or XHTTP/SplitHTTP settings aliases and unrelated transport settings are rejected rather than silently ignored.
- MASQUE transport remains MASQUE-outbound-only; XDrive remains VLESS-only. REALITY remains restricted to RAW, XHTTP, and gRPC. Hysteria transport requires TLS.
- XR-2 maintainer feedback and fix (2026-12-25): the maintainer's Rust 1.100.1 run on `7bd913bc` failed three Xray regressions in structured suites (174 passed / 3 failed on all-features) while other workspace suites and warning-denied Clippy passed. Two negative fixtures still assumed old alias-equality rejection after `method` precedence landed; they now assert method-override acceptance plus rejection of non-selected settings objects. Also fixed `98d98d3f` making `streamSettings` mandatory for MASQUE outbounds: `parse_xray` now passes `Option<&Value>` stream settings through so omitted `streamSettings` imports cleanly. Agent-run checks on Rust 1.100.1 passed Xray-only (49), structured all-features (177), workspace all-target/all-feature tests, `cargo fmt --all -- --check` (including prior XR-2 formatting drift), warning-denied Clippy, and isolated `sing-box-1-14`/`sing-box-1-15` checks.
- Maintainer-local verification (2026-12-25): the maintainer reran the full check set on `abc0d952` (Xray-only tests, structured all-features tests, workspace all-target/all-feature tests, `cargo fmt --all -- --check`, and warning-denied Clippy) and reported all passed. XR-2.1 and the current transport-registry increment are therefore maintainer-verified.
- **XR-2 is closed and maintainer-verified (2026-12-25).** XR-2.3–XR-2.5 completed the field-by-field RAW/TCP, WS, gRPC, HTTPUpgrade and mKCP audits, transport compatibility matrix, diagnostics and final differential verification. MASQUE/XDrive nested schema completion was handled under XR-5; XDrive mux prerequisites under XR-6; native acceptance under XR-7. The earlier open-state sentence is superseded by the XR-2.5 closure and subsequent XR-0–XR-8 completion.

### XR-2.3 field-by-field transport audit (2026-12-25)

Audited `TCPConfig`, `WebSocketConfig`, `GRPCConfig`, `HttpUpgradeConfig`, and `KCPConfig` plus `tcpHeaderLoader` against exact Xray-core v26.11.9 `infra/conf/transport_method.go`, `common.go` (`StringList`), and `transport/internet/kcp/config.go` defaults. Code and tests committed in `d44abc49`.

- **RAW/TCP:** `tcpHeaderLoader.LoadWithID` lowercases the `type` creator id (`strings.ToLower`), so `header.type` now accepts `none`/`http` case-insensitively and emits lowercase `headerType`. Strict nested authenticator keys, `StringList` header values, and deliberate repo policy rejecting outbound `acceptProxyProtocol: true` and simultaneous `rawSettings` + `tcpSettings` are retained (stricter than upstream's `RAWSettings` override).
- **WebSocket:** removed non-source `maxEarlyData` and `earlyDataHeaderName` keys from `wsSettings` (they are absent from v26.11.9 `WebSocketConfig`; strict unknown-key allowlist now rejects them instead of mapping to `ed`/`eh`). `ed` is now extracted from the `path` query exactly as upstream `WebSocketConfig.Build` (`?ed=` removed, value parsed as int with `0` fallback, `uint32` cast, query re-encoded). Omitted `wsSettings` now uses upstream defaults instead of being rejected.
- **HTTPUpgrade:** applied the same upstream `path` `ed` extraction and allowed omitted `httpupgradeSettings`. The upstream rejection of `host` inside `headers` (case-insensitive) and `map[string]string` typing remain enforced.
- **gRPC:** all 8 source fields (`authority`, `serviceName`, `multiMode`, `idle_timeout`, `health_check_timeout`, `permit_without_stream`, `initial_windows_size`, `user_agent`) and int32 bounds match `GRPCConfig`. Omitted `grpcSettings` now uses defaults. Normalized options `grpcIdleTimeout`, `grpcHealthCheckTimeout`, and `grpcInitialWindowsSize` now reflect upstream's non-positive/negative-to-zero clamping, while `xrayGrpcSettings` preserves the unmodified source object.
- **mKCP:** verified `*uint32` fields (`mtu`, `tti`, `uplinkCapacity`, `downlinkCapacity`, `cwndMultiplier`, `maxSendingWindow`), default values (1350 / 50 / 5 / 20 / 1 / 2097152), `mtu >= 21`, `tti` 10–1000, `cwndMultiplier >= 1`, and `GetSendingBufferSize() = maxSendingWindow / mtu != 0` all match upstream. `header` (`json.RawMessage`) and `seed` (`*string`) are stored on `KCPConfig` but not referenced in `KCPConfig.Build`; `header` remains uninterpreted RawMessage and `seed` must be a string.

Agent-run verification on Rust 1.100.1 for `d44abc49`: Xray-only tests (53 passed), structured all-features tests (181 passed), workspace `--all-targets --all-features` tests, `cargo fmt --all -- --check`, and warning-denied Clippy all passed. Maintainer-local verification is deferred to consolidated XR-2 closure review.

### XR-2.4 transport envelope audit (2026-12-25)

Reviewed `StreamConfig.Build` transport pairings and `validateXDrive` / `OutboundDetourConfig.Build` envelopes against v26.11.9 sources. Code and tests committed in `ba886c6f6ef02324e4d28f9815ffc86e7ce4638f`.

- **Optional envelope objects:** `masqueSettings`, `xdriveSettings`, and `xhttpSettings`/`splithttpSettings` (and the XR-2.3 `wsSettings`/`httpupgradeSettings`/`grpcSettings`) are now optional when their corresponding method is selected, matching upstream `StreamConfig.Build` nil checks. When present, objects are validated and preserved under their source-specific option keys (`xrayMasqueSettings`, `xrayXdriveSettings`, `xrayXhttpSettings`). `hysteriaSettings` with `version: 2` remains required by deliberate repo policy (tested in `lib.rs`).
- **Hysteria envelope:** verified `network: hysteria` works with non-Hysteria outbounds (e.g. VLESS) as long as `security: tls` is set; `udpIdleTimeout` boundary values (0 or 2–600 inclusive) and masquerade field types/allowlist confirmed. Hysteria without TLS or with REALITY stays rejected.
- **MASQUE envelope:** confirmed MASQUE transport is restricted to `protocol: masque` and `security: tls` (`OutboundDetourConfig.Build` rejects masque transport on non-MASQUE outbounds), with preservation under `xrayMasqueSettings`.
- **XDrive envelope and h3 cross-field rules:** confirmed VLESS-only binding and `validateXDrive` account constraints (non-`none` encryption, empty Flow, zero `testpre`). Implemented the remaining `StreamConfig.Build` XDrive-over-h3 cross-field rules (`tlsSettings.alpn` equal to `["h3"]`, including scalar `"h3"` after `StringList` parsing): when the resolved `xdriveSettings.service` is `google-drive` (or deprecated `Google Drive` alias), every `finalmask.udp` mask must be `noise`; for any XDrive over h3, `finalmask.quicParams.congestion` `brutal`/`force-brutal` is rejected. MASQUE/XDrive nested field schemas remain XR-5, and XDrive mux prerequisites remain XR-6.

Agent-run verification on Rust 1.100.1 for `ba886c6f6ef02324e4d28f9815ffc86e7ce4638f`: Xray-only tests (56 passed), structured all-features tests (184 passed), workspace `--all-targets --all-features` tests, `cargo fmt --all -- --check`, and warning-denied Clippy all passed. Maintainer-local verification is deferred to consolidated XR-2 closure review.

### XR-2.5 differential, transport-matrix and closure-readiness audit (2026-12-25)

Code and tests landed in `f05f3dcb44bf77352d37d817a33909a4d2b8fc23` (superseding metadata-only `8e0d3efb` and the `f05f3dcb` reference in docs commit `3fc6487a`, both of which preceded a local `git reset` that reverted the working file before upload). Verified by fresh-clone pull of `origin/main`. Reviewed `TransportProtocol.Build`, `StreamConfig.Build`, `Int32Range.UnmarshalJSON` (`infra/conf/common.go`), and transport `Build()` semantics at exact Xray-core v26.11.9.

**Corrections in XR-2.5:**
- **Int32Range type fix:** XHTTP `range_fields` (`xPaddingBytes`, `sessionIDLength`, `uplinkChunkSize`, `scMaxEachPostBytes`, `scMinPostsIntervalMs`, `scStreamUpServerSecs`) and `xmux` range keys (`maxConcurrency`, `maxConnections`, `cMaxReuseTimes`, `hMaxRequestTimes`, `hMaxReusableSecs`) previously accepted only `{"from":..,"to":..}` objects, which upstream `Int32Range.UnmarshalJSON` **rejects**, and rejected upstream-valid integers and strings. They now accept upstream `int32` integers, integer/range strings (including negative bounds like `"-20--5"` and reversed bounds normalized by `ensureOrder`), and `""` (maps to `(0,0)`), and reject `{from,to}` objects. String integer bounds remain bounded to i32 rather than Go's 64-bit `strconv.Atoi` + `int32()` wraparound (consistent with existing FinalMask `xray_i32_range`).
- **XHTTP int64 / xmux / extra types:** `scMaxBufferedPosts` and `xmux.hKeepAlivePeriod` are `int64` in Go with no `< 0` builder rejection; both now accept any int64 integer. `xmux.maxConnections`/`maxConcurrency` `To > 0` mutual exclusion (`maxConnections.To > 0 && maxConcurrency.To > 0`) is enforced. `extra` (`json.RawMessage` unmarshaled into `SplitHTTPConfig` struct) must be an object or `null`. Deep XHTTP enum/session-table/downloadSettings builder semantics and `extra` nested fields remain XR-5 as planned.
- **Empty security string:** `security: ""` is now accepted alongside `"none"` (case-insensitive), matching upstream `case "", "none":`.
- **Transport matrix coverage:** regression tests cover all case-insensitive aliases (`raw`/`tcp`, `ws`/`websocket`, `kcp`/`mkcp`, `grpc`, `httpupgrade`, `xhttp`/`splithttp`), canonical `type` vs VMess `net` options, removed methods (`http`, `h2`, `h3`, `quic`, `xtls`), unknown/empty methods, `method` overriding `network` even toward removed/unknown methods, `security` values (`""`/`none`/`tls`/`reality`/removed `xtls`/unknown), unselected security settings rejection, and XHTTP `Int32Range`/`xmux` regressions.

**Deliberate strict-parser policies retained (stricter than upstream, recorded for XR-8 final acceptance):**
- Unknown fields and non-selected transport settings objects are rejected (`has_only_keys`); upstream Go `json.Unmarshal` ignores unknown fields and builds all non-nil settings objects regardless of selected `ProtocolName`.
- Duplicate alias pairs (`rawSettings`+`tcpSettings`, `xhttpSettings`+`splithttpSettings`) are rejected; upstream lets `rawSettings` override `tcpSettings` and `xhttpSettings` override `splithttpSettings`.
- Explicit `null` for scalar string/bool/int fields is rejected by `optional_*` helpers; Go leaves scalars at zero on `null`.
- `network: hysteria` requires `hysteriaSettings` with `version: 2` (tested repo policy); upstream skips builder on nil `HysteriaSettings`.
- Unselected `tlsSettings`/`realitySettings` are rejected when `security` is not `tls`/`reality` (upstream ignores them).
- Outbound TCP `acceptProxyProtocol: true` is rejected as listener-side policy; WS/HTTPUpgrade `acceptProxyProtocol` booleans are accepted and preserved (listener-side behavior is not activated).

**Agent-run verification on Rust 1.100.1 (`f05f3dcb44bf77352d37d817a33909a4d2b8fc23`):**
- `cargo test -p proxy-import-structured --no-default-features --features xray`: 59 passed, 0 failed.
- `cargo test -p proxy-import-structured --all-features`: 187 passed, 0 failed (lib suite).
- `cargo test --workspace --all-targets --all-features`: all targets passed.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: clean.
- `cargo fmt --all -- --check`: clean (no GitHub Actions used).
- Isolated `--no-default-features`, `--features sing-box-1-14`, and `--features sing-box-1-15` builds: clean.
- Graphify was not run: `graphify` binary and `graphify-out/graph.json` are absent in this environment.

**XR-2 status:** **COMPLETE and maintainer-verified (2026-12-25).** The maintainer ran the full local check set on `f05f3dcb` and reported `all passed`. The next active phase is **XR-3 (TLS, REALITY and ECH)**. Native Xray validation remains XR-7.


### XR-3 implementation checkpoint — TLS, REALITY and ECH (2026-12-25)

**Status:** **COMPLETE and maintainer-verified (2026-12-25).** XR-3.1–XR-3.5 implemented on Rust 1.100.1 through `2b79aa6bb789fbce2aeae191104c802a6ef53253` (XR-3.1 `dd900daa`, XR-3.2 `bdf48b84`, XR-3.3 `fc45866c`, XR-3.4 `ed191f59`, XR-3.5 `2b79aa6b`). The maintainer pulled the branch containing `2b79aa6b`/`e32a7066`, ran the local verification set (fmt check, Xray-only tests, structured all-features tests, workspace all-target/all-feature tests, warning-denied Clippy) and reported `all passed`. **XR-4 (FinalMask completeness) is now active.**

**Pinned source:** XTLS/Xray-core `v26.11.9` (peeled `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`): `infra/conf/transport_security.go` (`TLSConfig`, `TLSCertConfig`, `REALITYConfig`), `transport/internet/tls/config.go` (`GetTLSConfig`, `ParseCurveName`, `IsFromMitm`, pin/certificate handling), `transport/internet/tls/tls.go` (`GetFingerprint` and `PresetFingerprints`/`ModernFingerprints`/`OtherFingerprints` plus `init()` random preset population), `transport/internet/tls/ech.go` (`ApplyECH`, `ConvertToGoECHKeys`, DNS query schemes), `infra/conf/transport_internet.go` (`StreamConfig.Build`), and `infra/conf/xray.go` (`validateOutboundTransportSecurity`, `requiresTransportSecurity`).

**XR-3 checklist:**
1. **XR-3.1 TLS schema, fingerprint registry, ALPN and certificate sources:** implemented in `dd900daae7c798f2d321e123709e919b0f7df8cb` (agent-verified). Reconciles `TLSConfig`/`TLSCertConfig` field types and builder checks, deduplicates the stream `tlsSettings` validation so `valid_xray_tls_config` is the single schema validator (also shared by FinalMask XDNS `tlsConfig` and Realm `tlsConfig`, which upstream also build via `TLSConfig.Build`), and normalizes emitted `fp` to lowercase like `strings.ToLower(c.Fingerprint)`.
2. **XR-3.2 REALITY client fields, aliases and defaults:** implemented in `bdf48b8459e0e4768d9d8eb34b173cf818d1d440` (agent-verified).
3. **XR-3.3 ECH key/config/resolver forms and ECH socket settings:** implemented in `fc45866cbcefe36d601c678dd5690655cf3981a5` (agent-verified).
4. **XR-3.4 Outbound security/method compatibility:** implemented in `ed191f594cfddce1ac3f8db723f001ea3e07393e` (agent-verified) — covers `StreamConfig.Build` security transport pairings plus `OutboundDetourConfig.Build` `validateOutboundTransportSecurity`.
5. **XR-3.5 Sensitive path/material boundaries, differential matrix and closure-readiness audit:** implemented in `2b79aa6bb789fbce2aeae191104c802a6ef53253` and **maintainer-verified (`all passed`)** to close XR-3.

**XR-3.1 findings and corrections (`dd900daae7c798f2d321e123709e919b0f7df8cb`):**
- **Fingerprint registry:** the 64-name Rust table already matched the exact union of upstream's three fingerprint maps, but the validator wrongly excluded `"random"`, `"randomized"` and `"randomizednoalpn"`. Upstream `init()` populates those three `PresetFingerprints` entries with non-nil `ClientHelloID` values, and `GetFingerprint` only returns nil for unknown names and `"unsafe"` (which TLS `Build` explicitly exempts from the nil check). All 64 names plus empty/omitted (`""` -> `HelloChrome_Auto`) are now accepted for TLS. Emitted `fp` is lowercased to match `config.Fingerprint = strings.ToLower(...)`.
- **ALPN `fromMitm` rule:** `TLSConfig.Build` checks `config.NextProtocol` (built from `StringList`, which splits a JSON string on commas) when `len > 1` and rejects any entry for which `tls.IsFromMitm` (`strings.ToLower(p) == "fromMitm"`) is true. Previously Rust only inspected JSON arrays and only matched exact lowercase `"fromMitm"`, so `"fromMitm,h2"` or `["FROMMITM","h2"]` passed incorrectly. New `xray_string_list` + `valid_xray_alpn` implement the exact `StringList` and case-insensitive `len > 1` rule. Also verified `curvePreferences` is `*StringList` (string or string array; unknown curve names only warn at `GetTLSConfig` time).
- **Certificate representations (`TLSCertConfig`):** `certificate` and `key` are Go `[]string`, not `StringList` — JSON strings remain rejected, string arrays required. Upstream `readFileOrString` fails with `both file and bytes are empty` when both `certificateFile` is empty and `certificate` has zero elements; entries with neither source are now rejected (`certificates: [{}]`). Key/keyFile remain optional in `Build`. `usage` is case-insensitive with fallback to `ENCIPHERMENT` (any string accepted by `Build`); `ocspStapling` must be `uint64`; `oneTimeLoading`/`buildChain` booleans.
- **`allowInsecure`:** `true` remains rejected (`PrintRemovedFeatureError`); `false`/omitted accepted.
- **Retained compatibility key:** `tlsSettings.show` is not an upstream `TLSConfig` field, but an existing repository regression explicitly requires its source preservation in `xrayTlsSettings` (`legacy_show`). It stays allowed as documented preserved-only compatibility metadata (upstream ignores unknown struct keys) and is not mapped to any generic adapter option.
- **Build vs runtime boundary:** `minVersion`/`maxVersion` strings, `cipherSuites` (colon-separated, unknown names skipped in `GetTLSConfig`), and curve names are accepted as strings by upstream `Build`; file existence and X.509 parsing of `certificateFile`/`certificate` are runtime/file-loading behaviors that the importer never executes on the host.

Agent-run verification on Rust 1.100.1 for `dd900daae7c798f2d321e123709e919b0f7df8cb`: Xray-only tests (62 passed), structured all-features lib tests (190 passed), workspace `--all-targets --all-features` tests, `cargo fmt --all -- --check`, warning-denied workspace Clippy, and isolated no-default/`sing-box-1-14`/`sing-box-1-15` checks all passed. Maintainer-local verification deferred to XR-3 closure.


### XR-3.2 REALITY client field and builder audit (`bdf48b8459e0e4768d9d8eb34b173cf818d1d440`)

Audited `REALITYConfig.Build` client branch (`infra/conf/transport_security.go`) and `UClient` (`transport/internet/reality/reality.go`) against v26.11.9. Code and tests in `bdf48b8459e0e4768d9d8eb34b173cf818d1d440`.

- **`fingerprint` default and rejection set:** upstream `REALITYConfig.Build` lowercases `fingerprint`, explicitly rejects `"unsafe"` and `"hellogolang"`, and then checks `tls.GetFingerprint(config.Fingerprint) == nil`. Because `GetFingerprint("")` returns `HelloChrome_Auto`, omitted and empty `fingerprint` are **accepted** by upstream REALITY (the previous Rust validator rejected both, and wrongly accepted `"hellogolang"` while rejecting `"random"`/`"randomized"`/`"randomizednoalpn"`). Fixed via the shared exact registry validator from XR-3.1; non-empty emitted `fp` is lowercased and omitted/empty `fp` is not emitted.
- **`password` / `publicKey`:** upstream requires a non-empty 32-byte `base64.RawURLEncoding` public key; a non-empty `password` overrides `publicKey`. The strict importer policy rejecting conflicting non-empty `password` and `publicKey` values is retained (recorded for XR-8), while identical spellings or an empty `password` falling back to `publicKey` are accepted. Decoding now strips `\r`/`\n` before `URL_SAFE_NO_PAD` decode to match Go's `base64` newline handling.
- **`shortId`:** `<= 16` ASCII hex characters with even length (`hex.Decode` compatibility), including empty `""` (`Build` produces an 8-zero-byte slice). Unchanged and covered by boundary tests.
- **`spiderX`:** upstream defaults `""` to `"/"` and rejects non-empty values whose first byte is not `'/'`. Upstream's `SpiderY` query parameters (`p`, `c`, `t`, `i`, `r`) use best-effort `ParseInt` (`_` error) and never reject at `Build` time; type and leading-slash checks match.
- **`mldsa65Verify`:** when non-empty, must be `base64.RawURLEncoding` decoding to exactly 1952 bytes (ML-DSA-65 public key). Verified unchanged with newline-tolerant decoding.
- **Client `show` and `masterKeyLog` fields:** both are declared on upstream `REALITYConfig` and used client-side (`config.Show = c.Show` drives `UClient` debug output; `MasterKeyLog` is passed to `KeyLogWriterFromConfig` in `UClient`). They were previously rejected by the REALITY allowlist while `show` was misplaced in `tlsSettings`. Both are now accepted with `bool`/`string` types and preserved under source-specific `xrayRealitySettings` metadata; the importer never writes key-log files or emits debug output. `lib.rs` negative REALITY fixtures were strengthened to isolate each invalid field instead of relying on an invalid `"password":"key"` placeholder.
- **Client-only boundary (deliberate strict policy):** server-only `REALITYConfig` fields (`dest`, `target`, `type`, `xver`, `serverNames`, `privateKey`, `minClientVer`, `maxClientVer`, `maxTimeDiff`, `shortIds`, `mldsa65Seed`, `limitFallbackUpload`, `limitFallbackDownload`) remain rejected on client outbounds even when upstream's dual-use builder would take its server branch (`Dest != nil`). Explicit `null` on scalar fields also remains rejected by importer policy.
- **Transport pairing:** REALITY remains limited to RAW/TCP, XHTTP/SplitHTTP, and gRPC (case-insensitive, `method` precedence from XR-2.5) with `realitySettings` required and `tlsSettings` rejected; covered by an expanded transport matrix regression.

Agent-run verification on Rust 1.100.1: Xray-only tests (65 passed), structured all-features lib tests (193 passed), workspace `--all-targets --all-features` tests, `cargo fmt --all -- --check`, warning-denied workspace Clippy, and isolated `sing-box-1-14`/`sing-box-1-15` checks all passed. Maintainer-local verification deferred to XR-3 closure.


### XR-3.3 ECH key/config/resolver forms and ECH socket settings audit (`fc45866cbcefe36d601c678dd5690655cf3981a5`)

Audited `TLSConfig.Build` ECH handling (`infra/conf/transport_security.go`) against runtime `ApplyECH` and `ConvertToGoECHKeys` (`transport/internet/tls/ech.go` and `transport/internet/tls/config.go`). Code and tests in `fc45866cbcefe36d601c678dd5690655cf3981a5`.

**Critical Build vs runtime distinction:**
- **`TLSConfig.Build` is the config-load acceptance boundary** (and therefore what `xray -test` in XR-7 exercises). In `Build`:
  - Non-empty `echServerKeys` must decode via `base64.StdEncoding.DecodeString`; no other check is performed.
  - `echConfigList` is assigned directly (`config.EchConfigList = c.ECHConfigList`) with **zero Build-time content validation** (any JSON string, including `""`, passes `Build`).
  - Non-nil `echSockopt` must pass `c.ECHSocketSettings.Build()` (`SocketConfig` validation).
- **`ApplyECH` runs later inside `GetTLSConfig` at dial/listen setup time**, and `GetTLSConfig` **logs** any `ApplyECH` error (`errors.LogError`) instead of failing config load. At runtime:
  - `echServerKeys` bytes are parsed by `ConvertToGoECHKeys` as repeated `[u16be key_len][key][u16be config_len][config]` records.
  - `echConfigList` forms are: (a) DNS resolver URL containing `"://"`, split on the first `"+"` into `domain+server` (overwriting the SNI-derived query name even if the left side is empty) or bare `server` (uses domain-valued `config.ServerName`); supported query schemes in `dnsQuery` are `https://`, `h2c://` (DoH over HTTP/2) and `udp://` (classic UDP DNS, default port 53); `nameToQuery` must be non-empty; or (b) direct `base64.StdEncoding` config list. On failure, `ApplyECH` installs the dummy fallback `{1,1,4,5,1,4}` so the ECH connection fails closed.

**Corrections in this commit:**
- `echServerKeys` now matches `Build` admission: optional/empty string or `base64.StdEncoding` (with `\r`/`\n` tolerance matching Go's decoder). The `ConvertToGoECHKeys` length-prefix framing check is removed from `Build`-time admission and documented as runtime-only.
- `echConfigList` now matches `Build` admission: optional `string` (`optional_string` in the shared `valid_xray_tls_config` string checks). Removed `valid_xray_ech_config_list`, which had wrongly rejected `Build`-valid strings and disallowed bare resolver URLs with an empty explicit domain part. Runtime `ApplyECH` forms and schemes are documented above for native/runtime interpretation.
- Both fields remain **preserved-only** under `xrayTlsSettings` (no generic Proxyctl option or runtime ECH dialer is activated by import). `echSockopt` continues to be validated by `valid_xray_sockopt` (matching `SocketConfig.Build()`; deep sockopt audit remains XR-6) and preserved in `xrayTlsSettings`.
- Because `valid_xray_tls_config` is shared, these rules also apply consistently to FinalMask XDNS resolver `tlsConfig` and Realm `tlsConfig`, which upstream also build through `TLSConfig.Build()`.

Agent-run verification on Rust 1.100.1: Xray-only tests (68 passed), structured all-features lib tests (196 passed), workspace `--all-targets --all-features` tests, `cargo fmt --all -- --check`, warning-denied workspace Clippy, and isolated `sing-box-1-14`/`sing-box-1-15` checks all passed. Maintainer-local verification deferred to XR-3 closure.


### XR-3.4 outbound security and transport compatibility audit (`ed191f594cfddce1ac3f8db723f001ea3e07393e`)

Audited `StreamConfig.Build` security switch (`infra/conf/transport_internet.go`) and `OutboundDetourConfig.Build` -> `validateOutboundTransportSecurity` / `requiresTransportSecurity` (`infra/conf/xray.go`, lines 238–271 and 402) against exact v26.11.9 sources. Code and tests in `ed191f594cfddce1ac3f8db723f001ea3e07393e`.

**New upstream rule implemented — `validateOutboundTransportSecurity`:**
- Invoked by `OutboundDetourConfig.Build` on every outbound after protocol and stream builders run (also when `streamSettings` is omitted). If `StreamSettings.GetSecurityType()` is non-empty (i.e. `security` is `tls` or `reality`, case-insensitive) it passes.
- When stream security is empty/none:
  - **VLESS:** passes when effective `encryption` is non-empty and not `"none"` (i.e. ML-KEM `mlkem768x25519plus...`, reading `users[0].encryption` for vnext form or root `settings.encryption` for flattened form — `VLessOutboundConfig.Build` copies vnext encryption into `c.Encryption`). Otherwise `requiresTransportSecurity(vlessCfg.Address)` decides.
  - **Trojan:** passes only when `requiresTransportSecurity(tjCfg.Servers[0].Address)` is false (Trojan has no client encryption option).
  - **Other protocols** (`vmess`, `shadowsocks`, `socks`, `http`, etc.) are **not** gated by this upstream check — verified unchanged by regression test.
- **`requiresTransportSecurity` exact semantics:**
  - IP addresses: require security unless `ip.IsPrivate()` (RFC 1918 / RFC 4193 `fc00::/7`), `ip.IsLoopback()` (`127.0.0.0/8`, `::1`), or `ip.IsLinkLocalUnicast()` (`169.254.0.0/16`, `fe80::/10`). Public IPs, CGNAT `100.64.0.0/10` (not Go `IsPrivate`), and unspecified/multicast addresses require security.
  - Domains: lowercased with one trailing `.` stripped, checked against `geodata.GetPrivateDomainMatcher()` (`common/geodata/consts.go`). Private domains are `Domain_Domain` suffix matches for `lan`, `localdomain`, `example`, `invalid`, `localhost`, `test`, `local`, `home.arpa`, `internal` OR dotless names matching `regexp:^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`. Note `.com` public names like `example.com` are NOT matched by the bare `example` rule; single-label names starting with digits (`1host`), ending in `-` (`host-`), containing `_`, or longer than 63 characters also fail the dotless regex and require security.
- Bracketed IPv6 strings (e.g. `[::1]`) are unbracketed for `IpAddr` parsing.

**StreamConfig security compatibility verified unchanged:**
- `""`/`"none"` (case-insensitive) = no security; `tls` optional `tlsSettings` (nil builds default `TLSConfig`); `reality` requires `realitySettings` and restricts protocol to TCP/RAW, SplitHTTP/XHTTP, and gRPC; `xtls` removed; unknown security strings rejected.
- Hysteria and MASQUE transport methods continue to require `security: tls` under the importer's documented compatibility policy.

Agent-run verification on Rust 1.100.1: Xray-only tests (71 passed), structured all-features lib tests (199 passed), workspace `--all-targets --all-features` tests (no existing fixture regressions), `cargo fmt --all -- --check`, warning-denied workspace Clippy, and isolated `sing-box-1-14`/`sing-box-1-15` checks all passed. Maintainer-local verification deferred to XR-3 closure.


### XR-3.5 sensitive path/material boundaries and closure-readiness audit (`2b79aa6bb789fbce2aeae191104c802a6ef53253`)

Code/test commit `2b79aa6bb789fbce2aeae191104c802a6ef53253` completes XR-3 implementation coverage. Reviewed every TLS/REALITY/ECH field and builder constraint against exact v26.11.9 `infra/conf/transport_security.go`, `transport/internet/tls/{config,tls,ech}.go`, `transport/internet/reality/{config,reality}.go`, `infra/conf/common.go` (`StringList`), `infra/conf/transport_internet.go` (`StreamConfig.Build`) and `infra/conf/xray.go` (`validateOutboundTransportSecurity`).

**Sensitive path and material boundaries (verified by source inspection and regressions):**
- The structured parser crate contains **no filesystem or network calls** (`std::fs`, `File::`, sockets, HTTP clients are all absent). It never reads `certificateFile`/`keyFile`, never opens or writes `masterKeyLog` files, never performs ECH DNS/DoH queries, and never parses X.509/PEM certificates or private keys cryptographically. Nonexistent or sensitive-looking paths parse purely as strings.
- Source-local key/cert material (`certificates[].certificate`/`key`, `echServerKeys`, `masterKeyLog`, `show`) is retained only inside Xray-specific source metadata objects (`xrayTlsSettings`, `xrayRealitySettings`). It is not mapped into generic Proxyctl adapter options beyond the documented `sni`, `alpn`, `fp`, `pcs`, `vcn`, `pbk`, `sid`, `spx`, `mldsa65Verify` keys, and `parse_xray` returns `Option<ProxyNode>` so skip diagnostics are generic and never echo secret or PEM values.
- XDrive h3 ALPN detection was consolidated onto `xray_string_list` (exact `StringList` comma-split semantics; case-sensitive `"h3"` single-element comparison matching `slices.Equal(*tlsSettings.ALPN, StringList{"h3"})`).

**Deliberate strict-parser policies retained (stricter than upstream Go `json.Unmarshal`/Build, recorded for XR-7 native differential classification and XR-8 final acceptance):**
- Unknown fields (`has_only_keys`) and non-selected security objects (e.g. `tlsSettings` when `security` is `none`, or `realitySettings` when `security` is `tls`) are rejected; upstream ignores unknown fields and unselected settings structs.
- Duplicate/conflicting alias values (`password` vs non-empty `publicKey` disagreement) are rejected; upstream lets non-empty `password` overwrite `publicKey`.
- REALITY is restricted to a **client-only** allowlist: server-mode fields (`dest`, `target`, `privateKey`, `serverNames`, `shortIds`, `type`, `xver`, `minClientVer`, `maxClientVer`, `maxTimeDiff`, `mldsa65Seed`, `limitFallbackUpload`, `limitFallbackDownload`) are rejected, including empty `serverNames: []`/`shortIds: []` arrays that upstream client Build tolerates.
- Explicit `null` on scalar string/bool/int fields or settings objects (`realitySettings`, `tlsSettings`, `echSockopt`) is rejected by `optional_*`/object validators; Go `json.Unmarshal` leaves scalars at zero values or pointers at nil on `null`.
- Non-source compatibility key `tlsSettings.show` is still accepted and preserved in `xrayTlsSettings` (required by existing `legacy_show` regression); it is not an upstream `TLSConfig` field.
- TCP/RAW listener-side `acceptProxyProtocol` outbound boundary from XR-2 and `hysteriaSettings.version: 2` policy remain unchanged.

**Build vs runtime-only behaviors documented (upstream `Build` accepts; runtime `GetTLSConfig`/`ApplyECH` handles or logs errors):**
- `minVersion`/`maxVersion` strings (`1.0`–`1.3` mapped at runtime), `cipherSuites` (unknown colon-separated names skipped at runtime), `curvePreferences` (unknown curve names warned and skipped at runtime).
- `echConfigList` content and `echServerKeys` `ConvertToGoECHKeys` framing (runtime `ApplyECH`, errors logged with fail-closed dummy ECH fallback).
- `spiderX` `SpiderY` query parameters (`p`, `c`, `t`, `i`, `r` parsed best-effort with ignored errors at Build; `spiderX` defaults to `"/"` when empty and must start with `/`).
- `pinnedPeerCertSha256` is validated as comma-separated 32-byte hex (colons/spaces trimmed) and its raw source string is preserved as `pcs`.

**Agent-run verification on Rust 1.100.1 (`2b79aa6bb789fbce2aeae191104c802a6ef53253`):**
- `cargo test -p proxy-import-structured --no-default-features --features xray`: 73 passed, 0 failed.
- `cargo test -p proxy-import-structured --all-features`: 201 passed, 0 failed (lib suite).
- `cargo test --workspace --all-targets --all-features`: all targets passed.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: clean.
- `cargo fmt --all -- --check`: clean (all checks local; no GitHub Actions used).
- Isolated `sing-box-1-14` and `sing-box-1-15` feature checks: clean.
- Graphify not run: `graphify` binary and `graphify-out/graph.json` are absent in this environment.

**XR-3 status:** **COMPLETE and maintainer-verified (2026-12-25)** on code commit `2b79aa6bb789fbce2aeae191104c802a6ef53253` (maintainer confirmed `all passed` locally). XR-4 (FinalMask completeness) and XR-5 (advanced stream settings) are also complete and maintainer-verified. Native Xray executable validation remains XR-7; socket/mux/cross-reference details remain XR-6.


### XR-4 implementation checkpoint — FinalMask schemas and bounded semantic validation (2026-12-25)

**Status (reconciled 2026-12-25):** implementation increment committed and maintainer-verified. XR-2 is formally closed on `f05f3dcb44bf77352d37d817a33909a4d2b8fc23`; XR-4.1–XR-4.6 were subsequently closed after the maintainer confirmed the full Xray local check set.

**Sub-phase breakdown and current implementation state:**

1. **XR-4.1 — Envelope, registries, type casing and QUIC parameters:** implemented. The FinalMask envelope accepts only `tcp`, `udp`, and `quicParams`; TCP and UDP masks are checked against the exact v26.11.9 direction-specific registries. Mask type IDs and QUIC congestion/BBR profile values follow the upstream case-folding behavior. QUIC parameter fields, integer widths/ranges, and Brutal bandwidth units/minimums are checked. The latest correction is `f53661fbed4f7f1d547a39b66e1c4264a6f5ee12` (mask type casing and binary bandwidth conversion).
2. **XR-4.2 — Registered nested settings schemas:** implemented in the current parser. Direction-aware allowlists and selected typed/range/enum/IP/port checks cover all registered types: `filter`, `header-custom`, `fragment`, `sudoku`, `xmc`, `mkcp-legacy`, `noise`, `salamander`, `xdns`, `xicmp`, `realm`, and `udphop`. Complete source-object preservation remains intact.
3. **XR-4.3 — Packet bytes, custom transforms and noise expressions:** implemented in `5c03175f2a86b8090786e640972fd4fb77202c55`, `00675294e32650b3a0822949b8b3a72ef0c6cd94`, `6f2a452f271053353adad5f6b2564c85bc189431`, and `e98d76f3acbd2991b4bf8afe3d49ad290e66e579`. The importer checks Xray's `PraseByteSlice` forms: byte arrays and standard-base64 JSON strings for default/`array`, plain strings for `str`, hexadecimal for `hex`, and standard base64 for `base64`; CR/LF handling and JSON null behavior are accounted for. Recursive custom-transform argument shapes and the bounded noise-expression tag grammar are checked.
4. **XR-4.4 — Filter rules, XDNS domains/resolvers and Realm URLs:** implemented in `1bc094a31941115955e6ef6827ce626cb0b845ea`, `5aa9668e0df4db17f399cadf9ae4eb3a1a87119e`, `b4c3004fcb458d53d00d93e75965b95acc57968e`, `4824973ae22fda584680d0a591feae26d45220cc`, `7d4d092f5fab849c89b87b49b6d6988e8db05248`, `63c36a61d23d5d7b601b573d9916820caeacd7aa`, `65e3a5df456654cb45f8b562962b691ddb0a6431`, `e3ac99324392724b504176d0beb3b9e6ca018574`, `1f4080c7ec79baf53c1a056ccab20e5e5e63529f`, `8ff0da1e9215880d0d5d8d2df84a6372db314bc8`, `f4b5303f0475d5eebeb6bce03da2d8e6bd7b6451`, `865e14dee7de6ad6c1817c11fa6a7fce1ba188b4`, and `adb91f04047dbfd6a609bae2b882798fc77de2bd`, and `e6c41291f12d266c06f5948e95637ce98e72f766`, `18fe47d6e3d0edaa9d2c33cf0cc7e407d4b9d417`, `6204dbcd8e5c98398c6bf3baf0d9bcfd952cede6`, and `6aaf754c317d83cf53d7c4e5248d8b8ea51dddc8`, and `c6b097c49d8ffcf581333608252398f2af3181d5`. Filter rules validate custom IP/CIDR and external geodata reference syntax, including the source parser's bracket/whitespace address handling. XDNS checks the permissive IDNA conversion, raw `domain + "."` name-length limit, encoding capacity and EDNS0; it does not impose DNS label-length checks that the pinned Build path does not perform. Resolver addresses are URL-parsed for the supported `udp`/`tcp`/`https` schemes. Realm URLs are parsed structurally, including Go userinfo behavior for an explicitly empty password; STUN entries follow `net.SplitHostPort` separator semantics.
5. **XR-4.5 — Builder edge cases and cross-field defaults:** implemented. Follow-up commits `1b77c0fc7733dd6c024754aaa265d1e85e23b8ce`, `7ce389b9868056d532de3c51bad1495a3a9562f2`, `2a84be181e7a779a48f23dd8e0664227d11977ea`, `298748f5c0004bd21ad863cd2169bd496513e149`, `226f878f209f97dbfd8d2a92b2fa028f72facc08`, `69baaba0a1e1afd8a455ab66f0e0b22d62d95d5b`, `d7403b99fe80471897e1b7bda5c5e5b5cfb2b500`, `fb2bd105b8e0a2aed8962c6693f1afdb2fbe516f`, `6cdd9e77586913d991878e88c09564a8efd535dc`, `aeec7c271b0b7531042bbe62e7d747025c8b6192`, and `f10a702ffa4826a8e14a6897c2fadfa1ac4fd60f` and `e6c41291f12d266c06f5948e95637ce98e72f766` align empty reuse/metadata kind counts, reversed PortList range admission, default empty byte-slice handling, scoped IPv6 accepted by `netip`-based fields (including its unvalidated non-empty zone text), `netip.ParsePrefix` leading-zero/sign rules, Go `SplitHostPort` bracket behavior, Lua-only noise configuration (script text is preserved but not compiled), and XDNS's permissive IDNA/raw-name length semantics.
6. **XR-4.6 — Final differential audit, preserved-only boundaries and maintainer closure:** implementation review is complete; XR-4.6 was subsequently closed and maintainer-verified on 2026-12-25.

**Pinned upstream distinctions and intentionally unexecuted behavior:**
- `NoiseMask.Build` compiles Lua through Xray's `xlua.Compile`. The importer does not embed or execute a Lua VM; script text is type-checked and preserved, while compile acceptance remains for XR-7 native validation.
- `geodata.ParseIPRules` calls `checkFile`, which opens the configured GeoIP asset and verifies the requested code. The importer validates literal IP/CIDR and external-reference syntax only; it does not read local geodata assets or claim that an external file/code exists.
- `XDNS.NewDomain` performs IDNA validation, DNS wire-name validation and capacity calculations; the importer now checks these bounded properties. Resolver URL parsing uses Rust's URL parser, so unusual Go `net/url` edge cases remain subject to XR-7 differential classification.
- `XMCProfile.Build` checks username, UUID and non-empty `texturesValue`/`texturesSignature`; it does **not** cryptographically verify the texture signature. The importer likewise requires non-empty values and does not derive XMC RSA keys from the password.
- Structural validation and source preservation do not activate FinalMask behavior in Proxyctl adapters.

**Verification state (superseded by the closure below):** the maintainer subsequently confirmed the complete XR-4 local verification set passed after the FinalMask noise-expression helper restoration and the XDNS/Realm URL/Clippy corrections. XR-4.1–XR-4.6 are maintainer-verified. Native Xray validation was tracked separately under XR-7 and is now also closed.

## Xray XR-4 and XR-5 maintainer-verified closure (2026-12-25)

The maintainer reports that the complete XR-4 local verification set passed after the FinalMask noise-expression helper restoration and the XDNS/Realm URL/Clippy corrections (commit 7b9d9f808176844bf8629ab130a081a1e31470f7). XR-4.1–XR-4.6 are closed and maintainer-verified. This closure covers importer schema/Build-boundary validation only; native Xray configuration acceptance remains XR-7.

### XR-5 — Advanced stream settings (COMPLETE; maintainer-verified 2026-12-25)

Pinned source: XTLS/Xray-core v26.11.9, peeled commit 676eaf66f8f05d4d558ee7a74b4736623d3feeb9. XR-5 completes the nested SplitHTTP/XHTTP, MASQUE transport and XDrive transport schemas that XR-2 intentionally admitted and preserved only at the envelope level. Existing XHTTP scalar/range/xmux type checks from XR-2.5 are baseline coverage and must not be reimplemented as new scope.

1. **XR-5.1 — SplitHTTP/XHTTP field schema and extra merge semantics:** audit every SplitHTTPConfig field against the exact tagged struct and Build; cover field types, null/omission policy, headers, supported mode/placement/method values, defaults, extra object decoding and merge precedence. Preserve the complete original object. Add positive, negative and boundary fixtures.
2. **XR-5.2 — SplitHTTP/XHTTP builder constraints, ranges, xmux and h2Params:** verify source Int32Range parsing and normalization, padding/session-table capacity and ASCII constraints, placement/mode dependencies, GET/uplink rules, Host-header prohibition, xmux mutual exclusion/defaults, signed int64 fields, h2Params raw JSON behavior, and server/buffer limits. Keep mux activation and outbound mux policy in XR-6.
3. **XR-5.3 — Recursive downloadSettings stream schema:** validate it as a nested StreamConfig rather than an arbitrary object. Audit supported nested method/security/settings fields, recursive depth/termination safety, inherited/optional object behavior and the stream-one prohibition. Preserve the full nested source object and never activate a nested transport.
4. **XR-5.4 — MASQUE transport schema:** complete masqueSettings host/path template, headers, auth, WARP keys/address parsing, auth/header conflicts, path defaults and xmux validation. Keep this distinct from the already-covered MASQUE outbound protocol schema in infra/conf/masque.go.
5. **XR-5.5 — XDrive transport schema:** complete xdriveSettings fields and service-specific schemas for local, google-drive/legacy Google Drive, template, and s3; validate secrets cardinality, template JSON shape, S3 required fields and ValidateS3Config constraints, and unsigned widths/defaults. Do not contact providers or storage services.
6. **XR-5.6 — Cross-field transport integration:** reconcile transport-specific TLS/ALPN and XDrive H3 behavior, SplitHTTP nested settings interactions, and MASQUE/XDrive protocol pairings. Mux defaults, XDrive's enabled-mux prerequisite, socket options and outbound/dialer graph references remain XR-6.
7. **XR-5.7 — Differential audit and closure readiness:** audit all changed validator call sites, strict-parser versus upstream-null/unknown-field policy, source preservation, diagnostics, and positive/negative/boundary fixtures. Update the matrix/status/plan and complete the full maintainer check set before closure.

**XR-5.1–XR-5.3 execution gate:** use exact-tag infra/conf/transport_method.go, infra/conf/transport_internet.go, and infra/conf/common.go as primary sources. SplitHTTPConfig.Extra is unmarshaled into a second SplitHTTPConfig, after which the original Host, Path and Mode overwrite the corresponding values from extra; all other fields come from the merged object. DownloadSettings is a *StreamConfig and its Build() is invoked recursively; stream-one rejects any non-nil download settings. h2Params is json.RawMessage copied into the runtime config at Build time, so do not invent an inner schema without tracing its actual consumer. Keep strict unknown-field/null behavior differences documented as importer policy and native differential items rather than silently claiming exact Go JSON parity.

For every XR-5 sub-phase: inspect current plan/code, research exact pinned upstream source and relevant consumers, implement in focused commits with tests, update plan/progress/matrix/upstream notes, audit changed code and validator call sites, then request maintainer-local focused, all-features, workspace, fmt and warning-denied Clippy checks. Do not mark a sub-phase maintainer-verified until the maintainer reports those checks passed. Native xray -test remains XR-7.

### XR-5.1–XR-5.3 implementation checkpoint (2026-12-25; maintainer-verified)

Code implementation is committed in focused increments: XHTTP field/schema and effective-extra validation (c8c7a5ed, 9e116c35, 1e533046, 5c83a07a, d05d8219); XHTTP builder regression tests (b9f8ae49); nested StreamConfig validation, extra/download precedence and bounded recursion (40c4e841, 543f618d, a5f14b4f, 0959646c); nested StreamConfig address/port support (4cb08535, 16853b71); and nested XDrive H3/optional-transport regressions (f2308e03, 51d76f8c, 4f59130c). The parser now validates every SplitHTTPConfig field type, source enums and selected Build constraints; checks the merged extra config with outer host/path/mode precedence; validates nested downloadSettings as a recursive StreamConfig with an eight-level importer safety bound; handles the stream-one non-null pointer prohibition; and validates StreamConfig address/port fields. Full original XHTTP settings remain preserved in xrayXhttpSettings; nested stream objects remain preserved within that original object. Top-level stream address/port are preserved under xrayStreamAddress and xrayStreamPort.

Source review confirms h2Params is json.RawMessage copied into the proto bytes field without Build-time inner validation. Runtime normalized defaults are not materialized into generic ProxyNode options; the original source object is retained. The nested StreamConfig path validates the same method/security and transport schemas, but does not apply OutboundDetourConfig-only XDrive protocol/mux prerequisites. StreamConfig-level XDrive H3/FinalMask constraints do apply to nested streams and are covered by regression fixtures.

**Status:** XR-5.1, XR-5.2 and XR-5.3 are maintainer-verified: the maintainer reported the Xray-only feature tests, structured all-features tests, workspace all-target/all-feature tests, formatting and warning-denied Clippy all passed after the `sessionIDLength` allowlist correction (commit `6cd033c20564adf396b14f5cc6b4a5899c8a918a`). XR-5.4 and XR-5.5 are now implemented and source-audited with positive/negative/boundary fixtures; maintainer-local verification is pending.

**XR-5.1–XR-5.3 follow-up source-parity corrections (maintainer-verified):** nested StreamConfig address/port fields are validated and preserved; nested Hysteria settings remain optional as the pointer schema requires; StreamConfig-level XDrive H3/FinalMask restrictions also apply to nested download settings; and the inner SplitHTTP Extra json.RawMessage remains opaque (only the outer Extra object is unmarshaled once). Follow-up commits: 4cb08535, 16853b71, f2308e03, 51d76f8c, 4f59130c, 99400ac9, 64277b14, b47e1cab. These corrections and regression tests are included in the maintainer-verified XR-5.1–XR-5.3 set.

Final XR-5.1–XR-5.3 audit correction (maintainer-verified): the nested Extra field inside the decoded SplitHTTPConfig is itself json.RawMessage and is not decoded a second time; the validator now preserves arbitrary valid inner raw JSON while still requiring the outer Extra to be an object or null. Range helper cleanup and the bounded room-size calculation are included in b2f6932c. Maintainer verification passed for XR-5.1–XR-5.3.

**XR-5.3 strict nested-pointer correction (maintainer-verified):** the importer now validates the original outer downloadSettings object even when Extra later replaces that pointer. Upstream's initial JSON unmarshal decodes both typed fields before SplitHTTPConfig.Build applies the Extra merge; malformed nested field types therefore remain errors. The effective stream-one prohibition is applied only to the merged pointer. This is intentionally stricter than upstream for unsupported nested method/schema values, consistent with the importer's fail-closed policy. Code/test commits: 5f550c0b and b09d0a14.

XR-5.3 recursion audit optimization: avoid validating the same effective downloadSettings object twice when no Extra replacement occurs, while still validating both original and merged pointers when they differ. Commit: da994073. The eight-level recursion bound remains in force. Maintainer verification passed for XR-5.1–XR-5.3.

Final XR-5.1–XR-5.3 regression/audit increment adds exhaustive malformed SplitHTTP field-type coverage, avoids duplicate recursive validation of the same download pointer, and documents why outbound protocol pairing is skipped only for nested StreamConfig. Commits: f027d9f9, da994073, 4ef7587d. Maintainer verification passed for XR-5.1–XR-5.3.

XR-5.1–XR-5.3 maintainer feedback exposed an effective-config bug: the validator incorrectly discarded all outer fields when `extra` was absent. It now uses the original object when `extra` is absent, decodes object-valued `extra` as the replacement config while copying outer Host/Path/Mode, and treats raw JSON `null` as a non-nil Extra that decodes to a zero-value config. Unknown top-level fields inside Extra are ignored like Go `encoding/json`; outer importer input remains strict. Added regression coverage for null Extra and no-Extra behavior. Fix/test commits: f719e604, 0c22350f, 54d368ff. Maintainer verification passed for XR-5.1–XR-5.3.


### XR-5.1–XR-5.3 maintainer verification (2026-12-25)

The maintainer reports the complete verification set passed after commit `6cd033c20564adf396b14f5cc6b4a5899c8a918a`: Xray-only structured tests, all-features structured tests, workspace all-target/all-feature tests, `cargo fmt --all -- --check`, and warning-denied workspace Clippy. The final regression was an allowlist omission: `sessionIDLength` had a range parser but was absent from `allowed_fields`. XR-5.1, XR-5.2 and XR-5.3 are now closed and maintainer-verified.

### XR-5.4–XR-5.5 implementation checkpoint (2026-12-25; maintainer-verified)

Pinned source research and implementation use Xray-core v26.11.9 commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

- **XR-5.4 MASQUE:** added strict `masqueSettings` field/type validation; host authority and path-template checks; HTTP header token/value checks; Host/Capsule-Protocol prohibitions; Basic-auth/Authorization and WARP conflicts; user-colon rejection; WARP PEM/Base64 key decoding with PKCS#8 and SEC1 P-256 private-key structure checks and PKIX public-key structure checks; WARP IP/prefix parsing with one IPv4 and one IPv6 address maximum; xmux range/int64 type and maxConnections/maxConcurrency conflict checks. The complete original object remains in `xrayMasqueSettings`; key material is never included in diagnostics. Source-derived path and xmux defaults are not materialized into generic node options.
- **XR-5.5 XDrive:** added strict field/type checks for all `XDriveConfig` fields, uint32 widths, nullable string-slice semantics, service registry and service-specific requirements. Google Drive requires exactly three secrets; the deprecated `Google Drive` spelling remains accepted; template requires a present `json.RawMessage` value (including JSON null); S3 validates endpoint URL, region, bucket/path-style rules, relative remoteFolder and two/three secrets. XDrive xmux uses the same range/int64/conflict rules. Runtime tuning values remain source data and are not normalized into ProxyNode options.
- **S3 validation:** compared against the exact `transport/internet/xdrive/s3.go` `ValidateS3Config` implementation. No provider, storage, filesystem, HTTP or credential operation is performed. The template's operation schema is intentionally not interpreted because `XDriveConfig.Build` only checks that RawMessage is present; template parsing occurs later when a connection dials.
- **Focused implementation commits:** `ec69eb0`, `234fe6f`, `bc580e8`, `789a4ad`, `dcb1a4d`, `9c068e1`, `cc8161b`, `0b043e0`, `b612632`, `50b23e6`, `9569405`, `872c19d`, `0b3e0eb`, `89938c31`, `56f38e25`, `355b8bb1`, `9fa552d5`, `303f6e6c`, `b72d7436`, `dc274602`, `3953164f`, `4f9c7ef1`, `fb354278`, `098319b9`, `a2c1e4b5`, `4e1ffbf5`, `d3827f8d`, `ab015988`, `ed6d24fc`, `1c4b616f`, `99794f95`, `dfda1b5e`, and `273a0144`.
- **Verification:** the maintainer reports Xray-only tests (111 passed), structured all-features tests (239 passed), full workspace all-target/all-feature tests, `cargo fmt --all -- --check`, and warning-denied workspace Clippy all passed after the final Clippy correction. The remaining manual character split was fixed in commit `bc26cc534b9fbf4a7b853c2a3563adc3873a7d29`.

XR-5.6 integration fixtures cover top-level MASQUE/XDrive protocol pairings, method-selected settings, nested MASQUE/XDrive downloadSettings, stream-one prohibition, nested XDrive schema enforcement without outbound-only mux checks, and the XDrive H3/ALPN/default cross-product. Keep XDrive mux prerequisites/defaults and all socket/dialer graph behavior in XR-6. XR-5.7 completed the changed-call-site/source-diff audit.


### XR-5.7 final differential and call-site audit (2026-12-25; maintainer-verified)

The XR-5 implementation/source audit is complete:

- **XHTTP:** all SplitHTTP fields, exact scalar/range types, extra merge/precedence, builder constraints, xmux/h2 parameters and recursive downloadSettings StreamConfig semantics are reconciled. The maintainer verified XR-5.1–XR-5.3 locally.
- **MASQUE:** all seven transport settings fields, nested WARP fields, header/auth conflicts, supported path substitutions, key decoding/DER structure, address/prefix cardinality and xmux constraints are checked. The selected masqueSettings object is preserved unchanged.
- **XDrive:** all declared config fields and nested S3 fields, uint32 widths, nullable fields, service registry, Google Drive secret cardinality, template RawMessage presence, S3 endpoint/region/bucket/remoteFolder/secrets constraints and xmux conflict rules are checked. The selected xdriveSettings object is preserved unchanged.
- **Call sites:** the MASQUE/XDrive validators are invoked only for their selected transport settings and are reused by recursive nested downloadSettings parsing. Top-level protocol pairing is skipped only for nested StreamConfig, matching the source builder boundary. XDrive H3/ALPN and FinalMask restrictions are applied at both top-level and nested stream settings; H3-dependent mux defaults are documented and never materialized into importer options.
- **Scope boundaries:** outbound XDrive mux prerequisites, socket options, dialer references/chains and mux activation remain XR-6. Native Xray executable validation remains XR-7. The importer does not instantiate transports, create local directories, contact S3/Google Drive, parse or execute XDrive templates, or perform WARP network/cryptographic operations.
- **Preservation and diagnostics:** original advanced settings remain namespaced; WARP keys and provider credentials are not interpolated into validation messages. Strict unknown-field rejection is importer policy where Go's decoder would ignore unknown fields. JSON null behavior is matched for the Build-relevant fields where verified; selected pointer-null/unknown-field policy remains explicitly fail-closed.
- **Verification:** the maintainer confirmed the complete local check set passed: Xray-only tests (111), structured all-features tests (239), workspace all-target/all-feature tests, formatting and warning-denied Clippy. The Clippy findings were corrected in commits `190fcd7e8153b8a53e9472d47c48fa31c13654bf` and `bc26cc534b9fbf4a7b853c2a3563adc3873a7d29`. **XR-5.1–XR-5.7 are formally closed and maintainer-verified (2026-12-25).** This closure covers Rust importer validation only; native Xray executable acceptance remains XR-7, and mux/socket/dialer graph semantics remain XR-6.


## Xray v26.11.9 XR-6 implementation sequence — socket options, mux and outbound graph

**Plan audit (2026-12-25):** XR-6 is now decomposed into source-backed sub-phases. The pinned source is XTLS/Xray-core commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9` (v26.11.9). Primary sources are `infra/conf/transport_sockopt.go`, `infra/conf/transport_internet.go`, `infra/conf/transport_security.go`, `infra/conf/xray.go`, `transport/internet/config.proto`, `transport/internet/dialer.go`, `transport/internet/tls/ech.go`, and `app/proxyman/outbound/handler.go`. Use the exact pinned source and its called helpers/consumers as the acceptance boundary; current online documentation is supporting context, not a substitute for the tag.

### XR-6.1 — complete outbound sockopt schema and Build parity

Audit and validate every field of both `streamSettings.sockopt` and TLS `echSockopt` against `SocketConfig.Build()` and the generated socket protobuf:

- `mark` signed int32; `tcpFastOpen` boolean-or-number handling and conversion boundaries; `tproxy` values/default behavior; `acceptProxyProtocol` (typed bool; the tagged JSON struct and Build accept/copy it, even though its practical semantics are listener-oriented); `domainStrategy` exact case-insensitive strategy set; `dialerProxy` nonempty/reference semantics; signed int32 keepalive, congestion-window, MSS and user-timeout fields; `tcpCongestion`; `penetrate`; `v6only`; `interface`; and `tcpMptcp`.
- `addressPortStrategy` exact enum and default; `trustedXForwardedFor` string-list shape and transport applicability.
- `happyEyeballs` nested allowlist, bool/uint32/uint64 widths, and source defaults (interleave 1, delay 0, max concurrent try 4).
- `customSockopt` array entries: system/network/level/opt/value/type fields, exact source accepted types, and any restrictions imposed by Build or the actual platform consumer. Do not invent numeric parsing for string-valued level/opt fields.
- Preserve the complete original object. Validate top-level outbound stream settings, TLS `echSockopt`, and recursively nested XHTTP downloadSettings. Do not execute socket operations, resolve interfaces, mutate routes, set marks, or apply custom options.

Acceptance: positive, negative, null/absence, boundary and alias/case fixtures for every field; distinguish fields accepted/copied by the tagged builder from fields present only in generated protobufs.

### XR-6.2 — outbound mux schema and normalization

Audit the top-level outbound `mux` object and `MuxConfig.Build()`:

- `enabled` boolean; `concurrency` and `xudpConcurrency` signed int16; `xudpProxyUDP443` exact `reject`/`allow`/`skip` values and default `reject`.
- Cover negative/zero/positive boundaries and distinguish configuration acceptance from runtime normalization/activation (including handler-side concurrency normalization and disabled behavior).
- Keep this outbound mux separate from transport-level XHTTP/MASQUE/XDrive `xmux`. Do not conflate the two pooling systems.
- Trace protocol-specific legacy mux fields/warnings at the pinned tag. Do not admit or normalize a legacy alias unless the exact v26.11.9 decoder and builder accept it.

Acceptance: complete object preservation and field-level positive/negative/boundary fixtures; no mux manager or connections are created.

### XR-6.3 — XDrive outbound prerequisites and protocol/transport cross-fields

Complete the outbound-only checks in `validateXDrive()` that XR-5 intentionally deferred:

- XDrive client transport requires a VLESS outbound, non-`none` encryption, empty Flow and zero TestPre.
- For ordinary VLESS accounts, require mux enabled, nonnegative TCP and XUDP concurrency, and reject `xudpProxyUDP443: skip`; preserve the source exception for VLESS reverse accounts, which open their own mux.
- Reconcile how the protocol account is decoded from the outbound settings before applying these checks; do not infer requirements from normalized node fields alone.
- Re-audit MASQUE outbound pairing and the security validation call order so protocol/transport compatibility is enforced exactly once and on the correct selected stream settings.
- Distinguish top-level outbound `mux` from XHTTP/MASQUE/XDrive transport `xmux`; record XDrive's H3-dependent defaults separately from explicit mux input.

Acceptance: a protocol × transport × account-state × mux cross-product, including reverse-account exception and every rejected prerequisite. No transport is instantiated.

### XR-6.4 — dialerProxy reference resolution and outbound chaining

Trace `sockopt.dialerProxy` through the pinned `transport/internet/dialer.go` and outbound manager:

- Validate its JSON type and empty/default behavior; resolve nonempty values against the profile's declared outbound tags, not proxy protocol names or node display names.
- Check duplicate outbound tags, missing targets, self-reference and multi-outbound cycles. Verify the exact runtime behavior before deciding whether cycles are rejected as source-native errors or as an explicit fail-closed importer safety policy.
- Preserve valid multi-hop chains and distinguish a dialer reference from `sendThrough`, `targetStrategy`, and the removed outbound `proxySettings` field.
- Cover references to outbounds that appear later in the configuration, since lookup is by outbound manager/tag rather than a parser-order-only assumption.
- Keep graph resolution at profile/archive level. A standalone outbound without a containing `outbounds` list must reject nonempty `dialerProxy` because it has no tag namespace; a standalone ProxyNode must not pretend to contain or execute its dependency graph.

Acceptance: positive chain fixtures, missing/duplicate/self/cycle negatives, and forward-reference fixtures. Validate the graph before node flattening; preserve sockopt/transport source objects on accepted nodes, but do not claim complete Xray profile archival or persistence (that remains a separate capability). No outbound handler is started.

### XR-6.5 — outbound envelope, tag namespace and migration/compatibility edges

Audit the complete outbound-level integration in `OutboundDetourConfig.Build()` and the root profile parser:

- `protocol`, `tag`, `settings`, `streamSettings`, `proxySettings`, `mux`, `sendThrough`, and `targetStrategy` type/presence rules.
- Duplicate/empty tag behavior and every reference namespace consumed by `dialerProxy`; do not treat unrelated inbound tags or routing tags as outbound targets unless the source manager does.
- Explicitly reject removed `proxySettings`; audit the `targetStrategy` enum and its freedom-outbound migration into `sockopt.domainStrategy`, including conflict/precedence when both are supplied.
- Trace protocol-specific legacy mux warnings and protocol builder behavior for every outbound type supported by this importer. Do not widen protocol support merely to make graph fixtures pass.
- Preserve profile-level outbounds and dependencies without flattening chained or special-purpose outbounds into independent ProxyNodes.

Acceptance: root/outbound positive and negative fixtures, tag/reference namespace tests, freedom migration precedence tests, removed-field tests, and source-backed diagnostics.

### XR-6.6 — validator call-site, recursion and preservation audit

Audit every path that can reach the changed validators:

- Standalone Xray outbound parsing.
- Profile/archive parsing and all outbound entries, including references between entries.
- Top-level `streamSettings.sockopt` and nested `downloadSettings` StreamConfig sockopt.
- Selected transport settings only; retain XR-5's selected-method and nested-stream boundaries.
- Ensure no double-validation with conflicting semantics, no validation bypass through aliases/extra merges, no secret-bearing values in diagnostics, and no loss of original sockopt/mux/outbound objects.
- Confirm that socket options, dialer chains and mux settings remain inert importer data and are not passed into runtime adapters by accident.

Acceptance: call-site inventory and differential audit in the docs; positive/negative regression coverage for every newly wired call site.

### XR-6.7 — final differential audit and closure

- Re-read every touched source type, custom decoder, Build method, called helper and runtime consumer at the exact pinned commit.
- Compare accepted/rejected input against the importer with documented exceptions for stricter unknown-field policy, explicit-null policy, and profile-only graph safety checks.
- Review all changed code for dead validators, uncalled validation, duplicate checks, panic/overflow risks, recursion gaps, incorrect integer widths, and diagnostics that could expose credentials or private keys.
- Update `IMPORTER_COVERAGE_PLAN.md`, `FORMAT_STATUS.md`, `IMPORTER_COVERAGE_MATRIX.md`, and `UPSTREAM_FORMAT_NOTES.md` with exact implementation commits and scope boundaries.
- Request maintainer-local focused Xray tests, structured all-features tests, full workspace all-target/all-feature tests, `cargo fmt --all -- --check`, and warning-denied workspace Clippy. Mark XR-6 closed only after the maintainer reports all checks pass.

**Explicit exclusions:** native `xray run -test` and exact-binary acceptance remain XR-7; final cross-version/differential acceptance remains XR-8. XR-6 does not create sockets, change routing/firewall/DNS, activate TUN, contact remote endpoints, create outbound handlers, or execute mux/dialer chains.

**XR-6 execution rule:** before each sub-phase, inspect the plan and current parser, then research the exact pinned source and runtime consumer; implement in focused commits with synthetic positive/negative/boundary fixtures; update the plan/progress/matrix/upstream notes; audit every call site; and ask for local verification before declaring that sub-phase maintainer-verified. Keep the sequence XR-6.1 through XR-6.7 unless the source audit proves a dependency requires reordering.

## Xray v26.11.9 XR-6.1–XR-6.4 closure (2026-12-25; maintainer-verified)

Pinned upstream: XTLS/Xray-core commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

**XR-6.1 — socket options:** implementation complete. A closed top-level `sockopt` allowlist now matches the tagged `SocketConfig` Go struct. Validation covers signed int32 fields, boolean-or-number TCP Fast Open semantics, domain/address-port strategy enums, nested Happy Eyeballs uint64/uint32 widths, custom socket option string fields, trusted forwarded-address lists and remaining typed fields. Values are preserved and never applied. `tproxy` deliberately remains any string because the upstream builder maps unknown values to Off. `acceptProxyProtocol` remains accepted because it is present in the tagged SocketConfig struct and Build copies it, even though its practical use is listener-oriented. The protobuf-only `receiveOriginalDestAddress` field is not in the JSON SocketConfig and is rejected as unknown. Nested XHTTP downloadSettings sockopt is covered by recursive StreamConfig validation. Explicit-null and unknown-field rejection remain strict importer policy.

**XR-6.2 — outbound mux:** implementation complete. The top-level outbound `mux` object mirrors `MuxConfig.Build()`: `enabled` boolean, signed int16 concurrency fields, and case-sensitive `xudpProxyUDP443` values `""`, `reject`, `allow`, or `skip`. Empty/absent policy is preserved without materializing the upstream runtime default (`reject`). The earlier matrix note claiming the builder ignored this field is superseded: `OutboundDetourConfig.Build()` calls `MuxSettings.Build()`. Outbound mux remains distinct from transport-level XHTTP/MASQUE/XDrive `xmux`.

**XR-6.3 — XDrive outbound prerequisites:** implementation complete. Top-level XDrive requires a VLESS outbound, non-`none` valid encryption, empty Flow, zero TestPre, and enabled mux with nonnegative concurrency/XUDP concurrency and a policy other than `skip`. The tagged source's VLESS Reverse exception is preserved: a simplified outbound with a non-null `reverse` account does not require mux. Nonzero TestPre is checked for both flattened and vnext-user forms; the nested account schema admits the source's typed `testpre`/`testseed` fields. Reverse on a vnext user remains rejected because the upstream VLESS builder explicitly rejects that form. Nested XHTTP downloadSettings XDrive is not subjected to outbound-only mux prerequisites because StreamConfig.Build does not call validateXDrive for that nested pointer.

**XR-6.4 — dialerProxy profile graph:** implementation complete. Profile parsing resolves nonempty `streamSettings.sockopt.dialerProxy` values against declared outbound tags, including forward references and effective recursively nested XHTTP downloadSettings (respecting SplitHTTP Extra replacement). It rejects missing targets, duplicate nonempty tags, self-references and cycles across stream sockopt, TLS ECH sockopt and effective nested download settings; static/base64 ECH `echSockopt` is not treated as an active dialer reference; empty tags remain untagged because the upstream outbound manager stores them outside its tag map. Duplicate nonempty tags are source-native manager errors; missing targets are source-native dial-time errors from GetHandler; rejecting cycles is an explicit fail-closed importer safety policy because the tagged redirect path recursively dispatches the selected handler and has no static cycle guard. This check runs before profile node flattening; a standalone outbound with a nonempty `dialerProxy` and no containing outbound namespace is rejected. It never constructs handlers or executes chains. At this checkpoint, `sendThrough`, `targetStrategy` and removed `proxySettings` were not yet handled; the subsequent XR-6.5 implementation checkpoint records the current behavior.

**Implementation commits:** `8ddbea9b3adf851da077ae599a153173fe829b9c`, `865bdfcd24e1b413afeedc9924eb1759f9929b5d`, `b49c7201e445cda7c0390c3330ff308941c4fdf1`, `dca2fd029f4d62e7a1f33a2ded8d28c69c1dfafc`, `2d3f7a752c70884d2e5898d9c1806c7ee335e028`, `7b212519e601d1e8857a1b2b91430a35973a78ed`, `1f1950f3c0035de071346b1881987eb1e4c4518b`, `516b0e825bedda14c16075e98e13120c519e5d18`, `b047ff16e661d31cf660d64e37d73627dfe4cdb9`, `67b48ef1421e1d8d4eb5039d058c64feb979bcd2`, and `558271945a15fef9d0d13d68d91a80d4677fa20a`, `053be4c54cf9fc5563ab144f417a0378bbd522a`, `3ab0944c837a3b7808736734d984467b2dddbe67`, `2d0c7ac4c11ea599fddd963d2fa9d72e1a92c31a`, `b859c0423e6901fef279a97d5521044d23baa01b`, `d37fa2cd29accb566bc6e0140fe76b70896ff828`, `5ceeb71366ff9af3c9b6bf31c14452ccbed1e630`, `ed866d4f175723c6e2d6fccc2ac3de953e002f0e`, `7dfbdda7e4b14e35c6d5cecad9c1c88e11a459c2`, and `39ac5e9f18168f69a615e718b9bd6d6c8d0a13f4`, and `66bb90b4dc3a9b52d2610965b9d3b21908e995e6`, and `903c62691dc0d8c562c54730b18e70ae492d622a`, `107e6070061f8924b0b3ccf6ab1341a182eb5826`, and `647f136d6bd6390a0b9c3f215dc8c73f08325128`.

**Disposition (reconciled 2026-12-27):** the maintainer confirmed the focused Xray tests, structured all-features tests, full workspace tests, formatting and warning-denied Clippy all passed. XR-6.1–XR-6.7, XR-7 and XR-8 are closed and maintainer-verified for the current importer contract. Proxyctl runtime adapter/activation support remains separate.

## Xray v26.11.9 XR-6.5 implementation checkpoint (2026-12-25; maintainer-verified 2026-12-27)

Pinned upstream: XTLS/Xray-core `v26.11.9`, commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

The first XR-6.5 implementation increment validates the shared outbound envelope fields `tag`, `sendThrough`, `targetStrategy`, `proxySettings`, `streamSettings` and `mux` against the pinned `OutboundDetourConfig` shape. It rejects the removed `proxySettings` field, validates the case-insensitive `DomainStrategy` enum, constrains `sendThrough` to the source's supported non-CIDR address/special-token forms while retaining the source's permissive CIDR-suffix behavior, and preserves `sendThrough` and `targetStrategy` as inert source-specific options on imported nodes. Explicit null remains rejected for scalar pointer/string fields and removed `proxySettings`; null `streamSettings` and `mux` remain accepted as nil pointer values.

Per-outbound parsing validates the common envelope before projecting each supported outbound into a ProxyNode; malformed envelope fields skip that outbound rather than converting unrelated profile entries into a profile-wide error. The separate profile graph validator rejects non-array root `outbounds` and type-checks tags before flattening. Nonempty tags remain case-sensitive and unique; repeated empty tags remain valid/untagged. The graph namespace contains only outbound tags, never inbound or routing tags. Unsupported special-purpose outbounds are not promoted to ProxyNodes.

Pinned Freedom source behavior is recorded separately: top-level `outbound.targetStrategy` takes precedence for the socket migration; when it is AS_IS, the fallback is the built Freedom config's `DomainStrategy`. `FreedomConfig.Build()` selects `settings.targetStrategy` when nonempty and otherwise falls back to `settings.domainStrategy`, so the settings-level target strategy participates in the socket migration. An explicit settings-level `targetStrategy: "asis"` suppresses a non-AS_IS `domainStrategy`. A selected non-AS_IS value is migrated to `streamSettings.sockopt.domainStrategy` and overwrites an existing socket value. Freedom/direct outbounds remain outside the standalone ProxyNode importer; the importer validates their strategy fields and tests this precedence without creating or activating them.

This increment does not instantiate send-through interfaces, resolve addresses, create sockets, apply domain strategies, or execute outbound chains. It does not add complete profile archival: source outbounds and graph dependencies are validated before the existing node/skip projection, and unsupported special-purpose entries remain skipped. XR-6.5 implementation is complete; XR-6.6 records the call-site audit and XR-6.7 records the final source differential. The maintainer subsequently confirmed the complete Xray local check set passed; XR-6.5–XR-6.7 are closed.

**Implementation commits:** `9ef2411a059e0f6530e1aa0f7b266a05e79d593b`, `97ba2ae4c241478fd0af8cd15f8be87e1d050761`, `19c14f42ebbacda684efffb80448a68ebce7e63f`, `c32cfad3440dbdc25afd227a683ce02f2ba295ba`, `c7b212326734970980180fce40c40f58dc9d2527`, `855239e0e3e3c124d859a4e0efb341b9867e7d82`, `d1e0a16dc804e2704112e4537059555ce227b6f7`, `aeca22d0a55f028221e4976b371c79b25e548999`, `d7438d795e4a4d6b8b31d1f03d2b16df15531680`, `0a86b3788874b8d6ebf85f4966534c579b343d8b`, `7a0b310bec30e812ec4ae0f0648a54f48206cc59`, `278cacf37c2d1f18ba17f2f28c5452a767c0e49a`, `8e08990344ad6de73190653f868fc71eb29c98f1`, `0d7df150ba4752f83a64e15a2ccae6813a381c59`, `02fd36ba9be65feeaa3f732a64063a9f8e86f04f`, `211ea8d3bd2c82ae0adc913abd1060b78fd8db1a`, `7d4e26eccc12cdd71c35004d030ea3c860953897`, `88dd402f12664026f6dd7cf0725f3e49c1c19c81`, `0cd7e8fe3785f10080133016dbab204b463345eb`, `44520238799de5709186c0f25b76689d2ad815bf`, `474d1397306af2327844d00e83a4f57cded757dd`, `74e071a737a891dbc95a3b50acf91e9c1a8b8444`, `4ca48ea5aa9c47adbff35779d2d9fb24e3b0f890`, `dd0b82498a507697e58cfcfaa0711f79083e87b7`, `b3ce9107af91c919fca445b688cfa8274081a9f5`, `3d464c8a45b7c951c35f2ec67a477c2e2ddd956a`, `44534f203c58b3ac37d3a5fc561b2a059f05d6d1`, `2be6f5e691c37f0fb42710670461763e18654495`, `4b626b9814c84b020ee9b80a48ff238b5cd42712`, `a4200c029173175635c0c23e75bf4cd360421267`, `b666c69627dd2aaa4569505936431d3f43dd5dd1`.

## Xray v26.11.9 XR-6.6 call-site and recursion audit checkpoint (2026-12-25; maintainer-verified 2026-12-27)

The call-site audit confirms the common envelope validator is reached by standalone Xray parsing and by each Xray outbound during profile projection. The profile graph pass runs first and remains a reference extractor, not a second protocol builder. It shares the parser's `valid_xray_stream_settings_envelope`, transport-name normalization, `valid_xray_sockopt` and active TLS-config validators when deciding whether a socket edge is extractable; malformed outbound envelopes and stream containers are left to per-outbound parsing so one bad entry does not become an unrelated profile-wide failure.

Socket validation uses one `valid_xray_sockopt` schema for top-level `streamSettings.sockopt`, TLS ECH `echSockopt` (graph edges only when `security: tls` and ECH config is DNS-backed), and recursively selected XHTTP/SplitHTTP `downloadSettings`. The graph extractor now reads references only from socket objects that pass that same schema; malformed stream/TLS/socket containers are ignored by graph extraction and rejected by the outbound parser. It follows effective XHTTP/SplitHTTP aliases and `Extra` replacement; explicit `extra: null` leaves the outer `downloadSettings` effective. Recursion limits are consistent with the nested StreamConfig parser.

Outbound `mux` is validated once by the common envelope validator; the XDrive prerequisite check consumes the already-validated values without repeating the schema check. The same domain-strategy enum helper is shared by top-level `targetStrategy`, Freedom strategy fields and socket `domainStrategy`. Source-specific values (`xraySockopt`, `xrayLegacyMux`, `xraySendThrough`, `xrayTargetStrategy`, `xrayXhttpSettings` and `xrayTlsSettings`) remain inert preservation data; no adapter activation or network mutation was added.

Static skip diagnostics do not interpolate source values or credentials. Added regressions cover outbound-local malformed stream/socket/ECH schemas, null Extra precedence, Hysteria/MASQUE envelope preservation, and source-specific skip reasons. XR-6.6 call-site audit and XR-6.7 source differential are now recorded. The maintainer subsequently confirmed the complete Xray local check set passed; XR-6.6 is closed.

**Additional XR-6.6 implementation/test commits:** `0a86b3788874b8d6ebf85f4966534c579b343d8b`, `7a0b310bec30e812ec4ae0f0648a54f48206cc59`, `278cacf37c2d1f18ba17f2f28c5452a767c0e49a`, `8e08990344ad6de73190653f868fc71eb29c98f1`, `0d7df150ba4752f83a64e15a2ccae6813a381c59`.

## Xray v26.11.9 XR-6.7 final differential audit (2026-12-25; maintainer-verified 2026-12-27)

The final pass reread the pinned `OutboundDetourConfig`, `FreedomConfig`, `SocketConfig`, `MuxConfig`, `JSONConfigLoader`, outbound manager, `DialSystem`, and outbound gateway call sites at Xray-core commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

### Source behavior confirmed

- `JSONConfigLoader.LoadWithID` lowercases the protocol ID. The importer lowercases protocol names before its supported-protocol dispatch.
- `OutboundDetourConfig.Build()` processes top-level `targetStrategy` and `sendThrough`, builds `streamSettings`, builds outbound `mux`, loads protocol `settings` (defaulting to `{}` when absent), and then runs XDrive/transport checks. A non-nil `proxySettings` is rejected as removed in favor of `streamSettings.sockopt.dialerProxy`.
- `targetStrategy` and `sockopt.domainStrategy` share the same case-insensitive domain-strategy enum. `sendThrough` without a slash accepts IPs and the exact `origin`/`srcip` domain tokens; with a slash the source stores the second segment as `ViaCidr` without validating the suffix. The importer requires a nonempty address prefix and preserves the original string.
- `FreedomConfig.Build()` chooses `settings.targetStrategy` when nonempty, otherwise `settings.domainStrategy`. `OutboundDetourConfig.Build()` first chooses the top-level outbound strategy; if that is AS_IS it falls back to the built Freedom config strategy. A selected non-AS_IS value is moved to `sockopt.domainStrategy`, overwriting an existing value. An explicit settings-level `targetStrategy: "asis"` suppresses a non-AS_IS `domainStrategy`.
- `SetOutboundGateway` applies `sendThrough` only when `sockopt.dialerProxy` is empty. When both are present, `dialerProxy` takes precedence for dialing and the send-through gateway is not applied. The importer preserves both fields but does not apply either.
- `DialSystem` resolves nonempty `dialerProxy` through `outbound.Manager.GetHandler`; a missing manager/handler produces a runtime error. `Manager.AddHandler` rejects duplicate nonempty tags, stores empty tags as untagged handlers, and `GetHandler` uses exact tag lookup. The importer checks duplicate tags and resolves references against the outbound-only, case-sensitive tag namespace before projection.
- Xray's manager has no static cycle check. Importer cycle rejection remains an explicit safety policy. Missing references are rejected earlier by the importer than Xray's dial-time missing-handler failure.

### Intentional importer boundaries

Supported outbound protocols are projected as ProxyNodes only when their endpoint/settings schema is accepted. Freedom/direct, DNS, WireGuard, loopback and blackhole/block remain special-purpose skipped entries with static diagnostics. Hysteria and MASQUE keep their dedicated importer branches and preserve the common envelope metadata. `sendThrough`, `targetStrategy`, mux and sockopt data are stored as source-specific options; the tag graph is validation-only, not a linked dependency model, and each `dialerProxy` string remains inside `xraySockopt`. No sockets, interfaces, DNS, routes, mux runtime or outbound handlers are created.

Xray's Go JSON decoder ignores unknown struct fields, while the importer deliberately rejects unknown fields in supported schemas. Explicit null is also stricter for scalar/pointer fields such as `tag`, `sendThrough`, `targetStrategy` and removed `proxySettings`; null `streamSettings` and `mux` remain accepted as nil pointers. The importer does not claim complete profile archival: it validates the profile graph and then projects supported nodes plus skipped diagnostics.

**XR-6.5–XR-6.7 implementation/source audit is complete and maintainer-verified.** The maintainer confirmed formatting, focused Xray tests, structured all-features tests, full workspace tests and warning-denied Clippy passed. XR-7 native executable validation and XR-8 final differential reconciliation are also complete.

**Final audit code commits:** `02fd36ba9be65feeaa3f732a64063a9f8e86f04f`, `211ea8d3bd2c82ae0adc913abd1060b78fd8db1a`, `0cd7e8fe3785f10080133016dbab204b463345eb`, `44520238799de5709186c0f25b76689d2ad815bf`, `474d1397306af2327844d00e83a4f57cded757dd`, `74e071a737a891dbc95a3b50acf91e9c1a8b8444`, `4ca48ea5aa9c47adbff35779d2d9fb24e3b0f890`, `dd0b82498a507697e58cfcfaa0711f79083e87b7`, `b3ce9107af91c919fca445b688cfa8274081a9f5`, `3d464c8a45b7c951c35f2ec67a477c2e2ddd956a`, `44534f203c58b3ac37d3a5fc561b2a059f05d6d1`, `2be6f5e691c37f0fb42710670461763e18654495`, `4b626b9814c84b020ee9b80a48ff238b5cd42712`, `a4200c029173175635c0c23e75bf4cd360421267`, `b666c69627dd2aaa4569505936431d3f43dd5dd1`.




XR-6.6's effective transport-path regressions also cover `method` over `network`, absent-method fallback to `network`, malformed explicit-null method containers, and conflicting XHTTP/SplitHTTP aliases. The graph extractor follows only the effective parser path and leaves malformed aliases to per-outbound validation.

## Xray v26.11.9 XR-7 native validation and XR-8 differential reconciliation (2026-12-27)

Pinned upstream remains XTLS/Xray-core `v26.11.9`, commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`.

### XR-7 exact-binary evidence

The exact pinned binary was built locally from the clean tag checkout with Go `go1.27.5-X:nodwarf5` and recorded with full provenance, build command, version output, SHA-256 digest, and 39-fixture ledger in [`XRAY_NATIVE_VALIDATION.md`](XRAY_NATIVE_VALIDATION.md). Validation used configuration-only `xray run -test` commands on synthetic `.invalid` fixtures; no service startup, endpoint contact, or network traffic was performed.

Matrix outcome (all matched expectations): 5/5 positive fixtures accepted by both native Xray and the importer (`positive-core`, `positive-finalmask`, `positive-noise-script`, `positive-null-pointers`, `positive-xdns-edge`); 13/13 native strict-policy accepts are deliberately rejected or skipped by the importer for documented unknown-field, explicit-null, removed-field, unselected-TLS, REALITY password-conflict, or fail-closed dialer-graph policy reasons; 21/21 native rejects matched by importer reject/skip behavior except `negative-finalmask-invalid-lua`, which remains explicitly classified as a native-only Lua compile check because the importer does not embed a Lua VM. Native `positive-core` emitted non-fatal deprecation warnings for gRPC, WebSocket, VMess, Trojan without Flow, and Shadowsocks without FS.

### VLESS encryption native parity and panic mitigation

The pinned `VLessOutboundConfig.Build` in `infra/conf/vless.go` slices `account.Encryption[27+len(s[2]):]` and subsequently splits padding from key material; a short/padding-only suffix triggers a native Go slice-bounds panic (`negative-vless-short-padding-panics`, exit 2 at `infra/conf/vless.go:370`). The importer now mirrors that suffix slicing, validates padding structure against `ParsePadding`/builder rules, validates 32-byte or 1184-byte raw-URL keys, accepts valid padded-then-key, key-only, and two-key forms, and rejects padding-only/short or malformed shapes without panicking. `valid_xray_vless_encryption_padding` and `valid_xray_vless_encryption_key` support the updated `valid_xray_vless_encryption`; regression test `xr7_vless_encryption_native_parity_tests::vless_encryption_padding_and_key_order_match_pinned_native_parser` covers positive and negative suffix shapes. Existing acceptance fixtures that used short synthetic keys were updated to a valid 43-character raw-URL base64 key.

### XR-8 differential reconciliation and verification

Profile all-features tests exposed a cross-feature issue: sing-box-core root validation rejected malformed Xray-tagged outbound entries profile-wide before per-outbound Xray envelope diagnostics could skip them. The singleton profile root check now excludes entries that dispatch to the Xray parser (string `protocol` with no string `type`) while retaining sing-box root validation for typed sing-box entries; malformed Xray envelopes therefore remain outbound-local in both Xray-only and all-features builds, matching the XR-6.5/XR-6.6 call-site boundary. Regression coverage is in the existing Xray call-site/envelope tests and sing-box root-shape tests.

Code/test commit: `3e7d32e2` (`fix(xray): close XR-7 native differential gaps`). Docs add `XRAY_NATIVE_VALIDATION.md` and reconcile the Xray coverage documents.

Agent-run verification on 2026-12-27 passed: `cargo fmt --all -- --check`; Xray-only tests (138); structured all-features tests (266); workspace `--all-targets --all-features` tests; and warning-denied workspace Clippy. The maintainer subsequently confirmed the focused Xray tests, structured all-features tests, full workspace tests, formatting and warning-denied Clippy all passed locally. XR-6.5–XR-6.7 and XR-7/XR-8 are closed for the current importer contract; this does not claim runtime adapter support.

## XR-8 final source-coverage audit — 2026-12-27

The final static source-to-parser audit is recorded in [`XRAY_COVERAGE_AUDIT.md`](XRAY_COVERAGE_AUDIT.md). Against exact XTLS/Xray-core v26.11.9 commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`, the current parser covers all eight outbound IDs it projects and explicitly skips the seven special-purpose registry IDs; it does not claim support for the full 15-ID outbound registry as ProxyNodes. The audit also reconciles the complete `StreamConfig` JSON envelope (including the fact that `httpSettings` is not a field), every registered transport alias, TLS/REALITY, all TCP/UDP FinalMask registrations, `SocketConfig`, outbound mux/envelope fields, and the outbound-only `dialerProxy` graph.

**Coverage conclusion:** no unhandled field was identified within the documented constrained outbound-to-`ProxyNode` schemas. The remaining exclusions are deliberate model/scope boundaries: full root profile sections, inbounds, special-purpose outbounds, WireGuard tunnel/peer graphs, multi-server/multi-user flattening, environment-dependent/native-only validation, and Proxyctl runtime adapter behavior. Importer strictness differences (unknown fields, explicit nulls, missing references and cycle policy) are explicitly classified rather than represented as native Xray rejections.

**Evidence status:** XR-7's exact pinned binary provenance and 39-fixture matrix are recorded in [`XRAY_NATIVE_VALIDATION.md`](XRAY_NATIVE_VALIDATION.md). Agent-run Rust verification on code commit `3e7d32e2` is recorded (138 Xray-only, 266 structured all-features, workspace tests, fmt and warning-denied Clippy). XR-6.5–XR-6.7 and the latest XR-7/XR-8 batch are **maintainer-verified and closed** as of 2026-12-27. The audit closes the current importer contract, not Proxyctl runtime-adapter support.