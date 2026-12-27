# Xray native differential validation

**Status:** XR-7 exact-binary matrix, XR-8 native differential/source-coverage reconciliation, and maintainer-local Rust verification complete (2026-12-27). The maintainer confirmed all focused Xray, structured all-features, workspace, formatting, and warning-denied Clippy checks passed. This does not claim Proxyctl runtime-adapter or activation validation.  
**Pinned target:** XTLS/Xray-core v26.11.9, commit `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`  
**Purpose:** Compare importer assumptions with the exact pinned native configuration validator using synthetic, non-sensitive fixtures. This records configuration acceptance only; it does not validate runtime adapters or start network services.

## Exact binary and provenance

Evidence recorded on 2026-12-27 from a clean checkout of upstream tag `v26.11.9`:

- Source checkout: `/tmp/opencode/xray-core`
- `git -C /tmp/opencode/xray-core rev-parse HEAD`: `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`
- `git -C /tmp/opencode/xray-core describe --tags --exact-match`: `v26.11.9`
- `git -C /tmp/opencode/xray-core status --short`: empty (clean tree)
- Go toolchain: `go1.27.5-X:nodwarf5 linux/amd64` (`go version -m` reports `go1.27.5-X:nodwarf5`)
- Binary path: `/tmp/opencode/xray-v26.11.9`
- Binary SHA-256: `05a0fa5ff956ec534fe8be50831410fc994bdf02f0cb7074bb384e2af4e3b55a`
- `file` classification: ELF 64-bit LSB executable, x86-64, statically linked, stripped
- `version` output: `Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.5-X:nodwarf5 linux/amd64)`

Build command from the pinned source checkout:

```fish
CGO_ENABLED=0 go build -o /tmp/opencode/xray-v26.11.9 -trimpath -buildvcs=false -gcflags="all=-l=4" -ldflags="-X github.com/xtls/xray-core/core.build=$(git -C /tmp/opencode/xray-core describe --always --dirty) -s -w -buildid=" ./main
```

`go version -m /tmp/opencode/xray-v26.11.9` reports `path github.com/xtls/xray-core/main`, module `github.com/xtls/xray-core (devel)`, `CGO_ENABLED=0`, `GOOS=linux`, `GOARCH=amd64`, `GOAMD64=v1`, `-trimpath=true`, `-gcflags=all=-l=4`, and `GOEXPERIMENT=nodwarf5`.

## Validation method

Each fixture was a synthetic Xray JSON configuration containing only reserved `.invalid` hosts and synthetic credentials. The agent ran configuration validation only:

```fish
/tmp/opencode/xray-v26.11.9 run -test -c /tmp/opencode/xray-native/<fixture>.json
```

`xray run -test` loads and builds the configuration (`core.LoadConfig` / `core.New`), then exits. It does not start listeners, connect to endpoints, resolve production hosts, or send traffic. Accepted configurations printed `Configuration OK.` with exit code `0`; rejected configurations exited `23`; the one native panic exited `2`. Fixture files, runner script, and per-fixture logs are scratch evidence under `/tmp/opencode/xray-native/` and are not repository fixtures.

The native matrix contains 39 fixtures: 5 expected accepts, 13 native-accepting strict-policy comparison cases, and 21 expected native rejects. A separate `smoke.json` Freedom fixture was also checked against the importer only and is not part of the 39-fixture native matrix.

## Native matrix results

### Positive fixtures (5/5 native accepted; 5/5 importer accepted)

| Fixture | Native | Importer disposition | Coverage summary |
|---|---|---|---|
| `positive-core` | accept (exit 0) | accepted, 11 nodes | VLESS with TLS/ECH/sockopt/mux/`sendThrough`/`targetStrategy`, VLESS gRPC+REALITY, XHTTP + `dialerProxy` + nested `downloadSettings`, VMess WS, Trojan gRPC, Shadowsocks 2022, SOCKS, HTTP, Hysteria v2, MASQUE, XDrive. Pinned native emitted deprecation warnings for gRPC, WebSocket, VMess, Trojan without Flow, and Shadowsocks without FS; configuration was accepted. |
| `positive-finalmask` | accept (exit 0) | accepted, 1 node | TCP filters/fragment/sudoku/header-custom/xmc and UDP mkcp-legacy/salamander/xicmp/noise/udphop/xdns/realm/header-custom plus QUIC parameters. |
| `positive-noise-script` | accept (exit 0) | accepted, 1 node | Noise UDP mask referencing an actual Lua script file; native compiled the script and accepted the configuration. |
| `positive-null-pointers` | accept (exit 0) | accepted, 1 node | Explicit null `streamSettings` and `mux` accepted as nil pointers. |
| `positive-xdns-edge` | accept (exit 0) | accepted, 1 node | XDNS trailing dot, Unicode IDNA, punycode, 64-byte label, `127.1`, multiple resolver schemes, TLS and QUIC resolver settings. |

### Native strict-policy accepts (13/13 native accepted; importer applies documented stricter policy)

| Fixture | Native | Importer disposition | Importer policy / difference |
|---|---|---|---|
| `policy-unknown-envelope-field` | accept (exit 0) | skipped, 1 node | Unknown root outbound field rejected. Go JSON decoding ignores unknown struct fields. |
| `policy-unknown-nested-field` | accept (exit 0) | skipped, 1 node | Unknown VLESS server/user field rejected. |
| `policy-unknown-sockopt-field` | accept (exit 0) | skipped, 1 node | Unknown `sockopt` field rejected. |
| `policy-unknown-stream-field` | accept (exit 0) | skipped, 1 node | Unknown `streamSettings` field rejected. |
| `policy-tag-null` | accept (exit 0) | profile error (`InvalidProfileSection`) | Explicit null tag rejected; Go JSON decodes null to the zero string. |
| `policy-sendthrough-null` | accept (exit 0) | skipped, 1 node | Explicit null `sendThrough` rejected under strict-null policy. |
| `policy-targetstrategy-null` | accept (exit 0) | skipped, 1 node | Explicit null `targetStrategy` rejected under strict-null policy. |
| `policy-proxysettings-null` | accept (exit 0) | skipped, 1 node | Removed `proxySettings` rejected even when null; native Go decode yields nil pointer and skips the removal check. |
| `policy-unselected-tls-settings` | accept (exit 0) | skipped, 1 node | TLS settings object under `security: none` rejected; native decodes but does not build it. |
| `policy-reality-password-conflict` | accept (exit 0) | skipped, 1 node | Differing non-empty REALITY `password` and `publicKey` rejected; native applies password precedence. |
| `policy-null-tls-servername` | accept (exit 0) | skipped, 1 node | Explicit null `serverName` rejected under strict-null policy. |
| `policy-dialerproxy-missing` | accept (exit 0) | profile error (`InvalidProfileSection`) | Missing `dialerProxy` target rejected at import; native resolves it only at dial time. |
| `policy-dialerproxy-cycle` | accept (exit 0) | profile error (`InvalidProfileSection`) | Static `dialerProxy` cycle rejected as importer fail-closed safety policy; native has no static cycle check. |

These are intentional, documented importer policies rather than claims that native Xray rejects the inputs. The tag-null, missing-reference, and cycle cases are profile-level errors; the other strict-policy cases skip the affected outbound for generic determination without echoing source values.

### Native rejects (21/21 native rejected; importer aligns on 20, with one native-only Lua check)

| Fixture | Native result | Importer disposition | Native cause / boundary |
|---|---|---|---|
| `negative-duplicate-tags` | reject (exit 23) | profile error (`InvalidProfileSection`) | Duplicate non-empty outbound tag rejected by outbound manager. |
| `negative-finalmask-invalid-lua` | reject (exit 23) | accepted, 1 node | **Native-only check:** invalid Lua noise script fails `xlua.Compile`; importer has no Lua VM, so schema-valid script path/text is preserved and admission does not imply native validity. |
| `negative-hysteria-version-1` | reject (exit 23) | skipped, 1 node | Hysteria outbound requires `version: 2`. |
| `negative-malformed-outbound-envelope` | reject (exit 23) | profile error (`InvalidProfileSection`) | Numeric `tag` fails Go typed decode. |
| `negative-masque-invalid-path` | reject (exit 23) | skipped, 1 node | MASQUE path supports only `{target}`/`{ipproto}` variables. |
| `negative-missing-vless-encryption` | reject (exit 23) | skipped, 1 node | VLESS users require explicit `encryption` (`none` or supported ML-KEM form). |
| `negative-mux-policy-invalid` | reject (exit 23) | skipped, 1 node | Unknown `xudpProxyUDP443` value. |
| `negative-proxysettings-present` | reject (exit 23) | skipped, 1 node | Removed outbound `proxySettings` field. |
| `negative-reality-unsafe-fingerprint` | reject (exit 23) | skipped, 1 node | REALITY rejects `unsafe` fingerprint. |
| `negative-removed-http-transport` | reject (exit 23) | skipped, 1 node | Removed HTTP/H2 transport. |
| `negative-sendthrough-domain` | reject (exit 23) | skipped, 1 node | Ordinary domain not accepted by `sendThrough`. |
| `negative-shadowsocks-unknown-cipher` | reject (exit 23) | skipped, 1 node | Unknown Shadowsocks cipher. |
| `negative-targetstrategy-invalid` | reject (exit 23) | skipped, 1 node | Unsupported domain strategy. |
| `negative-tls-allowinsecure` | reject (exit 23) | skipped, 1 node | Removed `allowInsecure` TLS field. |
| `negative-trojan-flow` | reject (exit 23) | skipped, 1 node | Trojan Flow removed. |
| `negative-unknown-protocol-alias` | reject (exit 23) | skipped, 1 node | `hysteria2` is not an Xray outbound config ID. |
| `negative-unknown-vless-encryption` | reject (exit 23) | skipped, 1 node | Unsupported VLESS encryption. |
| `negative-vless-short-padding-panics` | reject via **panic** (exit 2) | skipped, 1 node | Pinned `VLessOutboundConfig.Build` panics with `slice bounds out of range [10:9]` at `infra/conf/vless.go:370` for a short/padding-only suffix. Importer safely rejects the shape. |
| `negative-xdns-consecutive-dots` | reject (exit 23) | skipped, 1 node | XDNS domain rejects consecutive dots. |
| `negative-xdns-invalid-resolver` | reject (exit 23) | skipped, 1 node | Unsupported XDNS resolver scheme. |
| `negative-xdrive-missing-mux` | reject (exit 23) | skipped, 1 node | XDrive VLESS transport requires enabled outbound mux. |

All native rejections except the panic exited `23` with `Failed to start: main: failed to load config files...`; the full output for each fixture is preserved under `/tmp/opencode/xray-native/logs/<fixture>.log`.

## VLESS encryption padding and panic mitigation

The native panic is in the pinned builder at `infra/conf/vless.go` lines 339–373. It splits `account.Encryption` on `.`, treats suffix pieces shorter than 20 bytes as padding, slices `account.Encryption[27+len(s[2]):]`, then slices `[:padding-1]` and `[padding:]` when padding is present. A padding-only suffix has no remaining key bytes and triggers a Go slice-bounds panic. Padding syntax is subsequently checked by `ParsePadding` in `proxy/vless/encryption/common.go` lines 223–256.

The importer now mirrors that pinned suffix slicing in `valid_xray_vless_encryption`, validates both padding and key segments, accepts valid padded-then-key, key-only, and two-key forms, and rejects padding-only/short suffixes instead of admitting or panicking. Regression coverage is in `xr7_vless_encryption_native_parity_tests::vless_encryption_padding_and_key_order_match_pinned_native_parser`. Existing acceptance tests that previously used short synthetic key strings were updated to use a valid 43-character raw-URL base64 key.

Supplemental native probes under `/tmp/opencode/xray-native/variants/` and `variants2/` confirmed:

| Encryption suffix shape | Native result | Importer result |
|---|---|---|
| Valid 32-byte key only | accept (exit 0) | accept |
| Valid padding then key (`100-111-1111.<key>`) | accept (exit 0) | accept |
| Multiple valid padding/gap forms then key (`100-111-1111.75-0-111.<key>`) | accept (exit 0) | accept |
| Two valid keys | accept (exit 0) | accept |
| Empty, short, or padding-only suffix | panic (exit 2) for padding-only shapes; reject (exit 23) for other invalid keys | reject |
| Malformed padding before key or short key after key | reject (exit 23) | reject |

## Importer versus native acceptance classification

- **Positive parity:** all 5 positive fixtures are accepted by both the pinned native validator and the importer, with full source-object preservation on the importer side.
- **Negative parity:** 20 of 21 native rejects are also rejected/skipped by the importer. The remaining case, invalid Lua noise script compilation, is explicitly classified as a native-only check because the importer deliberately does not embed a Lua VM. The VLESS short-padding input is now rejected safely by the importer while native panics.
- **Strict-policy differences:** all 13 native strict-policy accepts are deliberately rejected or skipped by the importer for unknown fields, explicit nulls, removed fields, mismatched REALITY password/publicKey, unselected TLS settings, and fail-closed dialer graph safety. These are recorded importer policies, not native schema rejections.
- **Not implied:** importer admission of a node does not prove native Xray validity (demonstrated by invalid Lua), and native configuration acceptance does not prove Proxyctl adapter/runtime support, service startup, or network reachability.

## Local Rust verification evidence

Code/test commit: `3e7d32e2` (`fix(xray): close XR-7 native differential gaps`), covering VLESS encryption native parity and keeping malformed Xray outbound entries outbound-local under all-features profile parsing.

Agent-run verification on 2026-12-27 (initial evidence; subsequently confirmed by maintainer-local verification):

- `cargo fmt --all -- --check`: passed
- `cargo test -p proxy-import-structured --no-default-features --features xray`: passed, 138 tests
- `cargo test -p proxy-import-structured --all-features`: passed, 266 tests
- `cargo test --workspace --all-targets --all-features`: passed
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: passed

The maintainer subsequently confirmed that the focused Xray tests, structured all-features tests, full workspace tests, formatting check, and warning-denied workspace Clippy all passed locally. These checks cover importer/schema/parser behavior only. They do not add runtime adapter support or native runtime activation validation.
