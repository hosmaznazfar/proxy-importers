# Mihomo v1.19.34 native differential validation

**Status (2026-12-27):** M17 native validator results remain pending; no exact-v1.19.34 positive/negative run is recorded in this evidence file. A fresh source-to-code audit has corrected M1 REALITY/VLESS, Hysteria v1, WireGuard and AmneziaWG mismatches; these new Rust regressions have not yet been run by the maintainer. Complete the remaining batch-by-batch source audit before the full Rust/native test campaign. 
**Pinned source:** [MetaCubeX/mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/tree/v1.19.34)  
**Related phases:** M15 cross-protocol TLS/transport, M16 outbound registry/disposition, M17 native differential validation.

This check is deliberately separate from importer unit tests. Rust tests prove the importer's own acceptance and preservation rules; only the exact Mihomo validator can establish whether the same YAML is accepted by the pinned native core. A passing `cargo test` is not a substitute.

## Preconditions

Use a Mihomo binary built from tag `v1.19.34`. Do not compare against an arbitrary distro version or a newer MetaCubeX/Mihomo fork.

```fish
mihomo -v
```

Record the complete version/build output. If it does not identify v1.19.34, stop and obtain/build the pinned version before recording a differential result.

## Positive fixture: TLS + WebSocket + gRPC

Create a local config containing the following source-native proxy entries. The addresses use the reserved `.invalid` domain and no connection is attempted by config-test mode.

```yaml
mixed-port: 17890
allow-lan: false
mode: rule
log-level: silent
proxies:
  - name: fixture-vless-ws
    type: vless
    server: vless.fixture.invalid
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    network: ws
    tls: true
    servername: vless.fixture.invalid
    ws-opts:
      path: /fixture
      headers:
        Host: vless.fixture.invalid
  - name: fixture-vmess-grpc
    type: vmess
    server: vmess.fixture.invalid
    port: 443
    uuid: 00000000-0000-4000-8000-000000000002
    alterId: 0
    cipher: auto
    network: grpc
    tls: true
    servername: vmess.fixture.invalid
    grpc-opts:
      grpc-service-name: fixture
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - fixture-vless-ws
      - fixture-vmess-grpc
rules:
  - MATCH,PROXY
```

Save as `/tmp/proxy-import-mihomo-positive.yaml`, then run:

```fish
mihomo -t -f /tmp/proxy-import-mihomo-positive.yaml
```

Record the exact exit status and output. If the pinned constructor rejects either entry, preserve the error and reduce the fixture to the smallest failing outbound; do not weaken importer validation merely to make the fixture pass.

## Negative fixture: wrong type for a declared field

The pinned `common/structure.Decoder` ignores unknown map keys unless a struct explicitly captures/uses them. Unknown-field rejection is therefore an importer strictness policy, not a reliable native negative fixture.

Copy the positive fixture to `/tmp/proxy-import-mihomo-negative.yaml` and add this field under the VLESS entry:

```yaml
    alpn: h2
```

`VlessOption.ALPN` is declared as `[]string`; a scalar string is not weakly converted to a slice by the pinned decoder.

Run:

```fish
mihomo -t -f /tmp/proxy-import-mihomo-negative.yaml
```

Expected disposition: nonzero exit due to the invalid ALPN field type. Record the exact error. Keep separate importer-only tests for unknown nested keys such as `reality-opts.servername`, which the native decoder ignores but the importer deliberately rejects rather than misnormalizing.

## M1 source-audit differential fixtures to include in M17

These cases were added after comparing the current importer with the exact v1.19.34 implementation. They are required native checks, not yet recorded as executed:

| Area | Native-positive case | Native-negative case | Importer disposition |
|---|---|---|---|
| VLESS REALITY | `support-x25519mlkem768: 1` and `0` exercise Mihomo weak-bool decoding. | No native rejection is expected for unknown nested `servername`; the source decoder ignores it. | Preserve/validate the declared bool values. Reject nested `reality-opts.servername` under the importer's strict allowlist so it is not misrepresented as SNI. |
| VLESS encryption | Valid first padding entry with probability `100`. | First padding probability below `100`, e.g. `50-35-35`. | Accept/reject according to the tagged encryption parser. |
| ALPN | Absent, null, empty sequence and a string sequence. | Scalar string such as `alpn: h2`. | Accept only absent/null or a sequence of strings. |
| Common TLS/UDP bools | Integer `0`/nonzero for VLESS/VMess `tls`, supported `skip-cert-verify` and `udp`. | String boolean such as `tls: yes` or `udp: yes`. | Match weak-bool decoding and normalize declared fields; preserve unsupported top-level TLS flags as opaque values. |
| Hysteria v1 | Null optional fields, empty `ports`, both `auth` and `auth-str` present with `auth` taking precedence, and invalid base `protocol` overridden by valid `obfs-protocol`. | Invalid effective protocol after override; missing/empty required `up` or `down`. | Apply zero defaults, preserve auth precedence and validate the effective protocol. |
| WireGuard | `allowed-ips` string sequence; `reserved` as empty/null, three numeric bytes (including null elements decoded as zero) or Base64 decoding to zero/three bytes; top-level reserved bytes (including empty defaults) with multiple peers; null optional scalar fields (MTU, workers, keepalive and refresh interval retain zero defaults); integer weak booleans; weakly typed reserved bytes (bounded 0–255) and port/MTU/workers/keepalive/refresh integers (numeric strings and integral floats). | Comma-separated scalar `allowed-ips`, comma-separated scalar `reserved`, wrong-length reserved bytes, wrong `dns` shape. | Match the declared `[]string` and `[]uint8` source fields, weak integer conversions and preserve top-level endpoint reserved bytes. |
| HTTP/HTTP2 transport slices | `http-opts.path` and `h2-opts.host` are declared `[]string`; sequence values are accepted, scalar strings are rejected by the pinned decoder. | Scalar `path: /` and `host: example.com`. | Require sequence shapes; do not normalize scalars into one-element arrays. |
| TLSMirror | Integer zero/nonzero values for `sequence-watermarking-enabled`, `transport-layer-padding.enabled`, and per-step boolean flags. | String booleans such as `yes`/`'true'` remain invalid. | Use Mihomo weak-bool conversion and preserve original source scalars. |
| AmneziaWG v3 | Integer zero/nonzero values for `random-trailers` and `disable-cookies`; weak integer/string decoding for version, counters, H1–H4 and v3 range fields (including numeric strings and integral floats where the source conversion permits). | String boolean such as `random-trailers: yes`; malformed generator/range values. | Match weak-bool/int/string conversions before applying AmneziaWG semantic and version gates. |

The full M17 campaign must still expand beyond these M1 cases to the entire admitted outbound registry, protocol-specific TLS/transport combinations, plugin variants and documented importer-only strictness boundaries. Do not mark M17 complete from this subset.

## Importer-side comparison

From the repository root, run the focused Mihomo tests and full acceptance set:

```fish
cargo test -p proxy-import-mihomo --all-features -q
cargo fmt --all -- --check
cargo test --workspace --all-targets --all-features -q
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

The current unit suite includes targeted coverage for TLS activation and defaults, certificate SHA-256 pins, client fingerprints, client-certificate pairing, ECH/REALITY, WebSocket/HTTP/H2/gRPC/XHTTP/MKCP/Mekya transport schemas, smux limits/mutual exclusion, plugin TLS modes, and source-native option preservation. See the named regressions in `crates/proxy-import-mihomo/src/lib.rs`.

## Result record

Do not mark M17 complete until the maintainer records:

| Check | Result |
|---|---|
| Binary identifies exact v1.19.34 | Pending |
| Positive TLS/WebSocket/gRPC fixture | Pending |
| Negative wrong-type ALPN fixture | Pending |
| Focused Mihomo tests | Pending maintainer rerun after batch source/code/documentation audit |
| Workspace formatting | Pending maintainer rerun after M15–M17 campaign |
| Workspace all-target/all-feature tests | Pending maintainer rerun after M15–M17 campaign |
| Workspace warning-denied Clippy | Pending maintainer rerun after M15–M17 campaign |

Native config-test mode validates parsing/construction only. It does not prove remote reachability, authentication, TLS handshakes, UDP relay behavior, DNS correctness, overlay lifecycle, or destination Proxyctl adapter compatibility.
