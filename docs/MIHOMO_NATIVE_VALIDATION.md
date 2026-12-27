# Mihomo v1.19.34 native differential validation

**Status (2026-12-27):** M17 native validator results remain pending; no exact-v1.19.34 positive/negative run is recorded in this evidence file. The M15/M16 Rust verification state is tracked in `FORMAT_STATUS.md`.  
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

## Negative fixture: strict unknown-field rejection

Copy the positive fixture to `/tmp/proxy-import-mihomo-negative.yaml` and add this field under the VLESS entry:

```yaml
    importer-fixture-unknown-field: true
```

Run:

```fish
mihomo -t -f /tmp/proxy-import-mihomo-negative.yaml
```

Expected disposition: nonzero exit with a decoder/unknown-field error. If the pinned binary accepts it, capture the output and revise the strictness assumption; do not infer rejection from a different Mihomo version.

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
| Negative unknown-field fixture | Pending |
| Focused Mihomo tests | Pending maintainer rerun after M15–M17 campaign |
| Workspace formatting | Pending maintainer rerun after M15–M17 campaign |
| Workspace all-target/all-feature tests | Pending maintainer rerun after M15–M17 campaign |
| Workspace warning-denied Clippy | Pending maintainer rerun after M15–M17 campaign |

Native config-test mode validates parsing/construction only. It does not prove remote reachability, authentication, TLS handshakes, UDP relay behavior, DNS correctness, overlay lifecycle, or destination Proxyctl adapter compatibility.
