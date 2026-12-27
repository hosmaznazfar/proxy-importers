# sing-box native differential validation

**Status (reconciled 2026-12-27):** Stable v1.14.11 SB-7.1–SB-7.8 is complete. Prerelease v1.15.0-beta.5 SB-7.1–SB-7.4 native passes were reported; SB-7.5–SB-7.7 execution and SB-7.8 reconciliation remain pending. See `SING_BOX_STABLE_1_14_11_CLOSURE.md` for the stable evidence. Do not infer beta native parity from stable results.  
**Pinned stable target:** sing-box v1.14.11  
**Pinned prerelease target:** sing-box v1.15.0-beta.5  
**Purpose:** Compare importer assumptions with each exact native configuration validator. The stable track has a separate completed closure record; this file remains the procedure and outstanding ledger for prerelease beta.5.

## SB-7 sub-phase execution model

| Sub-phase | Scope | Current state |
|---|---|---|
| **SB-7.1 — Exact binary and provenance baseline** | Record exact stable/prerelease executable versions, source release/tag, binary paths and SHA-256 digests; isolate the binaries and preserve command/output evidence. | Stable provenance recorded in the stable closure; beta.5 exact-version execution was reported, but binary path/digest/provenance metadata remain pending. |
| **SB-7.2 — Outbound, transport and TLS differential** | Exercise stable/beta positive and negative configurations, including TLS field gates, Naive connection rotation, bind-address IP-versus-prefix decoding and TLS custom-unmarshal constraints. | Maintainer-reported pass on both stable and beta.5 (2026-12-25). |
| **SB-7.3 — DNS native semantics** | Exercise DNS matcher construction, CIDR/port grammar, Go RE2, DNS response RR zone/base64 parsing and malformed response records. | Maintainer-reported pass on stable; beta.5 native execution pending. |
| **SB-7.4 — Route matcher native validation** | Exercise domain/domain-suffix empties, domain/process-path/package-name Go RE2 compilation, and empty matcher lists. | Maintainer-reported pass on stable; beta.5 native execution pending. |
| **SB-7.5 — RuleSet native parsing and file semantics** | Validate inline/local/remote RuleSet construction, format inference, multi-tag placeholders and actual local source-file parsing. | Stable pass recorded in stable closure; beta.5 exact-binary execution pending. |
| **SB-7.6 — Route references and action constructors** | Validate cross-section references, versioned OutboundReference forms and constructor-only action constraints. | Stable pass recorded in stable closure; beta.5 exact-binary execution pending. |
| **SB-7.7 — Experimental/runtime construction boundaries** | Validate cache/debug/Clash API constructor constraints without starting listeners or mutating runtime state. | Stable pass recorded in stable closure; beta.5 exact-binary execution pending. |
| **SB-7.8 — Final differential acceptance** | Reconcile every result with importer fixtures, record deviations and close native acceptance only after both exact binaries complete the full matrix. | Stable SB-7.8 closed; beta.5 reconciliation is pending its exact-binary fixture runs and provenance. |

A sub-phase is not native-verified merely because its fixture and command are documented. Only maintainer-reported runs of the exact pinned executables can close the native acceptance gate.

## SB-7.1 — Exact binary and provenance baseline

Use two distinct executable paths; do not rely on a mutable PATH entry, shell alias, package-manager symlink or a single binary that is replaced between runs. Adjust the paths to the actual local installations:

```fish
set -gx SB114 /absolute/path/to/sing-box-1.14.11
set -gx SB115 /absolute/path/to/sing-box-1.15.0-beta.5

test -x $SB114; or exit 1
test -x $SB115; or exit 1

$SB114 version
$SB115 version
sha256sum $SB114
sha256sum $SB115
```

Record for each executable: release tag, complete version output, absolute path, SHA-256 digest, acquisition/build provenance, and date. Use this table in the maintainer report:

| Track | Required version output | Absolute path | SHA-256 | Acquisition/build provenance | Execution date |
|---|---|---|---|---|---|
| Stable | `v1.14.11` | Pending | Pending | Pending | Pending |
| Prerelease | `v1.15.0-beta.5` | Pending | Pending | Pending | Pending |

The stable binary must identify exactly v1.14.11; the prerelease binary must identify exactly v1.15.0-beta.5. If the output reports a commit/build suffix, retain it verbatim. Do not silently substitute beta.6 or a later stable release.

Run each fixture with its corresponding absolute executable, for example:

```fish
$SB114 check -c /tmp/sing-box-1.14-positive.json
$SB115 check -c /tmp/sing-box-1.15-positive.json
```

Keep stable and prerelease output in separate logs. For every command record the executable path, exact command, exit status, stdout and stderr. Do not include production profiles or credentials. The fixtures use reserved .invalid names and synthetic credentials. Native check is configuration validation only; it must not be used as a reason to start a service, create an interface, contact a remote server, or mutate host networking.

## SB-7.2 — Outbound, transport and TLS differential

### Preconditions

Use two separate binaries or isolated installations. Before each fixture, record:

```fish
sing-box version
```

The stable run must identify v1.14.11. The prerelease run must identify v1.15.0-beta.5. Do not substitute a different patch/beta version and record it as this test. The `sing-box check` commands below are shorthand: invoke the absolute `$SB114` executable for every stable expectation and `$SB115` for every prerelease expectation; never let PATH select the binary.

Save the following fixtures exactly as named. Use only synthetic credentials and reserved `.invalid` hostnames; the native check command validates configuration construction and does not establish remote reachability.

### Stable 1.14.11 fixtures

Save as `/tmp/sing-box-1.14-positive.json`:

```json
{
  "log": { "level": "warn" },
  "outbounds": [
    {
      "type": "vless",
      "tag": "fixture-vless",
      "server": "vless.fixture.invalid",
      "server_port": 443,
      "uuid": "00000000-0000-4000-8000-000000000014",
      "inet4_bind_address": "192.0.2.10",
      "tls": {
        "enabled": true,
        "server_name": "sni.fixture.invalid",
        "fragment": true,
        "record_fragment": false
      },
      "transport": {
        "type": "ws",
        "path": "/fixture",
        "headers": { "Host": "front.fixture.invalid" }
      }
    },
    { "type": "direct", "tag": "direct" }
  ]
}
```

Save as `/tmp/sing-box-1.14-negative.json`. This is the same fixture with the 1.15-only `certificate_sha256` field added inside `tls`:

```json
{
  "log": { "level": "warn" },
  "outbounds": [
    {
      "type": "vless",
      "tag": "fixture-vless",
      "server": "vless.fixture.invalid",
      "server_port": 443,
      "uuid": "00000000-0000-4000-8000-000000000014",
      "tls": {
        "enabled": true,
        "server_name": "sni.fixture.invalid",
        "certificate_sha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
      }
    },
    { "type": "direct", "tag": "direct" }
  ]
}
```

Save as `/tmp/sing-box-1.14-bind-prefix-negative.json`. Stable `badoption.Addr` accepts a single address, not a CIDR prefix:

```json
{
  "outbounds": [
    {
      "type": "vless",
      "tag": "fixture-vless",
      "server": "vless.fixture.invalid",
      "server_port": 443,
      "uuid": "00000000-0000-4000-8000-000000000014",
      "inet4_bind_address": "192.0.2.0/24"
    },
    { "type": "direct", "tag": "direct" }
  ]
}
```

Expected: stable v1.14.11 rejects this fixture. The corresponding beta5 positive fixture below uses the same prefix form and must pass.


Expected results:

```fish
sing-box check -c /tmp/sing-box-1.14-positive.json
sing-box check -c /tmp/sing-box-1.14-negative.json
sing-box check -c /tmp/sing-box-1.14-rotation-negative.json
sing-box check -c /tmp/sing-box-1.14-bind-prefix-negative.json
```

The positive fixture must pass. The TLS pin, Naive connection-rotation and bind-prefix negative fixtures must fail: v1.14.11 does not define outbound TLS `certificate_sha256` or Naive `connection_rotation_interval`, and its `DialerOptions.Inet4BindAddress` is `*badoption.Addr`, not beta5's prefix-capable `BindAddress`.

Save as `/tmp/sing-box-1.14-rotation-negative.json`. This isolates the beta-only Naive outbound option:

```json
{
  "outbounds": [
    {
      "type": "naive",
      "tag": "fixture-naive",
      "server": "naive.fixture.invalid",
      "server_port": 443,
      "username": "synthetic-user",
      "password": "synthetic-password",
      "connection_rotation_interval": "30s"
    },
    { "type": "direct", "tag": "direct" }
  ]
}
```

Expected result:

```fish
sing-box check -c /tmp/sing-box-1.14-rotation-negative.json
```

It must fail because v1.14.11 does not define `connection_rotation_interval` for Naive outbound options.

### Prerelease 1.15.0-beta.5 fixtures

Save as `/tmp/sing-box-1.15-positive.json`:

```json
{
  "log": { "level": "warn" },
  "http_clients": [
    {
      "tag": "fixture-http-client",
      "version": 2,
      "connection_rotation_interval": "30s"
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "fixture-vless",
      "server": "vless.fixture.invalid",
      "server_port": 443,
      "uuid": "00000000-0000-4000-8000-000000000015",
      "inet4_bind_address": "192.0.2.0/24",
      "tls": {
        "enabled": true,
        "server_name": "sni.fixture.invalid",
        "certificate_sha256": [
          "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ],
        "fragment": "record"
      }
    },
    {
      "type": "naive",
      "tag": "fixture-naive",
      "server": "naive.fixture.invalid",
      "server_port": 443,
      "username": "synthetic-user",
      "password": "synthetic-password",
      "connection_rotation_interval": "30s"
    },
    { "type": "direct", "tag": "direct" }
  ]
}
```

Save as `/tmp/sing-box-1.15-fragment-legacy-bool-positive.json`. Beta5's custom TLS decoder retains the legacy boolean form (`true` maps to `segment`):

```json
{
  "outbounds": [{
    "type": "vless",
    "tag": "fixture-vless",
    "server": "vless.fixture.invalid",
    "server_port": 443,
    "uuid": "00000000-0000-4000-8000-000000000015",
    "tls": { "enabled": true, "fragment": true }
  },
  { "type": "direct", "tag": "direct" }]
}
```

Save as `/tmp/sing-box-1.15-record-fragment-legacy-positive.json`. The legacy field alone merges to the `record` fragment mode:

```json
{
  "outbounds": [{
    "type": "vless",
    "tag": "fixture-vless",
    "server": "vless.fixture.invalid",
    "server_port": 443,
    "uuid": "00000000-0000-4000-8000-000000000015",
    "tls": { "enabled": true, "record_fragment": true }
  },
  { "type": "direct", "tag": "direct" }]
}
```

Save as `/tmp/sing-box-1.15-fragment-record-conflict-negative.json`. The custom unmarshaller rejects an active `fragment` together with `record_fragment: true`:

```json
{
  "outbounds": [{
    "type": "vless",
    "tag": "fixture-vless",
    "server": "vless.fixture.invalid",
    "server_port": 443,
    "uuid": "00000000-0000-4000-8000-000000000015",
    "tls": { "enabled": true, "fragment": "segment", "record_fragment": true }
  },
  { "type": "direct", "tag": "direct" }]
}
```

Save as `/tmp/sing-box-1.15-negative.json`. This uses an unsupported TLS fragment enum value:

```json
{
  "log": { "level": "warn" },
  "outbounds": [
    {
      "type": "vless",
      "tag": "fixture-vless",
      "server": "vless.fixture.invalid",
      "server_port": 443,
      "uuid": "00000000-0000-4000-8000-000000000015",
      "tls": {
        "enabled": true,
        "fragment": "not-a-fragment-mode"
      }
    },
    { "type": "direct", "tag": "direct" }
  ]
}
```

Expected results:

```fish
sing-box check -c /tmp/sing-box-1.15-positive.json
sing-box check -c /tmp/sing-box-1.15-negative.json
sing-box check -c /tmp/sing-box-1.15-fragment-legacy-bool-positive.json
sing-box check -c /tmp/sing-box-1.15-record-fragment-legacy-positive.json
sing-box check -c /tmp/sing-box-1.15-fragment-record-conflict-negative.json
```

The positive fixtures must pass. The unsupported-enum and fragment/record-fragment conflict fixtures must fail with schema/decoder errors.

## SB-7.3 — DNS native semantics (both versions)

Run these fixtures with both exact binaries after recording each `sing-box version`. The same CIDR strings are intentional: v1.14.11 consumes listable strings, while v1.15.0-beta.5 consumes Prefixable values.

Save as `/tmp/sing-box-dns-positive.json`:

```json
{
  "dns": {
    "servers": [
      { "type": "local", "tag": "dns-local" }
    ],
    "final": "dns-local",
    "rules": [
      {
        "domain_regex": ["^stun\\..+"],
        "source_ip_cidr": ["10.0.0.0/24", "192.0.2.1"],
        "port_range": ["1000:2000", ":3000", "4000:"],
        "source_port_range": "5000:6000",
        "server": "dns-local"
      },
      {
        "action": "evaluate",
        "server": "dns-local",
        "tag": "response-eval"
      },
      {
        "match_response": "response-eval",
        "ip_cidr": "198.51.100.0/24",
        "response_answer": "fixture.invalid. 60 IN A 192.0.2.1",
        "server": "dns-local"
      },
      {
        "action": "respond",
        "match_response": "response-eval"
      }
    ]
  }
}
```

Save the following independent negative fixtures:

`/tmp/sing-box-dns-port-negative.json`

```json
{
  "dns": {
    "servers": [{ "type": "local", "tag": "dns-local" }],
    "rules": [{ "port_range": "443", "server": "dns-local" }]
  }
}
```

`/tmp/sing-box-dns-cidr-negative.json`

```json
{
  "dns": {
    "servers": [{ "type": "local", "tag": "dns-local" }],
    "rules": [{ "source_ip_cidr": "192.0.2.0/33", "server": "dns-local" }]
  }
}
```

`/tmp/sing-box-dns-regex-negative.json`

```json
{
  "dns": {
    "servers": [{ "type": "local", "tag": "dns-local" }],
    "rules": [{ "domain_regex": "[", "server": "dns-local" }]
  }
}
```

`/tmp/sing-box-dns-record-negative.json`

```json
{
  "dns": {
    "servers": [{ "type": "local", "tag": "dns-local" }],
    "rules": [
      { "action": "evaluate", "server": "dns-local" },
      {
        "match_response": true,
        "response_answer": "not a DNS resource record",
        "server": "dns-local"
      }
    ]
  }
}
```

Expected results for both binaries:

```fish
sing-box check -c /tmp/sing-box-dns-positive.json
sing-box check -c /tmp/sing-box-dns-port-negative.json
sing-box check -c /tmp/sing-box-dns-cidr-negative.json
sing-box check -c /tmp/sing-box-dns-regex-negative.json
sing-box check -c /tmp/sing-box-dns-record-negative.json
sing-box check -c /tmp/sing-box-dns-record-base64-positive.json
```

The positive matcher, zone-text RR and Base64-wire RR fixtures must pass; each negative fixture must fail on both versions. Do not infer native rejection of protocol strings solely from the `enum` annotation on `option/rule_dns.go`; see the source note on `NewProtocolItem`. The importer validates CIDR and port-range syntax, but regex compilation and full DNS resource-record parsing are intentionally left to these exact native binaries because upstream uses Go RE2 and miekg/dns zone/base64 record parsers. Do not mark this semantic portion complete until both versions produce the expected results.

## Route rule-set fixtures (both versions)

Save as `/tmp/sing-box-rule-set-positive.json`:

```json
{
  "route": {
    "rule_set": [
      {
        "type": "inline",
        "tag": "inline-test",
        "rules": [
          { "domain_suffix": ["example.org"] },
          { "network": ["tcp", "udp"], "query_type": ["A", "AAAA"] }
        ]
      }
    ]
  },
  "dns": {
    "servers": [{ "type": "local", "tag": "dns-local" }],
    "rules": [
      { "rule_set": "inline-test", "server": "dns-local" }
    ]
  }
}
```

Save these independent negative fixtures:

`/tmp/sing-box-rule-set-empty.json`

```json
{
  "route": {
    "rule_set": [
      { "type": "inline", "tag": "empty", "rules": [] }
    ]
  }
}
```

`/tmp/sing-box-rule-set-empty-headless-rule.json`

```json
{
  "route": {
    "rule_set": [
      { "type": "inline", "tag": "empty-rule", "rules": [{}] }
    ]
  }
}
```

`/tmp/sing-box-rule-set-missing-format.json`

```json
{
  "route": {
    "rule_set": [
      { "type": "local", "tag": "local", "path": "rules.unknown" }
    ]
  }
}
```

`/tmp/sing-box-rule-set-multiple-tags-positive.json`

```json
{
  "route": {
    "rule_set": [
      {
        "type": "local",
        "tag": ["one", "two"],
        "format": "source",
        "path": "/tmp/sing-box-rule-set-{tag}.json"
      }
    ]
  }
}
```

`/tmp/sing-box-rule-set-duplicate-tags-negative.json`

```json
{
  "route": {
    "rule_set": [
      {
        "type": "local",
        "tag": ["one", "one"],
        "format": "source",
        "path": "/tmp/sing-box-rule-set-{tag}.json"
      }
    ]
  }
}
```

`/tmp/sing-box-rule-set-inline-multiple-tags-negative.json`

```json
{
  "route": {
    "rule_set": [
      {
        "type": "inline",
        "tag": ["one", "two"],
        "rules": [{ "domain_suffix": ["example.org"] }]
      }
    ]
  }
}
```

`/tmp/sing-box-rule-set-local-multiple-tags-placeholder-negative.json`

```json
{
  "route": {
    "rule_set": [
      {
        "type": "local",
        "tag": ["one", "two"],
        "format": "source",
        "path": "/tmp/sing-box-rule-set.json"
      }
    ]
  }
}
```

`/tmp/sing-box-rule-set-remote-multiple-tags-url-placeholder-negative.json`

```json
{
  "route": {
    "rule_set": [
      {
        "type": "remote",
        "tag": ["one", "two"],
        "format": "source",
        "url": "https://rules.fixture.invalid/rules.json"
      }
    ]
  }
}
```

`/tmp/sing-box-rule-set-remote-multiple-tags-initial-path-placeholder-negative.json`

```json
{
  "route": {
    "rule_set": [
      {
        "type": "remote",
        "tag": ["one", "two"],
        "format": "source",
        "url": "https://rules.fixture.invalid/{tag}.json",
        "initial_path": "/tmp/sing-box-rule-set-cache.json"
      }
    ]
  }
}
```

Create the two local source files required by the multi-tag positive fixture:

```fish
printf '%s\n' '{"version":1,"rules":[{"domain_suffix":["example.org"]}]}' > /tmp/sing-box-rule-set-one.json
printf '%s\n' '{"version":1,"rules":[{"domain_suffix":["example.org"]}]}' > /tmp/sing-box-rule-set-two.json
```

Run with both exact binaries:

```fish
sing-box check -c /tmp/sing-box-rule-set-positive.json
sing-box check -c /tmp/sing-box-rule-set-multiple-tags-positive.json
sing-box check -c /tmp/sing-box-rule-set-empty.json
sing-box check -c /tmp/sing-box-rule-set-empty-headless-rule.json
sing-box check -c /tmp/sing-box-rule-set-missing-format.json
sing-box check -c /tmp/sing-box-rule-set-duplicate-tags-negative.json
sing-box check -c /tmp/sing-box-rule-set-inline-multiple-tags-negative.json
sing-box check -c /tmp/sing-box-rule-set-local-multiple-tags-placeholder-negative.json
sing-box check -c /tmp/sing-box-rule-set-remote-multiple-tags-url-placeholder-negative.json
sing-box check -c /tmp/sing-box-rule-set-remote-multiple-tags-initial-path-placeholder-negative.json
```

The positive fixtures must pass; each negative fixture must fail. Inline RuleSets require exactly one tag. Local RuleSets with multiple tags require `{tag}` in `path`; remote RuleSets with multiple tags require it in `url` and in any non-empty `initial_path`. Single-tag local/remote RuleSets do not require placeholders. Regex syntax inside headless rules remains part of native Go RE2 validation.

## SB-7.4 — Route matcher native validation (both versions)

Run these fixtures with both pinned binaries. They exercise the route matchers that construct Go regexes at runtime and verify empty domain matcher handling.

Save as `/tmp/sing-box-route-matchers-positive.json`:

```json
{
  "outbounds": [{ "type": "direct", "tag": "direct" }],
  "route": {
    "rules": [{
      "domain_regex": ["^fixture\\..+$"],
      "process_path_regex": ["(?i)^/usr/bin/fixture$"],
      "package_name_regex": ["^org\\.example\\.fixture$"],
      "source_ip_cidr": ["10.0.0.0/24", "192.0.2.1"],
      "ip_cidr": "198.51.100.0/24",
      "source_port_range": "5000:6000",
      "port_range": [":3000", "4000:"],
      "action": "reject"
    }]
  }
}
```

Save these independent matcher fixtures:

`/tmp/sing-box-route-empty-domain-regex-list-positive.json` — an empty non-null list passes the upstream default-rule zero-value check, but contributes no compiled matcher:

```json
{
  "route": {
    "rules": [{ "domain_regex": [], "action": "reject" }]
  }
}
```

`/tmp/sing-box-route-empty-process-path-regex-list-positive.json`:

```json
{
  "route": {
    "rules": [{ "process_path_regex": [], "action": "reject" }]
  }
}
```

`/tmp/sing-box-route-domain-empty-negative.json`

```json
{
  "route": {
    "rules": [{ "domain": [""], "action": "reject" }]
  }
}
```

`/tmp/sing-box-route-domain-suffix-empty-negative.json`

```json
{
  "route": {
    "rules": [{ "domain_suffix": [""], "action": "reject" }]
  }
}
```

`/tmp/sing-box-route-domain-regex-negative.json`

```json
{
  "route": {
    "rules": [{ "domain_regex": "[", "action": "reject" }]
  }
}
```

`/tmp/sing-box-route-process-path-regex-negative.json`

```json
{
  "route": {
    "rules": [{ "process_path_regex": "(", "action": "reject" }]
  }
}
```

`/tmp/sing-box-route-package-name-regex-negative.json`

```json
{
  "route": {
    "rules": [{ "package_name_regex": "[", "action": "reject" }]
  }
}
```

Run with both exact binaries:

```fish
sing-box check -c /tmp/sing-box-route-matchers-positive.json
sing-box check -c /tmp/sing-box-route-empty-domain-regex-list-positive.json
sing-box check -c /tmp/sing-box-route-empty-process-path-regex-list-positive.json
sing-box check -c /tmp/sing-box-route-domain-empty-negative.json
sing-box check -c /tmp/sing-box-route-domain-suffix-empty-negative.json
sing-box check -c /tmp/sing-box-route-domain-regex-negative.json
sing-box check -c /tmp/sing-box-route-process-path-regex-negative.json
sing-box check -c /tmp/sing-box-route-package-name-regex-negative.json
```

The positive fixture must pass; each negative fixture must fail. The two empty-regex-list fixtures are expected to pass. The tagged default-rule validity check uses `reflect.DeepEqual`; for headless rules the decoded non-nil empty slice differs from the nil zero-value slice, while route/DNS rules also carry nonzero action/server fields. The constructors skip creating a matcher because the slice length is zero. This is an upstream accepted-but-no-matcher edge case, not evidence that the rule matches a useful condition. The importer validates list/value types, rejects empty `domain` and `domain_suffix` entries across route, DNS, and headless rule schemas, and validates CIDR and port-range syntax. Regex compilation remains a native-only check because sing-box uses Go RE2; do not substitute Rust regex compilation, whose accepted syntax and semantics are not identical. A successful check proves construction/compilation only, not that a process-path or Android package matcher can observe metadata on the current host.

## Rust feature-matrix acceptance

Run from the repository root:

```fish
cargo test -p proxy-import-structured --no-default-features --features sing-box-1-14 -q
cargo test -p proxy-import-structured --no-default-features --features sing-box-1-15 -q
cargo test -p proxy-import-structured --no-default-features --features sing-box-1-14,sing-box-1-15 -q
cargo test -p proxy-import-structured --all-features -q
cargo test -p proxy-import --no-default-features --features sing-box-1-14 -q
cargo test -p proxy-import --no-default-features --features sing-box-1-15 -q
cargo test -p proxy-import --no-default-features --features sing-box-1-14,sing-box-1-15 -q
cargo fmt --all -- --check
cargo test --workspace --all-targets --all-features -q
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

The isolated feature runs must not require Xray or SIP008 tests; those tests are feature-gated. The versioned importer IDs must remain distinct when both schema tracks are compiled. Version-only facade builds must not auto-register the legacy schema-defaulted importer.

## Reporting

Record exact `sing-box version` output, command, exit status, and complete diagnostic output for every positive and negative native fixture. Do not include real credentials, private hostnames, or production configuration values.

If a positive fixture fails, reduce it to the smallest failing outbound and compare the exact tagged option struct/custom unmarshal path before changing importer acceptance. If a negative fixture passes, add a regression and investigate the source mismatch before claiming the version gate is correct.

A successful native `check` validates configuration decoding/construction only. It does not prove remote reachability, authentication, TLS handshakes, UDP behavior, DNS correctness, endpoint lifecycle, or Proxyctl runtime compatibility.


## Route root and action differential fixtures (both pinned versions)

These fixtures cover upstream Go decoding/constructor constraints that complement the Rust route schema tests. The route-root object-reference fixtures fail with stable v1.14.11 and pass with prerelease v1.15.0-beta.5. The TLS spoof dependency fixture fails on both.

/tmp/sing-box-route-final-object-negative.json:

```json
{
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": {"tag": "direct"}}
}
```

/tmp/sing-box-route-geoip-detour-object-negative.json:

```json
{
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"geoip": {"path": "/tmp/geoip.db", "download_detour": {"tag": "direct"}}}
}
```

/tmp/sing-box-route-geosite-detour-object-negative.json:

```json
{
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"geosite": {"path": "/tmp/geosite.db", "download_detour": {"tag": "direct"}}}
}
```

/tmp/sing-box-route-root-beta-object-references-positive.json:

```json
{
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "final": {"tag": "direct"},
    "geoip": {"download_detour": {"tag": "direct"}},
    "geosite": {"download_detour": {"tag": "direct"}}
  }
}
```

/tmp/sing-box-route-tls-spoof-method-without-spoof-negative.json:

```json
{
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [{
      "domain": "example.invalid",
      "action": "route-options",
      "tls_spoof_method": "wrong-checksum"
    }]
  }
}
```

Run the first three fixtures with both exact binaries: stable v1.14.11 must reject them, while beta5 must accept them. Run the TLS spoof dependency fixture with both binaries; it must fail on both.

```fish
sing-box check -c /tmp/sing-box-route-final-object-negative.json
sing-box check -c /tmp/sing-box-route-geoip-detour-object-negative.json
sing-box check -c /tmp/sing-box-route-geosite-detour-object-negative.json
sing-box check -c /tmp/sing-box-route-root-beta-object-references-positive.json
sing-box check -c /tmp/sing-box-route-tls-spoof-method-without-spoof-negative.json
```

The first three are version boundaries: stable accepts string references; beta5's OutboundReference decoder accepts those same strings and additionally accepts tag objects. Run the object fixtures with stable (expected failure) and beta5 (expected success); string-form fixtures should pass on both. The fourth reaches the route action constructor and must fail on both versions because tlsspoof.ParseOptions rejects a spoof method without a spoof SNI. The TLS spoof fixture intentionally does not include a positive spoof case because runtime support is platform-dependent.

Existing route matcher regex fixtures above remain required: Go RE2 compilation is native-only. Native check validates decoding/config construction, not connectivity or route behavior.


## SB-6.5–SB-6.7 rule-set and experimental fixtures

These complement the Rust positive/negative matrix. The importer itself never reads the local file or fetches a remote URL.

Create a minimal source-format rule-set file (Fish-compatible):

```fish
printf '%s\n' '{"version":1,"rules":[{"domain_suffix":["example.invalid"]}]}' > /tmp/sing-box-route-rules.json
```

Save as `/tmp/sing-box-route-rule-set-local-positive.json`:

```json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {
    "rule_set": [{
      "type":"local",
      "tag":"local-rules",
      "path":"/tmp/sing-box-route-rules.json"
    }]
  }
}
```

Run with both exact binaries. It should pass and confirms the local source rule-set file is parsed by the native implementation. It does not exercise remote downloads or prove that the importer reads files.

Save as `/tmp/sing-box-experimental-cache-beta-positive.json`:

```json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "experimental": {
    "cache_file": {
      "enabled": false,
      "buffer_size": "2 KB",
      "flush_interval": "1d2h"
    }
  }
}
```

Expected: beta5 accepts the beta-only BufferSize/FlushInterval fields; stable v1.14.11 rejects those unknown fields. The cache is disabled so this fixture does not create or mutate a cache file.

Save as `/tmp/sing-box-experimental-debug-oom-negative.json`:

```json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "experimental": {
    "debug": {"oom_killer": false}
  }
}
```

Expected: both versions reject this removed legacy option because the option pointer is non-nil, even when its boolean value is false.

Save as `/tmp/sing-box-experimental-clash-cache-negative.json`:

```json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "experimental": {
    "clash_api": {"store_mode": true}
  }
}
```

Expected: both versions reject the deprecated Clash API cache option during construction. This fixture must not be interpreted as a listener or API runtime test.

Run:

```fish
sing-box check -c /tmp/sing-box-route-rule-set-local-positive.json
sing-box check -c /tmp/sing-box-experimental-cache-beta-positive.json
sing-box check -c /tmp/sing-box-experimental-debug-oom-negative.json
sing-box check -c /tmp/sing-box-experimental-clash-cache-negative.json
```

The cache fixture must fail on stable and pass on beta5. The local rule-set fixture must pass on both. The debug and deprecated Clash API fixtures must fail on both. Record the exact version and exit status for each run.

## OutboundReference compatibility note

In beta5, `option/outbound_reference.go` defines `OutboundReference.UnmarshalJSON` to accept either a string tag or an object containing a required `tag`; beta object forms may also carry supported endpoint parameters. Therefore string references remain valid on both stable and beta tracks. Object forms are beta-only. This applies to route final/action targets, GeoIP/Geosite and remote RuleSet download detours, and Clash API external-UI download detours. The existing route-root object fixtures above verify that stable rejects object forms and beta accepts them; do not treat beta string references as negative cases.

The SB-6 beta6 source overlay has the same relevant option and rule-set schema definitions as beta5. If beta6 is available locally, repeat the SB-6-specific beta-positive and common-negative fixtures with it as an additional compatibility check; do not substitute beta6 output for the pinned beta5 test record without recording the exact version.

Remote RuleSet URL fetching, HTTP-client network behavior, cache-file writes, Clash/V2Ray API listener startup, route application and process-global debug effects are intentionally not exercised by these fixtures. Go RE2 regex compilation and the route-action TLS spoof constructor check remain the native-only checks described above.


## SB-7.5 — RuleSet native parsing and file semantics (both versions)

The tagged option.RuleSet.UnmarshalJSON validates type, tag, format and multi-tag placeholders. ruleSetDefaultFormat infers source from a .json URL/path and binary from .srs, using the URL path rather than query text. NewLocalRuleSet reads and parses local source or SRS files and rejects empty inline sets. NewRemoteRuleSet constructs the remote descriptor without fetching; remote transport and downloads are deferred to StartContext. Keep native check isolated from runtime startup.

Create the source fixture and its binary form separately with each exact executable:

~~~fish
printf '%s\n' '{"version":1,"rules":[{"domain_suffix":["example.invalid"]}]}' > /tmp/sing-box-rule-set-source.json
$SB114 rule-set compile /tmp/sing-box-rule-set-source.json -o /tmp/sing-box-rule-set-stable.srs
$SB115 rule-set compile /tmp/sing-box-rule-set-source.json -o /tmp/sing-box-rule-set-beta.srs
~~~

Save as /tmp/sing-box-rule-set-inferred-source-positive.json:

~~~json
{
  "route": {
    "rule_set": [{
      "type": "local",
      "tag": "inferred-source",
      "path": "/tmp/sing-box-rule-set-source.json"
    }]
  }
}
~~~

Save as /tmp/sing-box-rule-set-inferred-binary-stable-positive.json and /tmp/sing-box-rule-set-inferred-binary-beta-positive.json respectively, changing only the path to the matching .srs file:

~~~json
{
  "route": {
    "rule_set": [{
      "type": "local",
      "tag": "inferred-binary",
      "path": "/tmp/sing-box-rule-set-stable.srs"
    }]
  }
}
~~~

Save as /tmp/sing-box-rule-set-remote-inferred-format-positive.json. Query parameters must not affect extension inference; the .json URL path implies source format. Native check must not fetch this reserved .invalid URL:

~~~json
{
  "route": {
    "rule_set": [{
      "type": "remote",
      "tag": "remote-source",
      "url": "https://rules.fixture.invalid/list.json?revision=1"
    }]
  }
}
~~~

Save as /tmp/sing-box-rule-set-remote-no-format-negative.json:

~~~json
{
  "route": {
    "rule_set": [{
      "type": "remote",
      "tag": "remote-unknown",
      "url": "https://rules.fixture.invalid/list.data"
    }]
  }
}
~~~

Save as /tmp/sing-box-rule-set-local-missing-file-negative.json:

~~~json
{
  "route": {
    "rule_set": [{
      "type": "local",
      "tag": "missing-file",
      "path": "/tmp/sing-box-rule-set-does-not-exist.json"
    }]
  }
}
~~~

Save as /tmp/sing-box-rule-set-local-malformed-source-negative.json:

~~~json
{
  "route": {
    "rule_set": [{
      "type": "local",
      "tag": "malformed-source",
      "path": "/tmp/sing-box-rule-set-malformed.json"
    }]
  }
}
~~~

Create its malformed source file:

~~~fish
printf '%s\n' '{"version":1,"rules":[{"domain_suffix":[""]}]}' > /tmp/sing-box-rule-set-malformed.json
~~~

Run the following with both exact binaries; use the corresponding stable/beta .srs file in the two binary fixtures:

~~~fish
$SB114 check -c /tmp/sing-box-rule-set-inferred-source-positive.json
$SB114 check -c /tmp/sing-box-rule-set-inferred-binary-stable-positive.json
$SB115 check -c /tmp/sing-box-rule-set-inferred-source-positive.json
$SB115 check -c /tmp/sing-box-rule-set-inferred-binary-beta-positive.json
$SB114 check -c /tmp/sing-box-rule-set-remote-inferred-format-positive.json
$SB115 check -c /tmp/sing-box-rule-set-remote-inferred-format-positive.json
$SB114 check -c /tmp/sing-box-rule-set-remote-no-format-negative.json
$SB115 check -c /tmp/sing-box-rule-set-remote-no-format-negative.json
$SB114 check -c /tmp/sing-box-rule-set-local-missing-file-negative.json
$SB115 check -c /tmp/sing-box-rule-set-local-missing-file-negative.json
$SB114 check -c /tmp/sing-box-rule-set-local-malformed-source-negative.json
$SB115 check -c /tmp/sing-box-rule-set-local-malformed-source-negative.json
~~~

Expected: source and binary local files pass on both tracks; the remote .json?revision=1 descriptor passes without a network request; unknown extension, missing local file and malformed local source fail on both. Re-run the existing inline empty/headless, missing-format, multiple-tag, duplicate-tag, placeholder and local-source fixtures in the earlier Route rule-set fixtures section. Do not treat successful remote descriptor construction as a download test.

## SB-7.6 — Route references and action constructors (both versions)

This sub-phase exercises option.RuleAction decoding and route/rule.NewRuleAction construction. Beta5 binds OutboundReference objects; stable uses string outbound tags. Both tracks compile sniff actions against a native sniffer registry, but beta5 adds wireguard and tailscale-disco. A successful sing-box check only constructs actions; it does not apply routing.

Save as /tmp/sing-box-route-action-positive.json:

~~~json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {
    "rules": [
      {"domain_suffix":["example.invalid"],"action":"route","outbound":"direct"},
      {"domain_suffix":["example.invalid"],"action":"route-options","override_port":443},
      {"domain_suffix":["example.invalid"],"action":"sniff","sniffer":["tls","http"]},
      {"domain_suffix":["example.invalid"],"action":"reject","method":"drop"}
    ]
  }
}
~~~

Save as /tmp/sing-box-route-action-rule-set-string-detour-positive.json. String-form download detours are supported on both tracks:

~~~json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {
    "rule_set": [{
      "type":"remote",
      "tag":"remote-rules",
      "format":"source",
      "url":"https://rules.fixture.invalid/rules.json",
      "download_detour":"direct"
    }]
  }
}
~~~

Save as /tmp/sing-box-route-action-rule-set-beta-object-detour-positive.json. The beta5 RuleSet download detour accepts an OutboundReference object:

~~~json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {
    "rule_set": [{
      "type":"remote",
      "tag":"remote-rules",
      "format":"source",
      "url":"https://rules.fixture.invalid/rules.json",
      "download_detour":{"tag":"direct"}
    }]
  }
}
~~~

Save as /tmp/sing-box-route-action-beta-object-positive.json. The outbound object form is beta5-only:

~~~json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {
    "rules": [{
      "domain_suffix":["example.invalid"],
      "action":"route",
      "outbound":{"tag":"direct"}
    }]
  }
}
~~~

Save as /tmp/sing-box-route-action-beta-sniffers-positive.json. The two additional sniffer names are registered by beta5's constructor:

~~~json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {
    "rules": [
      {"domain_suffix":["example.invalid"],"action":"sniff","sniffer":"wireguard"},
      {"domain_suffix":["example.invalid"],"action":"sniff","sniffer":"tailscale-disco"}
    ]
  }
}
~~~

Save these independent negative fixtures:

/tmp/sing-box-route-action-missing-outbound-negative.json:

~~~json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {
    "rules": [{
      "domain_suffix":["example.invalid"],
      "action":"route",
      "outbound":"missing-outbound"
    }]
  }
}
~~~

/tmp/sing-box-route-action-empty-options-negative.json:

~~~json
{
  "route": {
    "rules": [{
      "domain_suffix":["example.invalid"],
      "action":"route-options"
    }]
  }
}
~~~

/tmp/sing-box-route-action-unknown-sniffer-negative.json:

~~~json
{
  "route": {
    "rules": [{
      "domain_suffix":["example.invalid"],
      "action":"sniff",
      "sniffer":"not-a-real-sniffer"
    }]
  }
}
~~~

/tmp/sing-box-route-action-tls-spoof-dependency-negative.json:

~~~json
{
  "route": {
    "rules": [{
      "domain_suffix":["example.invalid"],
      "action":"route-options",
      "tls_spoof_method":"wrong-checksum"
    }]
  }
}
~~~

/tmp/sing-box-route-action-tls-fragment-conflict-negative.json:

~~~json
{
  "route": {
    "rules": [{
      "domain_suffix":["example.invalid"],
      "action":"route-options",
      "override_port":443,
      "tls_fragment":true,
      "tls_record_fragment":true
    }]
  }
}
~~~

Run positive common fixtures with both versions; run the object and beta-sniffer fixtures with beta5 (and expect the object and beta-only sniffers to fail on stable); run all common negative fixtures with both:

~~~fish
$SB114 check -c /tmp/sing-box-route-action-positive.json
$SB115 check -c /tmp/sing-box-route-action-positive.json
$SB114 check -c /tmp/sing-box-route-action-rule-set-string-detour-positive.json
$SB115 check -c /tmp/sing-box-route-action-rule-set-string-detour-positive.json
$SB115 check -c /tmp/sing-box-route-action-rule-set-beta-object-detour-positive.json
$SB114 check -c /tmp/sing-box-route-action-rule-set-beta-object-detour-positive.json
$SB115 check -c /tmp/sing-box-route-action-beta-object-positive.json
$SB115 check -c /tmp/sing-box-route-action-beta-sniffers-positive.json
$SB114 check -c /tmp/sing-box-route-action-beta-object-positive.json
$SB114 check -c /tmp/sing-box-route-action-beta-sniffers-positive.json
$SB114 check -c /tmp/sing-box-route-action-missing-outbound-negative.json
$SB115 check -c /tmp/sing-box-route-action-missing-outbound-negative.json
$SB114 check -c /tmp/sing-box-route-action-empty-options-negative.json
$SB115 check -c /tmp/sing-box-route-action-empty-options-negative.json
$SB114 check -c /tmp/sing-box-route-action-unknown-sniffer-negative.json
$SB115 check -c /tmp/sing-box-route-action-unknown-sniffer-negative.json
$SB114 check -c /tmp/sing-box-route-action-tls-spoof-dependency-negative.json
$SB115 check -c /tmp/sing-box-route-action-tls-spoof-dependency-negative.json
$SB114 check -c /tmp/sing-box-route-action-tls-fragment-conflict-negative.json
$SB115 check -c /tmp/sing-box-route-action-tls-fragment-conflict-negative.json
~~~

Expected: common positive and string-form RuleSet download detour pass on both; beta object-form RuleSet download detour and route-action object/sniffers pass only on beta5. The missing-outbound fixture is intentionally differential: stable stores its legacy string target without resolving it during NewRuleAction construction, while beta5 binds OutboundReference during construction and rejects the unknown tag. The other common negatives (empty route-options, unknown sniffer, TLS spoof dependency and fragment conflict) fail on both. The beta5 sniff registry adds WireGuard and Tailscale discovery; stable does not. The TLS fragment conflict must fail on both, although stable models two booleans and beta5 merges the legacy tls_record_fragment flag into the typed fragment enum. Record any mismatch before changing importer behavior.

## SB-7.7 — Experimental/runtime construction boundaries (both versions)

These fixtures exercise option decoding and safe constructor validation only. Never invoke run, start a service, create a listener, enable cache writes, or apply debug options during this phase.

Save as /tmp/sing-box-experimental-debug-null-positive.json. JSON null leaves the optional oom_killer pointer unset and is accepted:

~~~json
{
  "outbounds": [{"type":"direct","tag":"direct"}],
  "experimental": {"debug":{"oom_killer":null}}
}
~~~

Retain and run the existing fixtures:

- /tmp/sing-box-experimental-cache-beta-positive.json: beta5-only buffer_size and flush_interval; stable rejects these unknown fields. Cache is explicitly disabled.
- /tmp/sing-box-experimental-debug-oom-negative.json: both versions reject a non-null oom_killer, including false.
- /tmp/sing-box-experimental-clash-cache-negative.json: both versions reject the deprecated Clash API store_mode field during constructor validation.

Run the null fixture on both binaries and all three existing experimental fixtures with their stated stable/beta expectations:

~~~fish
$SB114 check -c /tmp/sing-box-experimental-debug-null-positive.json
$SB115 check -c /tmp/sing-box-experimental-debug-null-positive.json
$SB114 check -c /tmp/sing-box-experimental-cache-beta-positive.json
$SB115 check -c /tmp/sing-box-experimental-cache-beta-positive.json
$SB114 check -c /tmp/sing-box-experimental-debug-oom-negative.json
$SB115 check -c /tmp/sing-box-experimental-debug-oom-negative.json
$SB114 check -c /tmp/sing-box-experimental-clash-cache-negative.json
$SB115 check -c /tmp/sing-box-experimental-clash-cache-negative.json
~~~

Expected: debug null passes on both; cache beta fixture fails on stable and passes on beta5; non-null oom_killer and deprecated Clash cache fields fail on both. This phase deliberately does not test Clash/V2Ray listener startup, cache file creation, remote UI download, OOM-killer changes, or any other runtime side effect.

## SB-7.8 — Final differential acceptance and closure

Stable v1.14.11 SB-7 is already closed; do not reopen it based on this prerelease checklist. Do not close beta.5 SB-7 until the maintainer has run all beta-specific SB-7.1–SB-7.7 commands with the exact v1.15.0-beta.5 executable and reported the outcomes. The stable provenance and results are recorded in `SING_BOX_STABLE_1_14_11_CLOSURE.md`; beta executable metadata and native fixture results remain pending.

Use this acceptance ledger. Replace Pending only with an observed result and retain the command output in the maintainer's local evidence log.

| Sub-phase | Stable v1.14.11 | Prerelease v1.15.0-beta.5 | Evidence state |
|---|---|---|---|
| SB-7.1 binary identity and provenance | Complete; see stable closure | Exact-version execution reported; path/digest/provenance pending | Stable provenance complete; beta provenance pending |
| SB-7.2 outbound/TLS differential | Stable pass / closed | Pass reported | Stable complete; beta pass reported |
| SB-7.3 DNS native semantics | Stable pass / closed | Pass reported | Stable complete; beta pass reported |
| SB-7.4 route matcher semantics | Stable pass / closed | Pass reported | Stable complete; beta pass reported |
| SB-7.5 RuleSet parse/file semantics | Stable pass / closed | Pending | Stable complete; beta pending |
| SB-7.6 route references/action constructors | Stable pass / closed | Pending | Stable complete; beta pending |
| SB-7.7 experimental construction boundaries | Stable pass / closed | Pending | Stable complete; beta pending |
| SB-7.8 final reconciliation | Stable pass / closed | Pending | Stable complete; beta pending |

Closure requires: every positive/negative fixture has an explicit per-version expected and observed result; every discrepancy is fixed in the importer or documented as a native-only/runtime/build-dependent distinction; Rust stable-only, prerelease-only, combined and all-feature tests pass; workspace all-target/all-feature tests pass; formatting and warning-denied Clippy pass; and the version/digest/provenance record is complete. A documented fixture is not a passing fixture. Native check does not establish connectivity or runtime behavior.
