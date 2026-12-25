# sing-box stable 1.14.11 native acceptance closure

**Status:** COMPLETE for stable sing-box v1.14.11  
**Deferred track:** sing-box v1.15.0-beta.5 (not installed or executed; prerelease validation is deferred)  
**Acceptance date:** 2026-12-25  
**Scope:** SB-7.1 through SB-7.8, stable track only

## Maintainer-reported native results

The maintainer reported that all remaining SB-7 native fixture runs passed using the installed stable sing-box 1.14.11 executable. This closes the stable native acceptance matrix for SB-7.2 through SB-7.7 and the SB-7.8 reconciliation, in conjunction with the earlier reported SB-7.1–SB-7.4 results. No beta5 native result is claimed.

## Exact stable binary provenance

Captured directly from the maintainer's local machine:

| Field | Value |
|---|---|
| Release | sing-box v1.14.11 |
| Version output | `sing-box version 1.14.11` |
| Go environment | `go1.26.12 linux/amd64` |
| Absolute executable path | `/home/hmnf/.local/share/proxyctl/cores/sing-box/sing-box` |
| Revision | `dd41fd809165ededc39f55d8017713cc7a223b30` |
| CGO | `disabled` |
| SHA-256 | `3e061edbe5b44c1d6fcaa56858ed68bd3dec500151c2d183f7788dbc130b04a5` |
| Build tags | `with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_cloudflared,with_naive_outbound,with_usbip,with_openvpn,with_openconnect,http2legacy,badlinkname,tfogo_checklinkname0,with_purego` |
| Acquisition/build provenance | Installed under the Proxyctl-managed core directory; original download/build method was not supplied. |
| Evidence source | Maintainer-provided `realpath`, `sing-box version`, and `sha256sum` output. |

The binary path, version output, revision, build tags and digest are recorded as supplied. The acquisition/build chain has not been independently verified.

## SB-7 stable closure

| Sub-phase | Stable 1.14.11 result |
|---|---|
| SB-7.1 — Exact binary and provenance baseline | Complete; exact path, version, revision, build tags and digest recorded above. Acquisition/build method remains unspecified. |
| SB-7.2 — Outbound, transport and TLS differential | Maintainer-reported pass. |
| SB-7.3 — DNS native semantics | Maintainer-reported pass. |
| SB-7.4 — Route matcher native validation | Maintainer-reported pass. |
| SB-7.5 — RuleSet native parsing and file semantics | Maintainer-reported pass. |
| SB-7.6 — Route references and action constructors | Maintainer-reported pass. |
| SB-7.7 — Experimental/runtime construction boundaries | Maintainer-reported pass. |
| SB-7.8 — Final differential acceptance | Closed for stable 1.14.11; no unresolved stable-track differential was reported. |

This closure records maintainer-reported local execution. It does not claim that the tests were executed in this documentation session, and it does not claim runtime connectivity, remote reachability, listener startup, VPN operation, or host-network behavior.

## Deferred prerelease track

The pinned v1.15.0-beta.5 track remains deferred until the maintainer installs that exact prerelease and chooses to run it. Its native SB-7 fixtures, provenance and differential results remain unverified. Beta-only behavior already covered by Rust schema/profile tests and source audits must not be described as native-beta-verified.

## Project sequencing

Stable sing-box v1.14.11 native coverage is complete and no further SB-7 implementation subphase is required for the stable track. The deferred beta track is a separate follow-up and does not block proceeding to the next importer roadmap item. Keep the stable and prerelease evidence separate in future status updates.
