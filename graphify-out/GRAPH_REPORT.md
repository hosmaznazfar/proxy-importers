# Graph Report - proxy-importers  (2026-12-22)

## Corpus Check
- 63 files · ~244,882 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 18 file(s) not represented in the graph (top: (none) 17, .npvt 1)

## Summary
- 1474 nodes · 3832 edges · 56 communities (53 shown, 3 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 326 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `b0ae7554`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- sing_box.rs
- proxy.rs
- proxy-import-mihomo/src/lib.rs
- proxy-import-share-link/src/lib.rs
- slots.rs
- proxy-import-mobile-decryptors/src/ehi.rs
- ImportError
- Importer
- proxy-import-report/src/lib.rs
- napsternetv.rs
- uri.rs
- proxy-import-wireguard/src/lib.rs
- proxy-import-mobile-cleartext/src/lib.rs
- hc_legacy_manual.rs
- proxy-import-openvpn/src/lib.rs
- Protocol
- proxy-import-structured/src/lib.rs
- ImportDocument
- .import
- engine_as
- EhiError
- modern/crypto.rs
- npvt_legacy.rs
- parse_profile_detailed
- Value
- ParseError
- parse_profile
- decrypt_outer_candidate
- HcError
- TransportKind
- ProxyNode
- proxy-import-mobile-cleartext/src/hc.rs
- proxy-import/src/lib.rs
- shadowsocksr.rs
- proxy-import-mobile-cleartext/src/ha_tunnel.rs
- proxy-import
- proxy-import-mobile-decryptors/src/hc.rs
- modern.rs
- proxy-import-api/src/lib.rs
- ProfileError
- view.rs
- limits.rs
- decode
- parse_file_payload
- Scheme
- project.yml
- ParsedProfile
- skip_reason
- DetectionResult
- vmess.rs
- ImportInput
- WarningCategory
- npvt_cipher.rs
- OptionEntry
- WarningSource

## God Nodes (most connected - your core abstractions)
1. `parse_profile_detailed()` - 95 edges
2. `ImportError` - 65 edges
3. `ProxyNode` - 63 edges
4. `ImportInput` - 62 edges
5. `has_only_keys()` - 57 edges
6. `optional_string()` - 51 edges
7. `parse_profile_detailed()` - 50 edges
8. `OptionEntry` - 45 edges
9. `parse()` - 45 edges
10. `ParseError` - 43 edges

## Surprising Connections (you probably didn't know these)
- `parse_profile_detailed()` --calls--> `parse_proxy()`  [INFERRED]
  crates/proxy-import-mihomo/src/lib.rs → crates/proxy-import-mihomo/src/proxy.rs
- `parse_profile_detailed()` --calls--> `expand_yaml_merges()`  [INFERRED]
  crates/proxy-import-mihomo/src/lib.rs → crates/proxy-import-mihomo/src/yaml.rs
- `report_nodes()` --calls--> `analyze_node_security()`  [INFERRED]
  crates/proxy-import-mihomo/src/lib.rs → crates/proxy-import-report/src/lib.rs
- `normalized_options()` --calls--> `values_conflict()`  [INFERRED]
  crates/proxy-import-mihomo/src/proxy.rs → crates/proxy-import-mihomo/src/yaml.rs
- `valid_singbox_openconnect_tls()` --calls--> `has_material()`  [INFERRED]
  crates/proxy-import-structured/src/sing_box.rs → crates/proxy-import-mobile-cleartext/src/hc.rs

## Import Cycles
- 1-file cycle: `crates/proxy-import-mobile-cleartext/src/npvt_legacy.rs -> crates/proxy-import-mobile-cleartext/src/npvt_legacy.rs`
- 1-file cycle: `crates/proxy-import-model/src/protocol.rs -> crates/proxy-import-model/src/protocol.rs`
- 1-file cycle: `crates/proxy-import-mobile-cleartext/src/npvt_cipher.rs -> crates/proxy-import-mobile-cleartext/src/npvt_cipher.rs`
- 1-file cycle: `crates/proxy-import-mobile-decryptors/src/ehi.rs -> crates/proxy-import-mobile-decryptors/src/ehi.rs`
- 1-file cycle: `crates/proxy-import-mobile-decryptors/src/hc.rs -> crates/proxy-import-mobile-decryptors/src/hc.rs`
- 1-file cycle: `crates/proxy-import-mobile-decryptors/src/hc/modern.rs -> crates/proxy-import-mobile-decryptors/src/hc/modern.rs`
- 2-file cycle: `crates/proxy-import-mobile-decryptors/src/hc/modern.rs -> crates/proxy-import-mobile-decryptors/src/hc/modern/crypto.rs -> crates/proxy-import-mobile-decryptors/src/hc/modern.rs`
- 2-file cycle: `crates/proxy-import-model/src/lib.rs -> crates/proxy-import-model/src/node.rs -> crates/proxy-import-model/src/lib.rs`
- 2-file cycle: `crates/proxy-import-model/src/lib.rs -> crates/proxy-import-model/src/profile.rs -> crates/proxy-import-model/src/lib.rs`
- 2-file cycle: `crates/proxy-import-model/src/lib.rs -> crates/proxy-import-model/src/transport.rs -> crates/proxy-import-model/src/lib.rs`

## Communities (56 total, 3 thin omitted)

### Community 0 - "sing_box.rs"
Cohesion: 0.06
Nodes (133): credentials_valid(), entries(), has_only_keys(), node(), optional_bool(), optional_number(), optional_string(), optional_string_or_array() (+125 more)

### Community 1 - "proxy.rs"
Cohesion: 0.08
Nodes (91): has_only_keys(), push_option(), push_string_option(), decode_form_component(), effective_tls_string(), effective_tls_value(), encode_form_component(), hysteria_speed_bps() (+83 more)

### Community 2 - "proxy-import-mihomo/src/lib.rs"
Cohesion: 0.04
Nodes (86): accepts_native_mihomo_boolean_tls_shape_and_skips_nested_tls_mapping(), hysteria2_validates_and_preserves_advanced_client_options(), hysteria_v1_auth_matches_standard_base64_decoder(), hysteria_v1_obfs_protocol_overrides_protocol_and_is_preserved(), hysteria_v1_preserves_explicit_empty_alpn_list(), hysteria_v1_requires_both_effective_speed_strings(), hysteria_v1_validates_and_preserves_protocol_and_quic_options(), hysteria_v1_zero_hop_interval_uses_upstream_default() (+78 more)

### Community 3 - "proxy-import-share-link/src/lib.rs"
Cohesion: 0.08
Nodes (42): accepts_additional_client_url_schemes_with_generic_preservation_and_warnings(), accepts_http_proxy_urls_with_implicit_standard_ports(), accepts_url_safe_unpadded_base64_subscription_payloads(), base64_subscription_can_mix_standard_and_v2rayn_internal_links(), decode_base64_subscription(), detection_finds_valid_links_after_more_than_one_hundred_lines(), detection_scans_past_malformed_lines_and_keeps_partial_import_diagnostics(), detects_and_imports_base64_subscription_payloads() (+34 more)

### Community 4 - "slots.rs"
Cohesion: 0.08
Nodes (29): AUTH_TAG_BYTES, CHACHA_BLOCK_BYTES, CHACHA_KEYS, decode_text(), decrypt_bytes(), derive_dynamic_nonce(), open_envelope(), OUTER_XOR_KEY (+21 more)

### Community 5 - "proxy-import-mobile-decryptors/src/ehi.rs"
Cohesion: 0.04
Nodes (40): AES_BLOCK_BYTES, AES_KEY, CUSTOM_ALPHABET, CUSTOM_BASE64, DATA, DEFAULT_SALT, DEFAULT_TIMESTAMP, EHI_BASE64_ALPHABET_TEXT (+32 more)

### Community 6 - "ImportError"
Cohesion: 0.08
Nodes (44): ImportError, InvalidEncoding, InvalidInput, InvalidPassword, PasswordRequired, ResourceLimitExceeded, UnrecognizedFormat, UnsupportedRequiredSettings (+36 more)

### Community 7 - "Importer"
Cohesion: 0.15
Nodes (17): DetectionConfidence, Certain, None, Possible, Probable, Importer, decode_input(), decodes_only_recognizable_text_subscriptions() (+9 more)

### Community 8 - "proxy-import-report/src/lib.rs"
Cohesion: 0.15
Nodes (23): analyze_node_security(), collect_keys(), ImportLocation, ImportReport, ImportWarning, is_credential_key(), is_identity_key(), is_private_endpoint() (+15 more)

### Community 9 - "napsternetv.rs"
Cohesion: 0.12
Nodes (41): boolean(), bounds_profile_count_and_nesting(), decode_tree(), field(), fixture(), fragment(), host(), ignores_boolean_persist_json_metadata_without_losing_profile() (+33 more)

### Community 10 - "uri.rs"
Cohesion: 0.09
Nodes (40): accepts_client_scheme_aliases_without_losing_protocol_identity(), accepts_ipv6_endpoints_and_percent_encoded_credentials(), accepts_percent_encoded_colon_in_single_component_auth(), applies_hysteria2_default_port_and_preserves_explicit_port(), applies_hysteria_v1_udp_default_and_legacy_bandwidth_aliases(), applies_juicity_defaults_and_peer_alias(), applies_naive_uri_spec_default_port_for_https_and_quic(), applies_vless_defaults_and_transport_aliases() (+32 more)

### Community 11 - "proxy-import-wireguard/src/lib.rs"
Cohesion: 0.10
Nodes (41): AW, awg(), awg_detection_is_scoped_to_interface_section(), awg_generation(), AWG_KEYS, awg_preserved(), awg_rejected_by_standard(), detect_awg() (+33 more)

### Community 12 - "proxy-import-mobile-cleartext/src/lib.rs"
Cohesion: 0.11
Nodes (17): build_mobile_document(), cleartext_uri_import_is_supported_for_every_advertised_mobile_extension(), collect(), deduplicates_repeated_links_in_generic_mobile_subscriptions(), EXT, extract(), find_links(), imports_cleartext_link_payload_with_mobile_extension() (+9 more)

### Community 13 - "hc_legacy_manual.rs"
Cohesion: 0.08
Nodes (26): decode_ciphertext(), decrypt_hat_file(), decrypts_generated_hat_aes_ecb_json_with_user_passphrase(), encrypt_fixture(), HaTunnelError, InvalidCiphertext, ResourceLimit, WrongPasswordOrInvalidJson (+18 more)

### Community 14 - "proxy-import-openvpn/src/lib.rs"
Cohesion: 0.09
Nodes (41): accepts_repeated_identical_inline_blocks_but_rejects_conflicts(), archives_safe_profile_fields_and_reports_lossy_settings_without_values(), bounds_inline_auth_user_pass_credentials_and_rejects_controls(), bounds_inline_certificate_and_key_material_blocks(), connection_blocks_keep_remote_and_defaults_scoped_in_file_order(), connection_blocks_keep_transport_and_port_settings_isolated(), converts_openvpn_data_ciphers_to_the_mihomo_list_shape(), global_remote_is_not_inherited_by_connection_blocks() (+33 more)

### Community 15 - "Protocol"
Cohesion: 0.06
Nodes (30): Protocol, AnyTls, Chain, Dnstt, Http, Hysteria, Hysteria2, Juicity (+22 more)

### Community 16 - "proxy-import-structured/src/lib.rs"
Cohesion: 0.13
Nodes (28): accepts_single_outbound_and_outbound_arrays(), imports_sip008_shadowsocks_json_profiles(), invalid(), MAX_JSON_INPUT_BYTES, MAX_OUTBOUND_ENTRIES, parse_profile(), singbox_fixture(), singbox_hysteria2_gecko_obfs_packet_sizes_are_preserved() (+20 more)

### Community 17 - "ImportDocument"
Cohesion: 0.19
Nodes (5): ImportDocument, ImportOptions, DummyImporter, skips_proxy_types_rejected_by_the_installed_mihomo_core(), imp()

### Community 18 - ".import"
Cohesion: 0.08
Nodes (23): report_nodes(), singbox_acme_and_tailscale_certificate_providers_are_validated_and_archived(), singbox_cloudflare_origin_ca_provider_schema_is_validated_and_archived(), singbox_dns_only_profiles_are_archived_without_activation(), singbox_dns_root_and_transport_registry_are_validated(), singbox_endpoint_only_profiles_are_archived_without_flattening(), singbox_experimental_only_profiles_are_archived_without_activation(), singbox_experimental_options_are_validated_and_archived() (+15 more)

### Community 19 - "engine_as"
Cohesion: 0.27
Nodes (8): decode_base64(), decode_component(), MAX_BINDINGS, parse(), parse_port(), parse_port_binding(), parse_query(), single_value()

### Community 20 - "EhiError"
Cohesion: 0.09
Nodes (22): EhiError, AuthenticatedDecryption, InvalidConfiguration, InvalidFile, InvalidLockedPayload, KeyDerivation, KeyDerivationLimit, LockedProfileUnsupported (+14 more)

### Community 21 - "modern/crypto.rs"
Cohesion: 0.13
Nodes (14): CERTIFICATE_DIGEST, derive_n19_key(), derive_native_key(), derive_v5_key(), derive_v5_part_key(), finish_hmac_state(), hkdf_sha256_expand_one(), hmac() (+6 more)

### Community 22 - "npvt_legacy.rs"
Cohesion: 0.14
Nodes (15): collects_nodes_from_all_independent_decoded_fields_without_duplicates(), extract_nodes(), import(), recognizes(), recognizes_only_length_framed_ehi_files(), rejects_non_ehi_payloads_without_treating_the_extension_as_proof(), decrypt_text(), has_lock_material() (+7 more)

### Community 23 - "parse_profile_detailed"
Cohesion: 0.09
Nodes (22): parse_profile_detailed(), ParsedProfile, rejects_json_documents_over_input_limit(), rejects_json_profiles_with_too_many_outbound_entries(), reports_unsupported_and_malformed_outbounds_without_source_values(), singbox_non_outbound_root_sections_require_documented_container_types(), singbox_outbounds_require_valid_root_entry_shapes(), sip008_bytes_remaining_requires_bytes_used_and_ids_are_case_insensitive() (+14 more)

### Community 24 - "Value"
Cohesion: 0.21
Nodes (18): accepts_empty_default_lock_fields_but_rejects_locked_mode_error(), append_optional_key_material(), append_timestamp_key_material(), clean_configuration(), decode_custom_base64(), decode_embedded_json(), decode_field(), decrypt_ehi_file() (+10 more)

### Community 25 - "ParseError"
Cohesion: 0.12
Nodes (25): ParseError, InvalidCredentials, InvalidPort, InvalidVmessPayload, MalformedUrl, MissingServerOrPort, UnsupportedProfileType, UnsupportedScheme (+17 more)

### Community 26 - "parse_profile"
Cohesion: 0.11
Nodes (19): accepts_mihomo_numeric_string_and_integral_float_ports(), fixture_nested_options(), honors_mihomo_merge_sequence_precedence_and_explicit_overrides(), imports_mieru_trusttunnel_and_masque_without_losing_native_fields(), imports_name_to_proxy_mapping_and_preserves_explicit_names(), mihomo_shadowquic_transport_and_congestion_options_are_typed(), mihomo_yaml_flow_style_and_quoted_scalars_are_handled_consistently(), parse_profile() (+11 more)

### Community 27 - "decrypt_outer_candidate"
Cohesion: 0.12
Nodes (17): ContainerMode, Locked, Unlocked, decode_base64(), decode_base64_array(), decode_message(), decrypt_aes_cbc(), decrypt_outer_candidate() (+9 more)

### Community 28 - "HcError"
Cohesion: 0.12
Nodes (16): HcError, EmptyInput, EmptySlotStream, InvalidByteMapping, InvalidModernLayout, InvalidOuterHex, InvalidOuterJson, InvalidOuterLayout (+8 more)

### Community 29 - "TransportKind"
Cohesion: 0.16
Nodes (10): debug_does_not_reveal_headers_or_transport_values(), Transport, TransportKind, Grpc, Http2, HttpUpgrade, Tcp, Unknown (+2 more)

### Community 30 - "ProxyNode"
Cohesion: 0.15
Nodes (11): report_nodes(), add_part(), debug_output_does_not_reveal_url_or_options(), fingerprint_changes_when_secret_changes(), fingerprint_ignores_display_name(), fingerprint_ignores_query_option_order_but_keeps_duplicates(), fingerprint_includes_repeated_options(), node_with_name() (+3 more)

### Community 31 - "proxy-import-mobile-cleartext/src/hc.rs"
Cohesion: 0.35
Nodes (12): encrypted_hc_requires_a_valid_container(), has_material(), import(), import_legacy_manual(), legacy_crypto_warning(), manual_key_legacy_hc_requests_password_before_decryption(), maps_only_explicitly_enabled_ssh_profiles(), parse_legacy_ssh_node() (+4 more)

### Community 32 - "proxy-import/src/lib.rs"
Cohesion: 0.32
Nodes (3): default_registry(), opaque_mobile_extension_is_not_misclassified_as_encrypted_without_a_format_marker(), registry_contains_only_enabled_families()

### Community 33 - "shadowsocksr.rs"
Cohesion: 0.24
Nodes (8): accepts_case_insensitive_ssr_scheme(), applies_ssr_defaults_for_empty_protocol_and_obfs(), decode_base64(), decodes_ssr_over_tls_fields_once_and_preserves_extension_values(), does_not_double_percent_decode_ssr_query_fallback_values(), parse(), parses_ssr_uri_with_encoded_password_and_parameters(), preserves_standard_base64_password_with_trailing_slash()

### Community 34 - "proxy-import-mobile-cleartext/src/ha_tunnel.rs"
Cohesion: 0.35
Nodes (9): active(), extract_nodes(), find_xray_configs(), has_active_lock(), import(), imports_all_embedded_configs_and_deduplicates_repeated_links(), locates_all_embedded_xray_configurations_without_guessing_other_modes(), rejects_active_lock_and_device_metadata() (+1 more)

### Community 35 - "proxy-import"
Cohesion: 0.55
Nodes (12): proxy-import, proxy-import-api, proxy-import-core, proxy-import-mihomo, proxy-import-mobile-cleartext, proxy-import-mobile-decryptors, proxy-import-model, proxy-import-openvpn (+4 more)

### Community 36 - "proxy-import-mobile-decryptors/src/hc.rs"
Cohesion: 0.40
Nodes (9): accepts_disabled_legacy_slot_restrictions(), accepts_empty_or_disabled_protection_metadata(), decode_outer_json(), decrypt_hc_file(), has_active_legacy_slot_locks(), has_active_protections(), looks_like_hc_file(), rejects_active_hwid_expiry_and_provider_restrictions() (+1 more)

### Community 37 - "modern.rs"
Cohesion: 0.22
Nodes (9): derive_key(), open(), enforces_the_profile_count_boundary_before_section_decoding(), NONCE_BYTES, open_envelope(), PACKAGE, RUNTIME_HEADER, TAG_BYTES (+1 more)

### Community 38 - "proxy-import-api/src/lib.rs"
Cohesion: 0.18
Nodes (4): default_options_are_bounded_and_debug_redacts_credentials(), ImportedProfile, ImportSource, ProfileSection

### Community 39 - "ProfileError"
Cohesion: 0.22
Nodes (10): parse_outbound(), parse_sip008_server(), ProfileError, InvalidJson, InvalidProfileSection, MissingOutbounds, ResourceLimitExceeded, skip_reason() (+2 more)

### Community 40 - "view.rs"
Cohesion: 0.67
Nodes (3): named_view(), profile(), SCHEMA

### Community 41 - "limits.rs"
Cohesion: 0.28
Nodes (6): MAX_EXPANDED_YAML_NODES, MAX_PROXY_ENTRIES, MAX_YAML_DEPTH, MAX_YAML_INPUT_BYTES, expand_yaml_merges(), values_conflict()

### Community 42 - "decode"
Cohesion: 0.44
Nodes (5): decode(), section_aad(), Session, string(), unhex()

### Community 44 - "parse_file_payload"
Cohesion: 0.53
Nodes (6): looks_like_ehi_file(), parse_file_payload(), read_be_u16(), read_be_u32(), skip_utf(), take_bytes()

### Community 45 - "Scheme"
Cohesion: 0.33
Nodes (4): Scheme, N11, N15, N19

### Community 46 - "project.yml"
Cohesion: 0.08
Nodes (25): activation_command, activation_command_timeout, added_modes, agent_interface, default_modes, encoding, excluded_apis, excluded_tools (+17 more)

### Community 49 - "DetectionResult"
Cohesion: 0.10
Nodes (7): DetectionResult, ImporterMetadata, MihomoImporter, OpenVpnImporter, StructuredJsonImporter, AmneziaWgImporter, WireGuardImporter

### Community 50 - "vmess.rs"
Cohesion: 0.22
Nodes (15): decode_base64(), does_not_recover_corrupt_vmess_when_required_endpoint_fields_are_missing(), parse(), parse_standard_vmess(), parse_with_warnings(), parses_standard_vmess_uri_and_normalizes_encryption(), parses_vmess_json_payload(), preserves_structured_vmess_options() (+7 more)

### Community 51 - "ImportInput"
Cohesion: 0.33
Nodes (11): ImportInput, recognizes(), extension(), extract_with_password(), json_profile(), pending_encrypted_format_reason(), text_profile(), encrypted_generation() (+3 more)

### Community 52 - "WarningCategory"
Cohesion: 0.15
Nodes (13): WarningCategory, CredentialExposure, EncryptedProfile, IdentityExposure, InsecureTls, InvalidSettings, LossyConversion, MissingTransportSecurity (+5 more)

### Community 53 - "npvt_cipher.rs"
Cohesion: 0.24
Nodes (11): decodes_reference_base64_and_hex_chunk_encodings(), decrypt_chunk(), MBL, rejects_chunks_without_a_complete_nonce(), SHIFT, short_hex_alphabet_tokens_are_treated_as_base64_like_the_reference(), strips_internal_whitespace_before_hex_or_base64_detection(), TBOXESLAST (+3 more)

### Community 54 - "OptionEntry"
Cohesion: 0.22
Nodes (6): OptionEntry, parse_uri_query(), decode_component(), parse_query_entries(), parse_vmess_query(), map()

### Community 55 - "WarningSource"
Cohesion: 0.33
Nodes (6): WarningSource, Conversion, CoreCompatibility, Format, Importer, Security

## Knowledge Gaps
- **116 isolated node(s):** `None`, `Possible`, `Probable`, `Certain`, `InvalidEncoding` (+111 more)
  These have ≤1 connection - possible missing edges. (Counts symbols only; 328 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `ProxyNode` connect `ProxyNode` to `sing_box.rs`, `proxy.rs`, `proxy-import-mihomo/src/lib.rs`, `proxy-import-share-link/src/lib.rs`, `proxy-import-report/src/lib.rs`, `napsternetv.rs`, `uri.rs`, `proxy-import-wireguard/src/lib.rs`, `proxy-import-openvpn/src/lib.rs`, `Protocol`, `proxy-import-structured/src/lib.rs`, `ImportDocument`, `.import`, `engine_as`, `parse_profile_detailed`, `ParseError`, `parse_profile`, `proxy-import-mobile-cleartext/src/hc.rs`, `shadowsocksr.rs`, `proxy-import-api/src/lib.rs`, `ProfileError`, `ParsedProfile`, `vmess.rs`, `OptionEntry`?**
  _High betweenness centrality (0.128) - this node is a cross-community bridge._
- **Are the 6 inferred relationships involving `parse_profile_detailed()` (e.g. with `parse_proxy()` and `expand_yaml_merges()`) actually correct?**
  _`parse_profile_detailed()` has 6 INFERRED edges - model-reasoned connections that need verification._
- **What connects `None`, `Possible`, `Probable` to the rest of the system?**
  _116 weakly-connected nodes found - possible missing edges._
- **Should `sing_box.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.05811090318132572 - nodes in this community are weakly interconnected._
- **Why does `Protocol` connect `Protocol` to `sing_box.rs`, `proxy.rs`, `proxy-import-mihomo/src/lib.rs`, `proxy-import-share-link/src/lib.rs`, `proxy-import-report/src/lib.rs`, `napsternetv.rs`, `uri.rs`, `proxy-import-wireguard/src/lib.rs`, `proxy-import-openvpn/src/lib.rs`, `proxy-import-structured/src/lib.rs`, `engine_as`, `ParseError`, `ProxyNode`, `proxy-import-mobile-cleartext/src/hc.rs`, `shadowsocksr.rs`, `proxy-import-api/src/lib.rs`, `protocol.rs`, `vmess.rs`?**
  _High betweenness centrality (0.106) - this node is a cross-community bridge._
- **Should `proxy.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.07538659793814433 - nodes in this community are weakly interconnected._
- **Why does `ImportError` connect `ImportError` to `proxy-import-mihomo/src/lib.rs`, `proxy-import-share-link/src/lib.rs`, `Importer`, `napsternetv.rs`, `proxy-import-wireguard/src/lib.rs`, `proxy-import-mobile-cleartext/src/lib.rs`, `proxy-import-openvpn/src/lib.rs`, `proxy-import-structured/src/lib.rs`, `ImportDocument`, `.import`, `npvt_legacy.rs`, `proxy-import-mobile-cleartext/src/hc.rs`, `proxy-import-mobile-cleartext/src/ha_tunnel.rs`, `proxy-import-api/src/lib.rs`, `ImportInput`?**
  _High betweenness centrality (0.096) - this node is a cross-community bridge._