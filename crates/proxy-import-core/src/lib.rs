//! Explicit, compile-time-composed importer registry.
use proxy_import_api::{
    DetectionConfidence, ImportDocument, ImportError, ImportInput, ImportOptions, Importer,
};
use proxy_import_report::ImportWarning;

const MAX_REGISTRY_INPUT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default)]
pub struct ImporterRegistry {
    importers: Vec<Box<dyn Importer>>,
}
impl ImporterRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register<I: Importer + 'static>(&mut self, importer: I) {
        self.importers.push(Box::new(importer));
    }
    pub fn importers(&self) -> impl Iterator<Item = &dyn Importer> {
        self.importers.iter().map(Box::as_ref)
    }
    pub fn detect<'a>(
        &'a self,
        input: &ImportInput<'_>,
    ) -> Vec<(&'a dyn Importer, DetectionConfidence)> {
        if input.bytes.len() > MAX_REGISTRY_INPUT_BYTES {
            return Vec::new();
        }
        let decoded = decode_input(input);
        let normalized = decoded
            .as_ref()
            .map(|bytes| ImportInput {
                name: input.name,
                bytes,
            })
            .unwrap_or_else(|| ImportInput {
                name: input.name,
                bytes: input.bytes,
            });
        self.detect_normalized(&normalized)
    }

    fn detect_normalized<'a>(
        &'a self,
        input: &ImportInput<'_>,
    ) -> Vec<(&'a dyn Importer, DetectionConfidence)> {
        let mut found = self
            .importers()
            .filter_map(|importer| {
                let detection = importer.detect(input);
                (detection.confidence != DetectionConfidence::None)
                    .then_some((importer, detection.confidence))
            })
            .collect::<Vec<_>>();
        found.sort_by_key(|(_, confidence)| match confidence {
            DetectionConfidence::Certain => 0,
            DetectionConfidence::Probable => 1,
            DetectionConfidence::Possible => 2,
            DetectionConfidence::None => 3,
        });
        found
    }
    pub fn import(
        &self,
        input: &ImportInput<'_>,
        options: &ImportOptions,
    ) -> Result<ImportDocument, ImportError> {
        if input.bytes.len() > MAX_REGISTRY_INPUT_BYTES
            || options
                .max_input_bytes
                .is_some_and(|maximum| input.bytes.len() > maximum)
        {
            return Err(ImportError::ResourceLimitExceeded(
                "input exceeds configured size limit".into(),
            ));
        }

        // Decode subscriptions exactly once. Detection and import must inspect the same bytes;
        // otherwise nested Base64-looking profile text can be detected differently from what
        // the selected importer receives.
        let decoded = decode_input(input);
        let normalized = decoded
            .as_ref()
            .map(|bytes| ImportInput {
                name: input.name,
                bytes,
            })
            .unwrap_or_else(|| ImportInput {
                name: input.name,
                bytes: input.bytes,
            });

        let found = self.detect_normalized(&normalized);
        let Some((importer, confidence)) = found.first().copied() else {
            return Err(ImportError::UnrecognizedFormat);
        };
        // Never guess between equally ranked candidates. A single Possible candidate
        // may inspect its payload and return a precise malformed/password-required error.
        if found
            .get(1)
            .is_some_and(|(_, next_confidence)| next_confidence == &confidence)
        {
            return Err(ImportError::UnrecognizedFormat);
        }
        importer.import(&normalized, options)
    }
}

pub fn merge_warnings(
    target: &mut Vec<ImportWarning>,
    additional: impl IntoIterator<Item = ImportWarning>,
) {
    for warning in additional {
        if !target.contains(&warning) {
            target.push(warning);
        }
    }
}

#[cfg(feature = "base64-subscriptions")]
fn decode_input(input: &ImportInput<'_>) -> Option<Vec<u8>> {
    const MAX_DECODE_BYTES: usize = 32 * 1024 * 1024;
    if input.bytes.len() > MAX_DECODE_BYTES {
        return None;
    }
    use base64::Engine as _;
    let text = std::str::from_utf8(input.bytes).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.starts_with('#')
    {
        return None;
    }
    let compact = trimmed
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>();
    let decoded = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ]
    .into_iter()
    .find_map(|engine| engine.decode(&compact).ok())?;
    if decoded.len() > MAX_DECODE_BYTES {
        return None;
    }
    let decoded_text = std::str::from_utf8(&decoded)
        .ok()?
        .trim_start_matches('\u{feff}')
        .trim_start();
    let looks_like_json = (decoded_text.starts_with('{') || decoded_text.starts_with('['))
        && (decoded_text.contains("outbounds")
            || decoded_text.contains("servers")
            || decoded_text.contains("\"type\"")
            || decoded_text.contains("\"protocol\""));
    let looks_like_yaml = decoded_text
        .lines()
        .any(|line| line.trim_start().starts_with("proxies:"));
    let looks_like_links = decoded_text.lines().any(|line| line.trim().contains("://"));
    if looks_like_json || looks_like_yaml || looks_like_links {
        // Recognition already ignores a UTF-8 BOM; ensure the bytes handed to
        // downstream parsers are normalized the same way rather than retaining it.
        Some(
            decoded
                .strip_prefix(&[0xef, 0xbb, 0xbf])
                .unwrap_or(&decoded)
                .to_vec(),
        )
    } else {
        None
    }
}

#[cfg(not(feature = "base64-subscriptions"))]
fn decode_input(_input: &ImportInput<'_>) -> Option<Vec<u8>> {
    None
}

#[cfg(all(test, feature = "base64-subscriptions"))]
mod tests {
    use super::*;
    use base64::Engine as _;
    #[test]
    fn recognizes_base64_yaml_with_proxy_section_after_many_metadata_lines() {
        let mut yaml = (0..120)
            .map(|index| format!("metadata_{index}: value"))
            .collect::<Vec<_>>()
            .join("\n");
        yaml.push_str("\nproxies:\n  - type: vless\n    server: late.fixture.invalid\n");
        let encoded = base64::engine::general_purpose::STANDARD.encode(yaml);
        let input = ImportInput {
            name: Some("late-proxies.txt"),
            bytes: encoded.as_bytes(),
        };
        let decoded = decode_input(&input).unwrap();
        assert!(std::str::from_utf8(&decoded).unwrap().contains("proxies:"));
    }

    #[test]
    fn decodes_only_recognizable_text_subscriptions() {
        let yaml = "proxies:\n  - type: vless\n    server: example.invalid\n";
        let encoded = base64::engine::general_purpose::STANDARD.encode(yaml);
        let input = ImportInput {
            name: Some("sub.txt"),
            bytes: encoded.as_bytes(),
        };
        let decoded = decode_input(&input).unwrap();
        assert_eq!(std::str::from_utf8(&decoded).unwrap(), yaml);
        let bom_yaml = format!("\u{feff}{yaml}");
        let encoded_bom = base64::engine::general_purpose::STANDARD.encode(bom_yaml);
        let bom_input = ImportInput {
            name: Some("sub.txt"),
            bytes: encoded_bom.as_bytes(),
        };
        let normalized = decode_input(&bom_input).unwrap();
        assert_eq!(std::str::from_utf8(&normalized).unwrap(), yaml);
        let bad = base64::engine::general_purpose::STANDARD.encode("not a profile");
        let input = ImportInput {
            name: None,
            bytes: bad.as_bytes(),
        };
        assert!(decode_input(&input).is_none());
    }
}

#[cfg(test)]
mod registry_tests {
    use super::*;
    use proxy_import_api::{DetectionResult, ImporterMetadata};
    struct DummyImporter;
    impl Importer for DummyImporter {
        fn metadata(&self) -> ImporterMetadata {
            ImporterMetadata {
                id: "dummy".into(),
                display_name: "Dummy".into(),
                version: "test".into(),
                extensions: vec![],
                mime_types: vec![],
                formats: vec!["dummy".into()],
            }
        }
        fn detect(&self, _: &ImportInput<'_>) -> DetectionResult {
            DetectionResult::certain("dummy")
        }
        fn import(
            &self,
            _: &ImportInput<'_>,
            _: &ImportOptions,
        ) -> Result<ImportDocument, ImportError> {
            Ok(ImportDocument::default())
        }
    }
    struct PossibleImporter(&'static str);
    impl Importer for PossibleImporter {
        fn metadata(&self) -> ImporterMetadata {
            ImporterMetadata {
                id: self.0.into(),
                display_name: self.0.into(),
                version: "test".into(),
                extensions: vec!["locked".into()],
                mime_types: vec![],
                formats: vec![],
            }
        }
        fn detect(&self, _: &ImportInput<'_>) -> DetectionResult {
            DetectionResult::possible(self.0, "extension matches; payload needs validation")
        }
        fn import(
            &self,
            _: &ImportInput<'_>,
            _: &ImportOptions,
        ) -> Result<ImportDocument, ImportError> {
            Err(ImportError::PasswordRequired)
        }
    }
    #[test]
    fn registry_dispatches_a_single_possible_candidate_for_precise_validation() {
        let input = ImportInput {
            name: Some("profile.locked"),
            bytes: b"opaque",
        };
        let mut registry = ImporterRegistry::new();
        registry.register(PossibleImporter("locked"));
        assert!(matches!(
            registry.import(&input, &ImportOptions::default()),
            Err(ImportError::PasswordRequired)
        ));
    }
    #[test]
    fn registry_rejects_ambiguous_possible_candidates() {
        let input = ImportInput {
            name: Some("profile.locked"),
            bytes: b"opaque",
        };
        let mut registry = ImporterRegistry::new();
        registry.register(PossibleImporter("first"));
        registry.register(PossibleImporter("second"));
        assert!(matches!(
            registry.import(&input, &ImportOptions::default()),
            Err(ImportError::UnrecognizedFormat)
        ));
    }
    #[test]
    fn registry_detection_and_import_are_hard_bounded_even_if_options_override() {
        let oversized = vec![b'x'; MAX_REGISTRY_INPUT_BYTES + 1];
        let input = ImportInput {
            name: Some("large.txt"),
            bytes: &oversized,
        };
        let mut registry = ImporterRegistry::new();
        registry.register(DummyImporter);
        assert!(registry.detect(&input).is_empty());
        let options = ImportOptions {
            max_input_bytes: None,
            ..ImportOptions::default()
        };
        assert!(matches!(
            registry.import(&input, &options),
            Err(ImportError::ResourceLimitExceeded(_))
        ));
    }

    #[test]
    fn registry_requires_explicit_registration_and_dispatches_registered_importer() {
        let input = ImportInput {
            name: Some("anything.bin"),
            bytes: b"fixture",
        };
        let empty = ImporterRegistry::new();
        assert!(empty.import(&input, &ImportOptions::default()).is_err());
        let mut registry = ImporterRegistry::new();
        registry.register(DummyImporter);
        assert_eq!(registry.importers().count(), 1);
        assert!(registry.import(&input, &ImportOptions::default()).is_ok());
    }
}
