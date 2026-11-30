//! Explicit, compile-time-composed importer registry.
use proxy_import_api::{
    DetectionConfidence, ImportDocument, ImportError, ImportInput, ImportOptions, Importer,
};
use proxy_import_report::ImportWarning;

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
        let decoded = decode_input(input);
        let input = decoded
            .as_ref()
            .map(|bytes| ImportInput {
                name: input.name,
                bytes,
            })
            .unwrap_or_else(|| ImportInput {
                name: input.name,
                bytes: input.bytes,
            });
        let mut found = self
            .importers()
            .filter_map(|i| {
                let d = i.detect(&input);
                (d.confidence != DetectionConfidence::None).then_some((i, d.confidence))
            })
            .collect::<Vec<_>>();
        found.sort_by_key(|(_, c)| match c {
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
        let decoded = decode_input(input);
        let input = decoded
            .as_ref()
            .map(|bytes| ImportInput {
                name: input.name,
                bytes,
            })
            .unwrap_or_else(|| ImportInput {
                name: input.name,
                bytes: input.bytes,
            });
        let mut found = self.detect(&input);
        let Some((importer, confidence)) = found.drain(..).next() else {
            return Err(ImportError::UnrecognizedFormat);
        };
        if confidence == DetectionConfidence::Possible {
            return Err(ImportError::UnrecognizedFormat);
        }
        importer.import(&input, options)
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
        .take(80)
        .any(|line| line.trim_start().starts_with("proxies:"));
    let looks_like_links = decoded_text.lines().any(|line| line.trim().contains("://"));
    (looks_like_json || looks_like_yaml || looks_like_links).then_some(decoded)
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
    fn decodes_only_recognizable_text_subscriptions() {
        let yaml = "proxies:\n  - type: vless\n    server: example.invalid\n";
        let encoded = base64::engine::general_purpose::STANDARD.encode(yaml);
        let input = ImportInput {
            name: Some("sub.txt"),
            bytes: encoded.as_bytes(),
        };
        let decoded = decode_input(&input).unwrap();
        assert_eq!(std::str::from_utf8(&decoded).unwrap(), yaml);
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
