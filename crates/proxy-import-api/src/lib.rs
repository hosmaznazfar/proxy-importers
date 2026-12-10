//! Stable public contracts implemented by independent importer crates.
use proxy_import_model::{ImportSource, ImportedProfile, ProxyNode, SecretString};
use proxy_import_report::ImportReport;
use std::{collections::BTreeMap, fmt};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetectionConfidence {
    None,
    Possible,
    Probable,
    Certain,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectionResult {
    pub confidence: DetectionConfidence,
    pub format: Option<String>,
    pub reason: Option<String>,
}
impl DetectionResult {
    pub fn possible(format: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            confidence: DetectionConfidence::Possible,
            format: Some(format.into()),
            reason: Some(reason.into()),
        }
    }
    pub fn probable(format: impl Into<String>) -> Self {
        Self {
            confidence: DetectionConfidence::Probable,
            format: Some(format.into()),
            reason: None,
        }
    }
    pub fn none() -> Self {
        Self {
            confidence: DetectionConfidence::None,
            format: None,
            reason: None,
        }
    }
    pub fn certain(format: impl Into<String>) -> Self {
        Self {
            confidence: DetectionConfidence::Certain,
            format: Some(format.into()),
            reason: None,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImporterMetadata {
    pub id: String,
    pub display_name: String,
    pub version: String,
    pub extensions: Vec<String>,
    pub mime_types: Vec<String>,
    pub formats: Vec<String>,
}
#[derive(Clone)]
pub struct ImportOptions {
    pub password: Option<SecretString>,
    pub max_input_bytes: Option<usize>,
    pub values: BTreeMap<String, String>,
}
impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            password: None,
            max_input_bytes: Some(32 * 1024 * 1024),
            values: BTreeMap::new(),
        }
    }
}
#[derive(Clone)]
pub struct ImportInput<'a> {
    pub name: Option<&'a str>,
    pub bytes: &'a [u8],
}
impl ImportInput<'_> {
    pub fn text(&self) -> Result<&str, ImportError> {
        std::str::from_utf8(self.bytes).map_err(|_| ImportError::InvalidEncoding)
    }
    pub fn extension(&self) -> Option<&str> {
        self.name.and_then(|n| n.rsplit_once('.').map(|(_, e)| e))
    }
}
#[derive(Clone, Debug, Default)]
pub struct ImportDocument {
    pub source: Option<ImportSource>,
    pub nodes: Vec<ProxyNode>,
    pub profile: Option<ImportedProfile>,
    pub report: ImportReport,
}
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum ImportError {
    #[error("input is not valid UTF-8")]
    InvalidEncoding,
    #[error("{0}")]
    ResourceLimitExceeded(String),
    #[error("input format is not recognized by this importer")]
    UnrecognizedFormat,
    #[error("input is malformed or invalid: {0}")]
    InvalidInput(String),
    #[error("the profile is encrypted or password protected")]
    PasswordRequired,
    #[error("the supplied password could not unlock the profile")]
    InvalidPassword,
    #[error("the format contains unsupported required settings")]
    UnsupportedRequiredSettings,
}

pub trait Importer: Send + Sync {
    fn metadata(&self) -> ImporterMetadata;
    fn detect(&self, input: &ImportInput<'_>) -> DetectionResult;
    fn import(
        &self,
        input: &ImportInput<'_>,
        options: &ImportOptions,
    ) -> Result<ImportDocument, ImportError>;
}

impl fmt::Debug for ImportOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportOptions")
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("max_input_bytes", &self.max_input_bytes)
            .field("values", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_options_are_bounded_and_debug_redacts_credentials() {
        let options = ImportOptions {
            password: Some(SecretString::new("private-password")),
            values: BTreeMap::from([("token".into(), "private-token".into())]),
            ..ImportOptions::default()
        };
        assert_eq!(options.max_input_bytes, Some(32 * 1024 * 1024));
        let debug = format!("{options:?}");
        assert!(!debug.contains("private-password"));
        assert!(!debug.contains("private-token"));
    }
}

impl fmt::Debug for ImportInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ImportInput")
            .field("name", &self.name.map(|_| "[REDACTED]"))
            .field(
                "bytes",
                &format_args!("[REDACTED; {} bytes]", self.bytes.len()),
            )
            .finish()
    }
}

#[cfg(test)]
mod input_debug_tests {
    use super::*;
    #[test]
    fn input_debug_never_reveals_raw_profile_or_filename() {
        let input = ImportInput {
            name: Some("private-user-profile.npvs"),
            bytes: b"private-profile-secret",
        };
        let debug = format!("{input:?}");
        assert!(!debug.contains("private-user-profile"));
        assert!(!debug.contains("private-profile-secret"));
        assert!(debug.contains("22 bytes"));
    }
}
