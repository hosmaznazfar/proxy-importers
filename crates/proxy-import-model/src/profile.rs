//! Shared representation for configuration-level data that is not a standalone node.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};

/// A format-independent profile container. Known sections are normalized; namespaced
/// extension sections preserve source-specific settings without coupling consumers to a parser.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImportedProfile {
    pub name: Option<String>,
    pub format: String,
    pub format_version: Option<String>,
    pub sections: BTreeMap<String, ProfileSection>,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProfileSection {
    /// Structured settings, never interpreted as executable instructions.
    pub fields: BTreeMap<String, Value>,
}

/// Provenance for the file or stream from which an import document was produced.
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportSource {
    pub importer_id: String,
    pub format: String,
    pub format_version: Option<String>,
    pub display_name: Option<String>,
}

impl fmt::Debug for ImportedProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportedProfile")
            .field("name", &self.name.as_ref().map(|_| "[REDACTED]"))
            .field("format", &self.format)
            .field("format_version", &self.format_version)
            .field("sections", &self.sections.keys().collect::<Vec<_>>())
            .field("section_values", &"[REDACTED]")
            .finish()
    }
}
impl fmt::Debug for ProfileSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileSection")
            .field("field_names", &self.fields.keys().collect::<Vec<_>>())
            .field("values", &"[REDACTED]")
            .finish()
    }
}
impl fmt::Debug for ImportSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportSource")
            .field("importer_id", &self.importer_id)
            .field("format", &self.format)
            .field("format_version", &self.format_version)
            .field(
                "display_name",
                &self.display_name.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_debug_does_not_reveal_source_values_or_display_name() {
        let mut profile = ImportedProfile {
            name: Some("private-profile-name".into()),
            format: "fixture".into(),
            format_version: None,
            sections: BTreeMap::new(),
        };
        profile.sections.insert(
            "proxy".into(),
            ProfileSection {
                fields: BTreeMap::from([(
                    "password".into(),
                    Value::String("private-password".into()),
                )]),
            },
        );
        let debug = format!("{profile:?}");
        assert!(!debug.contains("private-profile-name"));
        assert!(!debug.contains("private-password"));
    }
}
