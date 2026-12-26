use super::{Entry, RawConfig};
use meow_module::{parse_scripts, Script};
use serde::{de::Error, Deserialize, Deserializer, Serialize};
use std::sync::Arc;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
enum Source {
    Lines(Vec<String>),
    Section(String),
}

/// Keep the original profile for persistence, including platform checks.
/// Parsed declarations are shared across profile snapshots.
#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct ScriptList {
    source: Arc<Source>,
    #[serde(skip)]
    declarations: Arc<[Script]>,
}

impl<'de> Deserialize<'de> for ScriptList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let source = Source::deserialize(deserializer)?;
        let os = std::env::consts::OS;
        let declarations = match &source {
            Source::Lines(lines) => parse_scripts(lines.iter().map(String::as_str), os),
            Source::Section(text) => parse_scripts(text.lines(), os),
        }
        .map_err(|err| D::Error::custom(format!("{err:#}")))?;
        Ok(Self {
            source: Arc::new(source),
            declarations: declarations.into(),
        })
    }
}

impl PartialEq for ScriptList {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl std::fmt::Debug for ScriptList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptList")
            .field("count", &self.declarations.len())
            .finish_non_exhaustive()
    }
}

impl ScriptList {
    pub fn as_slice(&self) -> &[Script] {
        &self.declarations
    }
}

impl RawConfig {
    /// Enabled modules in profile order followed by standalone declarations.
    /// A module contributes its scripts after preparation.
    pub fn scripts(&self) -> impl Iterator<Item = &Script> {
        self.module
            .iter()
            .flatten()
            .flat_map(Entry::scripts)
            .chain(self.script.iter().flat_map(ScriptList::as_slice))
    }
}
