//! Load Surge modules as a separate rule prefix. The serialized document and
//! subscription contribution indices always describe just the base rules.

use crate::raw::RawConfig;
use anyhow::Result;
use meow_common::Rule;
use std::path::{Path, PathBuf};

#[cfg(feature = "surge-module-core")]
mod enabled;
#[cfg(feature = "surge-module-core")]
pub(crate) use enabled::{compile, deserialize_entries};
#[cfg(feature = "surge-module-core")]
pub use enabled::{mitm_certificate, prepare, Entry, Mitm, Refresh};
#[cfg(feature = "surge-module-core")]
mod scripts;
#[cfg(feature = "surge-module-core")]
pub use scripts::ScriptList;

#[cfg(all(
    feature = "surge-module",
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "ios")
))]
pub use meow_http::script::test_script;

type ScriptProxies =
    std::collections::HashMap<smol_str::SmolStr, std::sync::Arc<dyn meow_common::Proxy>>;

pub(crate) struct Compiled {
    pub rules: Vec<Box<dyn Rule>>,
    pub https: meow_common::conn::HttpsPolicy,
}

impl RawConfig {
    /// Map an effective routing index to a writable line in the same prepared
    /// profile. Module rules belong to their source, outside the YAML rules list.
    pub fn base_rule_index(&self, index: usize, effective_len: usize) -> Result<usize> {
        anyhow::ensure!(index < effective_len, "index out of range");
        #[cfg(feature = "surge-module-core")]
        let prefix = self
            .module
            .iter()
            .flatten()
            .map(Entry::rule_count)
            .sum::<usize>();
        #[cfg(not(feature = "surge-module-core"))]
        let prefix = 0;
        let base = index
            .checked_sub(prefix)
            .ok_or_else(|| anyhow::anyhow!("edit module rules in their source"))?;
        let rules = self.rules.as_deref().unwrap_or_default();
        if rules.len() == effective_len - prefix {
            return Ok(base);
        }

        // Blank lines and comments never reach the tunnel. If lenient parsing
        // skipped other lines too, the offset alone cannot identify the target.
        let mut visible = rules.iter().enumerate().filter(|(_, line)| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        });
        anyhow::ensure!(
            visible.clone().count() == effective_len - prefix,
            "cannot edit rules by index while the profile has skipped rules"
        );
        Ok(visible.nth(base).expect("validated visible rule count").0)
    }
}

/// Delay publishing new downloads until the containing config has passed
/// admission. Dropping a rejected candidate also discards its cache writes.
#[derive(Default)]
pub struct PendingCache(Vec<(PathBuf, Vec<u8>)>);

impl PendingCache {
    pub async fn commit(self) {
        for (path, bytes) in self.0 {
            crate::private_file::write_cache(&path, bytes).await;
        }
    }
}

#[cfg(not(feature = "surge-module-core"))]
pub type Entry = serde_json::Value;

#[cfg(not(feature = "surge-module-core"))]
pub(crate) fn deserialize_entries<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Entry>>, D::Error> {
    use serde::Deserialize;
    match Option::<Entry>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Entry::Array(entries)) => Ok(Some(entries)),
        Some(_) => Err(serde::de::Error::custom(
            "module requires the surge-module Cargo feature",
        )),
    }
}

#[cfg(not(feature = "surge-module-core"))]
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Mitm(serde_json::Value);

// Raw profiles can contain signing credentials even in a build that rejects MITM.
impl std::fmt::Debug for Mitm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mitm").finish_non_exhaustive()
    }
}

#[cfg(not(feature = "surge-module-core"))]
pub type ScriptList = serde_json::Value;

#[cfg(not(feature = "surge-module-core"))]
pub async fn prepare(raw: &mut RawConfig, _: Option<&Path>) -> Result<PendingCache> {
    check_disabled(raw)?;
    Ok(PendingCache::default())
}

#[cfg(not(feature = "surge-module-core"))]
fn check_disabled(raw: &RawConfig) -> Result<()> {
    anyhow::ensure!(
        raw.module.as_ref().is_none_or(Vec::is_empty)
            && raw
                .script
                .as_ref()
                .is_none_or(|s| s.as_array().is_some_and(Vec::is_empty))
            && raw.mitm.is_none(),
        "module, script and mitm require the surge-module Cargo feature"
    );
    Ok(())
}

#[cfg(not(feature = "surge-module-core"))]
pub(crate) fn compile(
    raw: &RawConfig,
    _: Option<&Path>,
    _: Option<&ScriptProxies>,
    _: impl Fn(&str) -> bool,
) -> Result<Compiled> {
    check_disabled(raw)?;
    Ok(Compiled {
        rules: Vec::new(),
        https: None,
    })
}
