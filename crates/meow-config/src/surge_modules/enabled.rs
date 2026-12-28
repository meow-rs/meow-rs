use super::{Compiled, Path, PathBuf, PendingCache, RawConfig, Result};
use crate::{internal_http, is_offline_validate, rule_parser, safe_path, sha256_bytes};
use anyhow::{anyhow, ensure, Context};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use meow_module::{HttpsLine, RuleLine, Script, MAX_BYTES};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::warn;
use zeroize::Zeroizing;

#[cfg(all(
    feature = "surge-module",
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "ios")
))]
mod javascript;

mod certificate;
pub use certificate::mitm_certificate;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Mitm {
    ca_p12: Arc<Zeroizing<String>>,
    ca_passphrase: Arc<Zeroizing<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upstream_ca_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hostname: Vec<String>,
    #[cfg(all(
        feature = "surge-module",
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "ios")
    ))]
    #[serde(skip)]
    scripts: javascript::Sources,
    #[serde(skip)]
    loaded: Option<Arc<meow_http::Authority>>,
}

impl PartialEq for Mitm {
    fn eq(&self, other: &Self) -> bool {
        self.ca_p12 == other.ca_p12
            && self.ca_passphrase == other.ca_passphrase
            && self.upstream_ca_file == other.upstream_ca_file
            && self.hostname == other.hostname
    }
}

impl Mitm {
    fn load(&self, dir: Option<&Path>) -> Result<Arc<meow_http::Authority>> {
        ensure!(
            !self.ca_passphrase.is_empty(),
            "ca-passphrase must not be empty"
        );
        ensure!(
            self.ca_passphrase.len() <= MAX_BYTES,
            "ca-passphrase too large"
        );
        let encoded = self.ca_p12.trim();
        ensure!(!encoded.is_empty(), "ca-p12 must not be empty");
        ensure!(
            encoded.len() <= MAX_BYTES.div_ceil(3) * 4,
            "ca-p12 too large"
        );
        let archive = Zeroizing::new(
            STANDARD
                .decode(encoded)
                .context("invalid Base64 in ca-p12")?,
        );
        ensure!(archive.len() <= MAX_BYTES, "ca-p12 too large");
        let upstream = self
            .upstream_ca_file
            .as_ref()
            .map(|file| -> Result<_> {
                let base = dir.context("upstream-ca-file requires a config directory")?;
                let path = safe_path::resolve_contained(base, file).map_err(anyhow::Error::msg)?;
                Ok(read_local(&path)?.0)
            })
            .transpose()
            .context("reading upstream-ca-file")?;
        meow_http::Authority::import(&archive, &self.ca_passphrase, upstream.as_deref())
            .map(Arc::new)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Source {
    Inline {
        content: String,
    },
    File {
        path: PathBuf,
    },
    Http {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interval: Option<u64>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
struct Declaration {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    arguments: BTreeMap<String, String>,
    #[serde(flatten)]
    source: Source,
}

struct Loaded {
    rules: Vec<RuleLine>,
    https: Vec<HttpsLine>,
    scripts: Vec<Script>,
    digest: [u8; 32],
    last_attempt: Mutex<SystemTime>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SourceEntry {
    Url(String),
    Named(Declaration),
}

/// A pasted local [Module] URL list normalizes to the same sequence as YAML.
/// Only the profile can declare sources. Downloaded modules cannot add feeds.
pub(crate) fn deserialize_entries<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Entry>>, D::Error> {
    use serde::de::Error;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        Entries(Vec<SourceEntry>),
        Text(String),
    }

    let text = match Option::<List>::deserialize(deserializer)? {
        None => return Ok(None),
        Some(List::Entries(entries)) => {
            return entries
                .into_iter()
                .enumerate()
                .map(|(i, source)| {
                    Entry::try_from(source)
                        .map_err(|e| D::Error::custom(format!("module[{i}]: {e}")))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Some);
        }
        Some(List::Text(text)) => text,
    };
    let mut lines = text.lines().map(str::trim).enumerate().filter(|(_, line)| {
        !line.is_empty() && !line.starts_with(['#', ';']) && !line.starts_with("//")
    });
    if !lines
        .next()
        .is_some_and(|(_, header)| header.eq_ignore_ascii_case("[Module]"))
    {
        return Err(D::Error::custom(
            "expected a module list or [Module] URL list",
        ));
    }
    let mut entries = Vec::new();
    for (i, url) in lines {
        let entry = Entry::try_from(SourceEntry::Url(url.to_owned()))
            .map_err(|e| D::Error::custom(format!("[Module] line {}: {e}", i + 1)))?;
        entries.push(entry);
    }
    Ok(Some(entries))
}

#[derive(Clone, Deserialize)]
#[serde(try_from = "SourceEntry")]
pub struct Entry {
    config: Declaration,
    shorthand: bool,
    loaded: Option<Arc<Loaded>>,
}

impl TryFrom<SourceEntry> for Entry {
    type Error = &'static str;

    fn try_from(input: SourceEntry) -> Result<Self, Self::Error> {
        let shorthand = matches!(input, SourceEntry::Url(_));
        let config = match input {
            SourceEntry::Named(config) => config,
            SourceEntry::Url(url) => {
                validate_url(&url)?;
                // Do not expose URL credentials or query strings in diagnostics.
                let digest = sha256_bytes(url.as_bytes());
                let id = digest.map(|b| format!("{b:02x}")).concat();
                let id = &id[..24];
                Declaration {
                    name: format!("url-{id}"),
                    enabled: None,
                    arguments: BTreeMap::new(),
                    source: Source::Http {
                        url,
                        interval: None,
                    },
                }
            }
        };
        if let Source::Http {
            interval: Some(seconds),
            ..
        } = &config.source
        {
            if *seconds > meow_common::MAX_DURATION_SECS {
                return Err("module interval exceeds 10 years");
            }
        }
        Ok(Self {
            config,
            shorthand,
            loaded: None,
        })
    }
}

impl Serialize for Entry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.shorthand {
            if let Source::Http { url, .. } = &self.config.source {
                return serializer.serialize_str(url);
            }
        }
        self.config.serialize(serializer)
    }
}

// Disk conflict detection compares declarations, never downloaded contents.
impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.shorthand == other.shorthand && self.config == other.config
    }
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SurgeModule")
            .field("name", &self.config.name)
            .finish_non_exhaustive()
    }
}

fn validate_url(url: &str) -> Result<(), &'static str> {
    if !url.contains(char::is_whitespace)
        && url.split_once("://").is_some_and(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")
        })
        && url::Url::parse(url).is_ok_and(|u| u.host().is_some())
    {
        Ok(())
    } else {
        Err("expected an HTTP(S) module URL")
    }
}

fn cache_path(dir: Option<&Path>, name: &str, url: &str) -> Result<Option<PathBuf>> {
    validate_url(url).map_err(anyhow::Error::msg)?;
    let Some(dir) = dir else {
        return Ok(None);
    };
    // The same URL can be admitted under different names and arguments.
    // A refresh accepted by one entry must not overwrite the other's cache.
    let key = sha256_bytes(format!("{name}\0{url}").as_bytes())
        .map(|byte| format!("{byte:02x}"))
        .concat();
    let path = PathBuf::from("surge-modules").join(format!("{key}.sgmodule"));
    safe_path::resolve_contained(dir, &path)
        .map(Some)
        .map_err(anyhow::Error::msg)
}

fn read_local(path: &Path) -> std::io::Result<(Vec<u8>, SystemTime)> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected a module file up to 4 MiB",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    // The file may have grown after metadata() or reported a stale length.
    if bytes.len() > MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "module file exceeded 4 MiB during read",
        ));
    }
    Ok((
        bytes,
        metadata.modified().unwrap_or_else(|_| SystemTime::now()),
    ))
}

impl Declaration {
    fn parse(&self, bytes: &[u8], timestamp: SystemTime) -> Result<Arc<Loaded>> {
        let text = std::str::from_utf8(bytes).context("expected UTF-8")?;
        let mut module = meow_module::parse(text, &self.arguments, std::env::consts::OS)?;
        if module.platform_mismatch {
            warn!(module = %self.name, "skipping module for a different platform");
        }
        for (line, section) in module.ignored_sections.iter().take(16) {
            warn!(module = %self.name, line, section, "unsupported Surge section ignored");
        }
        if !module.scripts.is_empty() {
            let source = Arc::<str>::from(self.name.as_str());
            for script in &mut module.scripts {
                script
                    .from_module
                    .get_or_insert_with(|| Arc::clone(&source));
            }
        }
        Ok(Arc::new(Loaded {
            rules: module.rules,
            https: module.https,
            scripts: module.scripts,
            digest: sha256_bytes(bytes),
            last_attempt: Mutex::new(timestamp),
        }))
    }

    // The same local-only path is used by offline validation and synchronous
    // rebuilds of fresh documents. Warm rebuilds use the admitted snapshot.
    fn local(&self, dir: Option<&Path>) -> Result<Option<Arc<Loaded>>> {
        let path = match &self.source {
            Source::Inline { content } => {
                return self.parse(content.as_bytes(), SystemTime::now()).map(Some)
            }
            Source::File { path } => {
                let base = dir.context("file module requires a config directory")?;
                safe_path::resolve_contained(base, path).map_err(anyhow::Error::msg)?
            }
            Source::Http { url, .. } => {
                let Some(path) = cache_path(dir, &self.name, url)? else {
                    return Ok(None);
                };
                path
            }
        };
        match read_local(&path) {
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && matches!(self.source, Source::Http { .. }) =>
            {
                Ok(None)
            }
            result => {
                let (bytes, modified) = result.context("could not read module file")?;
                self.parse(&bytes, modified).map(Some)
            }
        }
    }
}

impl Entry {
    pub fn name(&self) -> &str {
        &self.config.name
    }

    pub(super) fn rule_count(&self) -> usize {
        self.loaded.as_ref().map_or(0, |loaded| loaded.rules.len())
    }

    /// Scripts in module order. Disabled and unprepared entries contribute none.
    pub fn scripts(&self) -> &[Script] {
        self.loaded
            .as_ref()
            .map_or(&[], |loaded| loaded.scripts.as_slice())
    }

    /// Return the remaining delay, claiming the attempt when it reaches
    /// zero. Failed attempts also wait a full interval.
    pub fn poll_refresh(&self) -> Option<Duration> {
        let Source::Http { interval, .. } = self.config.source else {
            return None;
        };
        let interval = Duration::from_secs(interval.unwrap_or(86400));
        if interval.is_zero() {
            return None;
        }
        let mut last = self.loaded.as_ref()?.last_attempt.lock();
        let delay = interval.saturating_sub(last.elapsed().unwrap_or(interval));
        if delay.is_zero() {
            *last = SystemTime::now();
        }
        Some(delay)
    }

    /// A PUT, even one with identical YAML, installs a different generation.
    pub fn same_generation(&self, other: &Self) -> bool {
        self.loaded
            .as_ref()
            .zip(other.loaded.as_ref())
            .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
    }

    pub async fn download(&self, dir: Option<&Path>) -> Result<Option<(Self, PendingCache)>> {
        let Source::Http { url, .. } = &self.config.source else {
            return Ok(None);
        };
        let path = cache_path(dir, self.name(), url)?;
        let bytes = internal_http::fetch_capped(url, None, &[], MAX_BYTES, false)
            .await
            .map_err(|_| anyhow!("module download failed"))?
            .body;
        if self
            .loaded
            .as_ref()
            .is_some_and(|old| old.digest == sha256_bytes(&bytes))
        {
            return Ok(None);
        }
        let mut candidate = self.clone();
        let (candidate, bytes) = crate::spawn_blocking_with_current_dispatcher(move || {
            let loaded = candidate.config.parse(&bytes, SystemTime::now())?;
            if candidate
                .loaded
                .as_ref()
                .is_some_and(|old| !old.scripts.is_empty())
            {
                ensure!(
                    !loaded.scripts.is_empty(),
                    "refresh would remove all script declarations"
                );
            }
            if candidate
                .loaded
                .as_ref()
                .is_some_and(|old| !old.https.is_empty())
            {
                ensure!(
                    !loaded.https.is_empty(),
                    "refresh would remove all HTTPS directives"
                );
            }
            if candidate
                .loaded
                .as_ref()
                .is_some_and(|old| !old.rules.is_empty())
            {
                ensure!(
                    !loaded.rules.is_empty(),
                    "refresh would remove all active module rules"
                );
            }
            candidate.loaded = Some(loaded);
            Ok::<_, anyhow::Error>((candidate, bytes))
        })
        .await??;
        let mut cache = PendingCache::default();
        if let Some(path) = path {
            cache.0.push((path, bytes));
        }
        Ok(Some((candidate, cache)))
    }
}

fn validate(entries: &[Entry]) -> Result<()> {
    let mut names = HashSet::new();
    for entry in entries {
        ensure!(
            !entry.name().trim().is_empty() && names.insert(entry.name()),
            "module entries require unique, non-empty names"
        );
    }
    Ok(())
}

enum Resource {
    Module(Entry),
    #[cfg(all(
        feature = "surge-module",
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "ios")
    ))]
    Script(Arc<javascript::SourceFile>),
}

/// A single claimed refresh. Downloads never hold the API mutation lock.
pub struct Refresh(Resource);

impl Refresh {
    pub fn poll(raw: &RawConfig) -> (Duration, Vec<Self>) {
        let mut next = Duration::MAX;
        let mut due = Vec::new();
        for entry in raw.module.iter().flatten() {
            if let Some(delay) = entry.poll_refresh() {
                if delay.is_zero() {
                    due.push(Self(Resource::Module(entry.clone())));
                }
                next = next.min(delay);
            }
        }
        #[cfg(all(
            feature = "surge-module",
            not(target_env = "ohos"),
            any(target_os = "linux", target_os = "macos", target_os = "ios")
        ))]
        if let Some(mitm) = &raw.mitm {
            mitm.poll_scripts(&mut next, &mut due);
        }
        (next, due)
    }

    pub fn current(&self, raw: &RawConfig) -> bool {
        match &self.0 {
            Resource::Module(old) => raw.module.iter().flatten().any(|e| e.same_generation(old)),
            #[cfg(all(
                feature = "surge-module",
                not(target_env = "ohos"),
                any(target_os = "linux", target_os = "macos", target_os = "ios")
            ))]
            Resource::Script(old) => raw.mitm.as_ref().is_some_and(|m| m.contains_script(old)),
        }
    }

    /// Call under the config mutation lock after an unchanged download.
    /// A superseded refresh must never mark a newer generation as fresh.
    pub async fn touch_cache(&self, dir: Option<&Path>) -> Result<()> {
        let Some(dir) = dir else { return Ok(()) };
        let path = match &self.0 {
            Resource::Module(entry) => {
                let Source::Http { url, .. } = &entry.config.source else {
                    return Ok(());
                };
                cache_path(Some(dir), entry.name(), url)?
            }
            #[cfg(all(
                feature = "surge-module",
                not(target_env = "ohos"),
                any(target_os = "linux", target_os = "macos", target_os = "ios")
            ))]
            Resource::Script(file) => Some(file.cache_path(dir)?),
        };
        if let Some(path) = path {
            ensure!(
                crate::private_file::touch_cache(&path, SystemTime::now()).await,
                "cannot update resource cache timestamp"
            );
        }
        Ok(())
    }

    pub async fn download(
        &self,
        raw: &mut RawConfig,
        dir: Option<&Path>,
    ) -> Result<Option<PendingCache>> {
        match &self.0 {
            Resource::Module(old) => {
                let Some((new, pending)) = old.download(dir).await? else {
                    return Ok(None);
                };
                let Some(slot) = raw
                    .module
                    .iter_mut()
                    .flatten()
                    .find(|e| e.same_generation(old))
                else {
                    return Ok(None);
                };
                *slot = new;
                #[cfg(all(
                    feature = "surge-module",
                    not(target_env = "ohos"),
                    any(target_os = "linux", target_os = "macos", target_os = "ios")
                ))]
                if raw.mitm.is_some() {
                    let mut pending = pending;
                    javascript::prepare(raw, dir, &mut pending).await?;
                    return Ok(Some(pending));
                }
                Ok(Some(pending))
            }
            #[cfg(all(
                feature = "surge-module",
                not(target_env = "ohos"),
                any(target_os = "linux", target_os = "macos", target_os = "ios")
            ))]
            Resource::Script(old) => {
                let mut pending = PendingCache::default();
                if !javascript::update(raw, old, dir, &mut pending).await? {
                    return Ok(None);
                }
                Ok(Some(pending))
            }
        }
    }
}

pub async fn prepare(raw: &mut RawConfig, dir: Option<&Path>) -> Result<PendingCache> {
    let mut pending = PendingCache::default();
    if let Some(mitm) = &mut raw.mitm {
        let identity = mitm.clone();
        let root = dir.map(Path::to_owned);
        mitm.loaded = Some(
            crate::spawn_blocking_with_current_dispatcher(move || identity.load(root.as_deref()))
                .await??,
        );
    }
    let entries = raw.module.as_deref_mut().unwrap_or_default();
    validate(entries)?;
    for entry in entries
        .iter_mut()
        .filter(|e| e.config.enabled != Some(false))
    {
        let config = entry.config.clone();
        let root = dir.map(Path::to_owned);
        entry.loaded =
            crate::spawn_blocking_with_current_dispatcher(move || config.local(root.as_deref()))
                .await?
                .map_err(|e| anyhow!("module '{}': {e:#}", entry.name()))?;
        if entry.loaded.is_none() {
            if is_offline_validate() {
                warn!(
                    module = entry.name(),
                    "uncached HTTP module skipped during offline validation"
                );
                continue;
            }
            if let Some((new, cache)) = entry
                .download(dir)
                .await
                .map_err(|e| anyhow!("module '{}': {e:#}", entry.name()))?
            {
                *entry = new;
                pending.0.extend(cache.0);
            }
        }
    }
    #[cfg(all(
        feature = "surge-module",
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "ios")
    ))]
    if let Some(mitm) = &mut raw.mitm {
        mitm.scripts = javascript::Sources::default();
        javascript::prepare(raw, dir, &mut pending).await?;
        return Ok(pending);
    }
    if raw.scripts().next().is_some() {
        warn!("HTTP scripts require mitm and the surge-module feature on Linux, macOS or iOS");
    }
    Ok(pending)
}

pub(crate) fn compile(
    raw: &RawConfig,
    dir: Option<&Path>,
    _proxies: Option<&super::ScriptProxies>,
    policy_exists: impl Fn(&str) -> bool,
) -> Result<Compiled> {
    let entries = raw.module.as_deref().unwrap_or_default();
    validate(entries)?;
    let mut rules = Vec::new();
    let mut policy = meow_http::PolicyBuilder::default();
    if let Some(mitm) = &raw.mitm {
        if !mitm.hostname.is_empty() {
            policy
                .extend(&[HttpsLine {
                    section: meow_module::HttpsSection::Mitm,
                    value: format!("hostname = {}", mitm.hostname.join(",")),
                    line: 1,
                }])
                .context("mitm.hostname")?;
        }
    }
    let ctx = meow_rules::ParserContext::empty();
    for entry in entries.iter().filter(|e| e.config.enabled != Some(false)) {
        let name = entry.name();
        let loaded = match &entry.loaded {
            Some(loaded) => Arc::clone(loaded),
            None => match entry
                .config
                .local(dir)
                .map_err(|e| anyhow!("module '{name}': {e:#}"))?
            {
                Some(loaded) => loaded,
                None if is_offline_validate() => continue,
                None => anyhow::bail!("module '{name}': HTTP module needs preparation"),
            },
        };
        if raw.mitm.is_some() {
            policy
                .extend(&loaded.https)
                .with_context(|| format!("module '{name}'"))?;
            #[cfg(all(
                feature = "surge-module",
                not(target_env = "ohos"),
                any(target_os = "linux", target_os = "macos", target_os = "ios")
            ))]
            javascript::compile(
                raw,
                &loaded.scripts,
                Some(&entry.config.source),
                dir,
                &mut policy,
            )
            .with_context(|| format!("module '{name}'"))?;
        } else if !loaded.https.is_empty() {
            warn!(module = name, "HTTPS directives inactive without mitm");
        }
        for line in &loaded.rules {
            let location = || format!("module '{name}' line {}", line.line);
            let rule = meow_rules::parse_rule(&line.translated, &ctx)
                .map_err(|e| anyhow!("{}: {e}", location()))?;
            if let Some(defect) =
                rule_parser::domain_payload_defect_for_policy(rule.as_ref(), true, true)
            {
                anyhow::bail!("{}: {}", location(), defect.reason());
            }
            ensure!(
                policy_exists(rule.adapter()),
                "{}: unknown policy '{}'",
                location(),
                rule.adapter()
            );
            rules.push(rule);
        }
    }
    let https = match &raw.mitm {
        Some(mitm) => {
            #[cfg(all(
                feature = "surge-module",
                not(target_env = "ohos"),
                any(target_os = "linux", target_os = "macos", target_os = "ios")
            ))]
            if let Some(scripts) = &raw.script {
                javascript::compile(raw, scripts.as_slice(), None, dir, &mut policy)?;
            }
            let authority = match &mitm.loaded {
                Some(loaded) => Arc::clone(loaded),
                None => mitm.load(dir)?,
            };
            #[cfg(all(
                feature = "surge-module",
                not(target_env = "ohos"),
                any(target_os = "linux", target_os = "macos", target_os = "ios")
            ))]
            if let Some(proxies) = _proxies {
                policy.script_client(
                    &authority,
                    proxies
                        .iter()
                        .filter(|(name, _)| policy_exists(name))
                        .map(|(name, proxy)| (name.to_string(), Arc::clone(proxy))),
                );
            }
            policy.build(authority)?
        }
        None => None,
    };
    Ok(Compiled { rules, https })
}
