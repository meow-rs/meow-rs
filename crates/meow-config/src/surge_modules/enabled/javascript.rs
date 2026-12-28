//! Resolve source names only while preparing a profile. A warm rebuild
//! reuses the exact admitted bytes, even if files changed on disk.
use super::{read_local, validate_url, Mitm, Source};
use crate::surge_modules::{PendingCache, ScriptList};
use crate::{
    internal_http, is_offline_validate, private_file, raw::RawConfig, safe_path, sha256_bytes,
};
use anyhow::{anyhow, ensure, Context, Result};
use meow_http::script::Storage;
use meow_module::{Script, MAX_BYTES};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::warn;

const SOURCE_BUDGET: usize = 16 * 1024 * 1024;

#[derive(Clone, Default)]
pub(super) struct Sources {
    files: BTreeMap<String, Arc<SourceFile>>,
    root: Option<PathBuf>,
}

pub(crate) struct SourceFile {
    path: String,
    text: Arc<str>,
    interval: Duration,
    last_attempt: Mutex<SystemTime>,
}

fn digest(text: &str) -> String {
    sha256_bytes(text.as_bytes())
        .map(|b| format!("{b:02x}"))
        .concat()
}

struct Store {
    root: PathBuf,
    default: String,
}

impl Store {
    fn file(&self, key: Option<&str>) -> Option<PathBuf> {
        let name = match key {
            Some(key) if key.is_empty() || key.len() > 4096 => return None,
            Some(key) => digest(&format!("key:{key}")),
            None => self.default.clone(),
        };
        safe_path::resolve_contained(&self.root, &Path::new("surge-store").join(name)).ok()
    }
}

impl Storage for Store {
    fn read(&self, key: Option<&str>) -> Option<String> {
        let (bytes, _) = read_local(&self.file(key)?).ok()?;
        String::from_utf8(bytes).ok()
    }

    fn write(&self, key: Option<&str>, data: Option<&str>) -> bool {
        let Some(path) = self.file(key) else {
            return false;
        };
        match data {
            Some(text) => {
                text.len() <= MAX_BYTES
                    && private_file::write_script_value(&path, text.as_bytes()).is_ok()
            }
            None => match std::fs::remove_file(path) {
                Ok(()) => true,
                Err(error) => error.kind() == std::io::ErrorKind::NotFound,
            },
        }
    }
}

fn resolve(script: &Script, module: Option<&Source>) -> Result<Option<String>> {
    if !matches!(script.kind.as_str(), "http-request" | "http-response")
        || matches!(
            script.options.get("enabled").map(String::as_str),
            Some("false" | "0")
        )
    {
        return Ok(None);
    }
    let path = &script.script_path;
    if let Some(Source::Http { url, .. }) = module {
        // A downloaded module's relative reference may never become a
        // filesystem read, even if a local file has the same name.
        let target = url::Url::parse(url)?.join(path)?;
        validate_url(target.as_str()).map_err(|_| anyhow!("expected HTTP(S) script source"))?;
        return Ok(Some(target.into()));
    }
    if path.contains("://") {
        validate_url(path).map_err(|_| anyhow!("expected HTTP(S) script source"))?;
    }
    Ok(Some(path.clone()))
}

fn file_path(root: &Path, source: &str) -> Result<PathBuf> {
    let path = if source.contains("://") {
        Path::new("surge-scripts").join(format!("{}.js", digest(source)))
    } else {
        PathBuf::from(source)
    };
    safe_path::resolve_contained(root, &path).map_err(|_| anyhow!("script path outside profile"))
}

fn read(root: &Path, source: &str) -> Result<Option<(Arc<str>, SystemTime)>> {
    match read_local(&file_path(root, source)?) {
        Ok((bytes, modified)) => Ok(Some((decode(&bytes)?, modified))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && source.contains("://") => {
            Ok(None)
        }
        Err(_) => anyhow::bail!("cannot read script file"),
    }
}

fn decode(bytes: &[u8]) -> Result<Arc<str>> {
    ensure!(bytes.len() <= MAX_BYTES, "script exceeds 4 MiB");
    let text = std::str::from_utf8(bytes).context("expected UTF-8 script")?;
    ensure!(!text.trim().is_empty(), "empty JavaScript file");
    Ok(Arc::from(text))
}

async fn fetch(root: &Path, path: &str, pending: &mut PendingCache) -> Result<Arc<str>> {
    let file = file_path(root, path)?;
    let bytes = internal_http::fetch_capped(path, None, &[], MAX_BYTES, false)
        .await
        .map_err(|_| anyhow!("script download failed"))?
        .body;
    let text = decode(&bytes)?;
    pending.0.push((file, bytes));
    Ok(text)
}

impl SourceFile {
    pub(super) fn cache_path(&self, root: &Path) -> Result<PathBuf> {
        file_path(root, &self.path)
    }

    fn new(path: String, text: Arc<str>, interval: Duration, modified: SystemTime) -> Self {
        Self {
            path,
            text,
            interval,
            last_attempt: Mutex::new(modified),
        }
    }
}

fn declarations(raw: &RawConfig) -> Result<BTreeMap<String, (usize, Duration)>> {
    let mut paths = BTreeMap::new();
    let modules = raw.module.iter().flatten().flat_map(|entry| {
        entry
            .scripts()
            .iter()
            .map(|s| (s, Some(&entry.config.source)))
    });
    let standalone = raw
        .script
        .iter()
        .flat_map(ScriptList::as_slice)
        .map(|s| (s, None));
    for (script, module) in modules.chain(standalone) {
        let Some(path) =
            resolve(script, module).with_context(|| format!("script line {}", script.line))?
        else {
            continue;
        };
        let interval = if path.contains("://") {
            match script
                .options
                .get("script-update-interval")
                .map(String::as_str)
            {
                None => 86400,
                Some("-1") => 0,
                Some(value) => value.parse().context("invalid script-update-interval")?,
            }
        } else {
            0
        };
        ensure!(
            interval <= meow_common::MAX_DURATION_SECS,
            "script-update-interval exceeds 10 years"
        );
        let interval = Duration::from_secs(interval);
        let (_, existing) = paths.entry(path).or_insert((script.line, interval));
        if !interval.is_zero() && (existing.is_zero() || interval < *existing) {
            *existing = interval;
        }
        ensure!(paths.len() <= 256, "too many script files");
    }
    Ok(paths)
}

pub(super) async fn prepare(
    raw: &mut RawConfig,
    dir: Option<&Path>,
    pending: &mut PendingCache,
) -> Result<()> {
    let paths = declarations(raw)?;
    let Some(mitm) = raw.mitm.as_mut() else {
        return Ok(());
    };
    if paths.is_empty() {
        mitm.scripts = Sources::default();
        return Ok(());
    }
    let root = dir.context("scripts require a config directory")?;
    let mut files = BTreeMap::new();
    let mut total = 0;
    for (path, (line, interval)) in paths {
        let file = if let Some(old) = mitm.scripts.files.get(&path) {
            // Keep existing refresh claims valid when an unrelated module
            // changes in the same polling cycle.
            if old.interval == interval {
                Arc::clone(old)
            } else {
                Arc::new(SourceFile::new(
                    path.clone(),
                    Arc::clone(&old.text),
                    interval,
                    *old.last_attempt.lock(),
                ))
            }
        } else {
            let base = root.to_path_buf();
            let key = path.clone();
            let (text, modified) =
                match crate::spawn_blocking_with_current_dispatcher(move || read(&base, &key))
                    .await?
                    .with_context(|| format!("script line {line}"))?
                {
                    Some(pair) => pair,
                    None if is_offline_validate() => {
                        warn!(line, "uncached script skipped during offline validation");
                        continue;
                    }
                    None => (
                        fetch(root, &path, pending)
                            .await
                            .with_context(|| format!("script line {line}"))?,
                        SystemTime::now(),
                    ),
                };
            Arc::new(SourceFile::new(path.clone(), text, interval, modified))
        };
        total += file.text.len();
        ensure!(total <= SOURCE_BUDGET, "script sources exceed 16 MiB");
        files.insert(path, file);
    }
    mitm.scripts = Sources {
        files,
        root: Some(root.to_path_buf()),
    };
    Ok(())
}

pub(super) fn compile(
    raw: &RawConfig,
    scripts: &[Script],
    module: Option<&Source>,
    dir: Option<&Path>,
    policy: &mut meow_http::PolicyBuilder,
) -> Result<()> {
    let mitm = raw.mitm.as_ref().context("missing MITM policy")?;
    for script in scripts {
        let Some(path) = resolve(script, module)? else {
            continue;
        };
        let root = mitm
            .scripts
            .root
            .as_deref()
            .or(dir)
            .context("missing script directory")?;
        let text = match mitm.scripts.files.get(&path) {
            Some(source) => Arc::clone(&source.text),
            None => match read(root, &path)? {
                Some((text, _)) => text,
                None if is_offline_validate() => continue,
                None => anyhow::bail!("remote script needs preparation"),
            },
        };
        let store = Store {
            root: root.to_path_buf(),
            default: digest(&format!("file:{path}")),
        };
        policy
            .add_script(script, text, Arc::new(store))
            .with_context(|| format!("script line {}", script.line))?;
    }
    Ok(())
}

impl Mitm {
    pub(super) fn poll_scripts(&self, next: &mut Duration, due: &mut Vec<super::Refresh>) {
        for file in self
            .scripts
            .files
            .values()
            .filter(|file| !file.interval.is_zero())
        {
            let mut last = file.last_attempt.lock();
            let delay = file
                .interval
                .saturating_sub(last.elapsed().unwrap_or(file.interval));
            if delay.is_zero() {
                *last = SystemTime::now();
                due.push(super::Refresh(super::Resource::Script(Arc::clone(file))));
            }
            *next = (*next).min(delay);
        }
    }

    pub(super) fn contains_script(&self, old: &Arc<SourceFile>) -> bool {
        self.scripts
            .files
            .get(&old.path)
            .is_some_and(|file| Arc::ptr_eq(old, file))
    }
}

pub(super) async fn update(
    raw: &mut RawConfig,
    old: &Arc<SourceFile>,
    dir: Option<&Path>,
    pending: &mut PendingCache,
) -> Result<bool> {
    let text = fetch(dir.context("missing script directory")?, &old.path, pending).await?;
    if old.text == text {
        return Ok(false);
    }
    let mitm = raw.mitm.as_mut().context("missing MITM policy")?;
    let retained: usize = mitm
        .scripts
        .files
        .values()
        .filter(|file| file.path != old.path)
        .map(|file| file.text.len())
        .sum();
    ensure!(
        retained + text.len() <= SOURCE_BUDGET,
        "script sources exceed 16 MiB"
    );
    let file = SourceFile::new(old.path.clone(), text, old.interval, SystemTime::now());
    mitm.scripts.files.insert(old.path.clone(), Arc::new(file));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surge_modules::Refresh;
    use meow_http::PolicyBuilder;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn url_store_keys_are_opaque_and_remote_refresh_can_be_disabled() {
        let root = tempfile::tempdir().unwrap();
        let store = Store {
            root: root.path().to_owned(),
            default: digest("file:unit"),
        };
        let key = Some(r"https://unit.test/../a\b");
        assert!(store.write(key, Some("saved")));
        assert_eq!(store.read(key).as_deref(), Some("saved"));
        assert_eq!(
            store.file(key).unwrap().parent().unwrap(),
            root.path().join("surge-store")
        );
        assert_eq!(store.read(None), None);
        assert!(store.write(key, None));

        let yaml = "script: ['a = type=http-request,pattern=.,script-path=https://unit.test/a.js,script-update-interval=-1']";
        let raw = crate::parse_raw_yaml(yaml).unwrap();
        assert!(declarations(&raw).unwrap()["https://unit.test/a.js"]
            .1
            .is_zero());
        for invalid in ["-2", "18446744073709551615"] {
            let bad = crate::parse_raw_yaml(&yaml.replace("-1", invalid)).unwrap();
            assert!(declarations(&bad).is_err());
        }
    }

    #[tokio::test]
    async fn invalid_refresh_preserves_live_script_and_committed_cache() {
        let root = tempfile::tempdir().unwrap();
        let dir = Some(root.path());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook.js", listener.local_addr().unwrap());
        let yaml = format!(
            "mitm: {{ca-p12: dGVzdA==, ca-passphrase: test}}\n\
             script: ['hook = type=http-request,pattern=^https://,script-path={url}']"
        );
        let server = tokio::spawn(async move {
            for source in ["$done()", "$done()", "const ="] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut lines = BufReader::new(&mut stream).lines();
                while lines
                    .next_line()
                    .await
                    .unwrap()
                    .is_some_and(|line| !line.is_empty())
                {}
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{source}",
                    source.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let validate = |raw: &RawConfig| {
            compile(
                raw,
                raw.script.as_ref().unwrap().as_slice(),
                None,
                dir,
                &mut PolicyBuilder::default(),
            )
        };
        let mut raw = crate::parse_raw_yaml(&yaml).unwrap();
        let mut pending = PendingCache::default();
        prepare(&mut raw, dir, &mut pending).await.unwrap();
        validate(&raw).unwrap();
        let cache = file_path(root.path(), &url).unwrap();
        assert!(!cache.exists());
        pending.commit().await;

        let admitted = &raw.mitm.as_ref().unwrap().scripts.files[&url];
        assert!(private_file::touch_cache(&cache, SystemTime::UNIX_EPOCH).await);
        *admitted.last_attempt.lock() = SystemTime::UNIX_EPOCH;
        let same = Refresh::poll(&raw).1.pop().unwrap();
        let mut candidate = raw.clone();
        assert!(same.download(&mut candidate, dir).await.unwrap().is_none());
        assert!(same.current(&candidate));
        same.touch_cache(dir).await.unwrap();
        assert!(cache.metadata().unwrap().modified().unwrap() > SystemTime::UNIX_EPOCH);

        *admitted.last_attempt.lock() = SystemTime::UNIX_EPOCH;
        let (_, mut due) = Refresh::poll(&raw);
        let refresh = due.pop().unwrap();
        let mut candidate = raw.clone();
        let pending = refresh
            .download(&mut candidate, dir)
            .await
            .unwrap()
            .unwrap();
        assert!(!refresh.current(&candidate));
        let error = validate(&candidate).unwrap_err();
        assert!(error
            .root_cause()
            .to_string()
            .contains("invalid JavaScript syntax"));
        drop(pending);
        server.await.unwrap();
        assert!(refresh.current(&raw));
        validate(&raw).unwrap();
        assert_eq!(std::fs::read_to_string(cache).unwrap(), "$done()");
        let mut restarted = crate::parse_raw_yaml(&yaml).unwrap();
        prepare(&mut restarted, dir, &mut PendingCache::default())
            .await
            .unwrap();
        validate(&restarted).unwrap();
    }
}
