//! Runtime-refreshed view of the operating system hosts file.
//!
//! Reads `/etc/hosts` (Unix) or `%SystemRoot%\System32\drivers\etc\hosts`
//! (Windows) lazily on the first eligible lookup and refreshes at most once per
//! [`DEFAULT_REFRESH_INTERVAL`] when the file's `(mtime, len)` fingerprint
//! changes. One [`SystemHosts`] instance is shared across all resolvers in a
//! config generation so they observe updates consistently without background
//! tasks or watchers.

use meow_trie::DomainTrie;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tracing::{debug, warn};

/// Minimum interval between filesystem checks for system hosts changes.
pub const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileFingerprint {
    modified: SystemTime,
    len: u64,
}

#[derive(Clone, Copy, Debug)]
struct FileMeta {
    modified: Option<SystemTime>,
    len: u64,
}

struct RefreshState {
    last_checked: Option<Instant>,
    fingerprint: Option<FileFingerprint>,
    /// Tracks whether the previous refresh already warned about an I/O error
    /// so persistent failures downgrade to `debug!` instead of repeating a
    /// warning every 5 seconds.
    last_check_failed: bool,
    #[cfg(test)]
    read_count: usize,
}

/// Shared, lazily refreshed snapshot of the OS hosts file.
///
/// Concurrent lookups never block on disk I/O: only the single caller that wins
/// `try_lock` on the refresh gate stats/reads the file, while concurrent
/// callers continue serving from the previously published immutable snapshot.
pub struct SystemHosts {
    path: PathBuf,
    refresh_interval: Duration,
    refresh: Mutex<RefreshState>,
    snapshot: RwLock<Arc<DomainTrie<Arc<[IpAddr]>>>>,
    #[cfg(test)]
    before_read: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(test)]
    lookup_count: std::sync::atomic::AtomicUsize,
}

impl Default for SystemHosts {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemHosts {
    /// Create a store targeting the platform's default hosts file with the
    /// default 5-second refresh throttle.
    pub fn new() -> Self {
        Self::from_path(default_hosts_path())
    }

    /// Create a store targeting an explicit hosts file path with the default
    /// 5-second refresh throttle.
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            refresh: Mutex::new(RefreshState {
                last_checked: None,
                fingerprint: None,
                last_check_failed: false,
                #[cfg(test)]
                read_count: 0,
            }),
            snapshot: RwLock::new(Arc::new(DomainTrie::new())),
            #[cfg(test)]
            before_read: Mutex::new(None),
            #[cfg(test)]
            lookup_count: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Override the refresh throttle interval. Workspace-internal test helper
    /// (not a public config knob).
    #[doc(hidden)]
    pub fn with_refresh_interval(mut self, interval: Duration) -> Self {
        self.refresh_interval = interval;
        self
    }

    /// Look up `host` in the current system hosts snapshot, refreshing first
    /// if due.
    pub(crate) fn lookup(&self, host: &str) -> Option<Arc<[IpAddr]>> {
        self.lookup_at(host, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn last_checked(&self) -> Option<Instant> {
        self.refresh.lock().last_checked
    }

    #[cfg(test)]
    pub(crate) fn lookup_count(&self) -> usize {
        self.lookup_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn lookup_at(&self, host: &str, now: Instant) -> Option<Arc<[IpAddr]>> {
        #[cfg(test)]
        self.lookup_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.maybe_refresh(now);
        self.snapshot.read().search(host).cloned()
    }

    fn maybe_refresh(&self, now: Instant) {
        let Some(mut state) = self.refresh.try_lock() else {
            // Another caller is already checking or reading the hosts file;
            // serve from the last published snapshot without blocking on I/O.
            return;
        };
        if let Some(last) = state.last_checked {
            if now.saturating_duration_since(last) < self.refresh_interval {
                return;
            }
        }
        // Open before fstat so revoked read permission (e.g. `chmod 000`) is
        // detected even when `(mtime, len)` has not changed, and reading reuses
        // the exact same file descriptor without a stat-to-open TOCTOU.
        let opened = std::fs::File::open(&self.path).and_then(|file| {
            let meta = file.metadata()?;
            Ok((
                file,
                FileMeta {
                    modified: meta.modified().ok(),
                    len: meta.len(),
                },
            ))
        });
        self.refresh_with_file(&mut state, now, opened);
    }

    fn refresh_with_file(
        &self,
        state: &mut RefreshState,
        now: Instant,
        opened: io::Result<(std::fs::File, FileMeta)>,
    ) {
        state.last_checked = Some(now);

        let (mut file, meta) = match opened {
            Ok(pair) => pair,
            Err(err) => {
                self.handle_read_error(state, &err);
                return;
            }
        };

        let new_fp = meta.modified.map(|modified| FileFingerprint {
            modified,
            len: meta.len,
        });
        if new_fp.is_some() && state.fingerprint == new_fp {
            state.last_check_failed = false;
            return;
        }

        #[cfg(test)]
        {
            if let Some(hook) = self.before_read.lock().clone() {
                hook();
            }
            state.read_count += 1;
        }

        let bytes = match read_all_fallible(&mut file) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.handle_read_error(state, &err);
                return;
            }
        };
        let read_len = bytes.len() as u64;

        // Tolerate non-UTF-8 bytes in comments rather than dropping the whole
        // hosts file.
        let content = String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        let next = Arc::new(parse_hosts_content(&content));

        // Snapshot lock is acquired only for the single Arc swap, and the
        // previous trie is dropped outside the write lock.
        let old = {
            let mut guard = self.snapshot.write();
            std::mem::replace(&mut *guard, next)
        };
        drop(old);
        // Only save the fingerprint when the bytes read match fstat's length;
        // an in-place rewrite mid-read leaves fingerprint unset so the next
        // eligible check re-verifies.
        state.fingerprint = if read_len == meta.len { new_fp } else { None };
        state.last_check_failed = false;
    }

    fn handle_read_error(&self, state: &mut RefreshState, err: &io::Error) {
        if state.last_check_failed {
            debug!(
                "use-system-hosts: cannot read {}: {}",
                self.path.display(),
                err
            );
        } else {
            warn!(
                "use-system-hosts: cannot read {}: {}",
                self.path.display(),
                err
            );
            state.last_check_failed = true;
        }
        // Clear the saved fingerprint so recovery is retried on the next
        // eligible check, and replace the snapshot with an empty trie so
        // removed/unreadable files do not leave stale entries behind.
        state.fingerprint = None;
        if !self.snapshot.read().is_empty() {
            let next = Arc::new(DomainTrie::new());
            let old = {
                let mut guard = self.snapshot.write();
                std::mem::replace(&mut *guard, next)
            };
            drop(old);
        }
    }
}

fn read_all_fallible(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(bytes),
            Ok(n) => {
                bytes
                    .try_reserve(n)
                    .map_err(|err| io::Error::new(io::ErrorKind::OutOfMemory, err))?;
                bytes.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn default_hosts_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map_or_else(
                || PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts"),
                |sr| {
                    PathBuf::from(sr)
                        .join("System32")
                        .join("drivers")
                        .join("etc")
                        .join("hosts")
                },
            )
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Leniently parse hosts-file text into a sealed exact-match trie.
///
/// Strips inline `#` comments before whitespace splitting, ignores malformed
/// lines and wildcard/pattern/empty-label tokens, preserves per-host address
/// order across lines, and treats multiple names on a line as independent exact
/// entries.
fn parse_hosts_content(content: &str) -> DomainTrie<Arc<[IpAddr]>> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut by_host: HashMap<String, Vec<IpAddr>> = HashMap::new();

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        for token in parts {
            let Some(domain) = normalize_hosts_token(token) else {
                continue;
            };
            let entry = by_host.entry(domain).or_default();
            if !entry.contains(&ip) {
                entry.push(ip);
            }
        }
    }

    let mut trie = DomainTrie::new();
    for (domain, ips) in by_host {
        let ips: Arc<[IpAddr]> = Arc::from(ips);
        trie.insert(&domain, ips);
    }
    if !trie.is_empty() {
        trie.seal();
    }
    trie
}

/// Normalize a single hostname token from a hosts file.
///
/// Rejects wildcard/pattern syntax (`*`, `+`, leading `.`) and empty labels so
/// system hosts entries can never activate `DomainTrie` wildcards or strand
/// unreachable nodes.
fn normalize_hosts_token(token: &str) -> Option<String> {
    let trimmed = token.strip_suffix('.').unwrap_or(token);
    if trimmed.is_empty() || trimmed.contains(['*', '+']) {
        return None;
    }
    if trimmed.split('.').any(str::is_empty) {
        return None;
    }
    Some(trimmed.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    struct TempHostsFile {
        path: PathBuf,
    }

    impl TempHostsFile {
        fn new(content: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "meow-dns-system-hosts-{}-{id}.hosts",
                std::process::id()
            ));
            std::fs::write(&path, content).expect("write temp hosts file");
            Self { path }
        }

        fn write(&self, content: &str) {
            std::fs::write(&self.path, content).expect("update temp hosts file");
        }

        fn remove(&self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    impl Drop for TempHostsFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid test IP")
    }

    #[test]
    fn first_read_throttling_and_unchanged_file_reuse() {
        let file = TempHostsFile::new("10.0.0.1 app.test\n");
        let hosts = SystemHosts::from_path(&file.path);
        let t0 = Instant::now();

        assert_eq!(
            hosts.refresh.lock().read_count,
            0,
            "lazy before first lookup"
        );

        // First eligible lookup reads once.
        assert_eq!(
            hosts.lookup_at("app.test", t0).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
        assert_eq!(hosts.refresh.lock().read_count, 1);

        // Edit the file, but stay inside the 5s throttle window -> no stat/read.
        file.write("10.0.0.2 app.test\n10.0.0.3 extra.test\n");
        assert_eq!(
            hosts
                .lookup_at("app.test", t0 + Duration::from_secs(4))
                .as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
        assert_eq!(
            hosts.lookup_at("extra.test", t0 + Duration::from_secs(4)),
            None
        );
        assert_eq!(hosts.refresh.lock().read_count, 1);

        // Once 5s elapse, the edit is picked up.
        let t1 = t0 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(
            hosts.lookup_at("app.test", t1).as_deref(),
            Some(&[ip("10.0.0.2")][..])
        );
        assert_eq!(
            hosts.lookup_at("extra.test", t1).as_deref(),
            Some(&[ip("10.0.0.3")][..])
        );
        assert_eq!(hosts.refresh.lock().read_count, 2);

        // Another 5s pass with no file modification -> fingerprint matches,
        // so the existing snapshot is reused with zero file reads.
        let t2 = t1 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(
            hosts.lookup_at("app.test", t2).as_deref(),
            Some(&[ip("10.0.0.2")][..])
        );
        assert_eq!(hosts.refresh.lock().read_count, 2);
    }

    #[test]
    fn add_edit_remove_and_atomic_snapshot_replacement() {
        let file = TempHostsFile::new("10.0.0.1 alpha.test\n10.0.0.2 beta.test\n");
        let hosts = SystemHosts::from_path(&file.path);
        let t0 = Instant::now();

        assert_eq!(
            hosts.lookup_at("alpha.test", t0).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
        assert_eq!(
            hosts.lookup_at("beta.test", t0).as_deref(),
            Some(&[ip("10.0.0.2")][..])
        );

        // Edit alpha, remove beta, add gamma via real atomic rename of a
        // sibling temp file onto the hosts path.
        let sibling = file.path.with_extension("hosts.tmp");
        std::fs::write(&sibling, "10.0.0.11 alpha.test\n10.0.0.33 gamma.test\n")
            .expect("write sibling hosts file");
        std::fs::rename(&sibling, &file.path).expect("atomic rename onto hosts path");
        let t1 = t0 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(
            hosts.lookup_at("alpha.test", t1).as_deref(),
            Some(&[ip("10.0.0.11")][..])
        );
        assert_eq!(
            hosts.lookup_at("beta.test", t1),
            None,
            "removed entry must disappear on snapshot replacement"
        );
        assert_eq!(
            hosts.lookup_at("gamma.test", t1).as_deref(),
            Some(&[ip("10.0.0.33")][..])
        );
    }

    #[test]
    fn truncation_missing_file_and_recovery() {
        let file = TempHostsFile::new("10.0.0.1 live.test\n");
        let hosts = SystemHosts::from_path(&file.path);
        let t0 = Instant::now();

        assert_eq!(
            hosts.lookup_at("live.test", t0).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );

        // Truncate to zero -> removes all entries.
        file.write("");
        let t1 = t0 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(hosts.lookup_at("live.test", t1), None);

        // Restore content -> recovered on next eligible check.
        file.write("10.0.0.2 live.test\n");
        let t2 = t1 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(
            hosts.lookup_at("live.test", t2).as_deref(),
            Some(&[ip("10.0.0.2")][..])
        );

        // Delete the file -> nonfatal, clears snapshot and fingerprint.
        file.remove();
        let t3 = t2 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(hosts.lookup_at("live.test", t3), None);
        assert!(hosts.refresh.lock().fingerprint.is_none());

        // Recreate the file -> recovered on next eligible check.
        file.write("10.0.0.3 live.test\n");
        let t4 = t3 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(
            hosts.lookup_at("live.test", t4).as_deref(),
            Some(&[ip("10.0.0.3")][..])
        );
    }

    #[test]
    fn read_error_clears_snapshot_and_retries_next_interval() {
        let file = TempHostsFile::new("10.0.0.1 recover.test\n");
        let hosts = SystemHosts::from_path(&file.path);
        let t0 = Instant::now();
        assert_eq!(
            hosts.lookup_at("recover.test", t0).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );

        // Simulate an open/permission failure (e.g. EACCES after `chmod 000`)
        // even when the underlying file's (mtime, len) did not change.
        let t1 = t0 + DEFAULT_REFRESH_INTERVAL;
        {
            let mut state = hosts.refresh.lock();
            hosts.refresh_with_file(
                &mut state,
                t1,
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
            );
        }
        assert_eq!(
            hosts.lookup_at("recover.test", t1),
            None,
            "open/read failure must clear stale entries"
        );
        assert!(hosts.refresh.lock().fingerprint.is_none());

        // Even with the exact same file on disk (same mtime & len), clearing
        // the fingerprint ensures recovery succeeds on the next eligible check.
        let t2 = t1 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(
            hosts.lookup_at("recover.test", t2).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
    }

    #[cfg(unix)]
    #[test]
    fn revoked_read_permission_clears_snapshot_and_recovers() {
        use std::os::unix::fs::PermissionsExt;

        // Root bypasses mode 000 on Unix.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let file = TempHostsFile::new("10.0.0.1 chmod.test\n");
        struct RestoreMode(PathBuf);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o644));
            }
        }
        let _restore = RestoreMode(file.path.clone());

        let hosts = SystemHosts::from_path(&file.path);
        let t0 = Instant::now();
        assert_eq!(
            hosts.lookup_at("chmod.test", t0).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );

        // Revoking read permission preserves (mtime, len), yet open-then-fstat
        // detects EACCES and clears the stale snapshot.
        std::fs::set_permissions(&file.path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let t1 = t0 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(hosts.lookup_at("chmod.test", t1), None);
        assert!(hosts.refresh.lock().fingerprint.is_none());

        std::fs::set_permissions(&file.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let t2 = t1 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(
            hosts.lookup_at("chmod.test", t2).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
    }

    #[test]
    fn length_mismatch_during_read_skips_caching_fingerprint() {
        let file = TempHostsFile::new("10.0.0.1 mismatch.test\n");
        let hosts = SystemHosts::from_path(&file.path);
        let t0 = Instant::now();

        let fh = std::fs::File::open(&file.path).unwrap();
        let real_meta = fh.metadata().unwrap();
        {
            let mut state = hosts.refresh.lock();
            hosts.refresh_with_file(
                &mut state,
                t0,
                Ok((
                    fh,
                    FileMeta {
                        modified: real_meta.modified().ok(),
                        len: real_meta.len() + 10,
                    },
                )),
            );
        }
        assert_eq!(
            hosts.lookup_at("mismatch.test", t0).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
        assert!(
            hosts.refresh.lock().fingerprint.is_none(),
            "read length diverging from fstat length must not cache fingerprint"
        );
        assert_eq!(hosts.refresh.lock().read_count, 1);

        // Next due check re-reads and locks in the real fingerprint.
        let t1 = t0 + DEFAULT_REFRESH_INTERVAL;
        assert_eq!(
            hosts.lookup_at("mismatch.test", t1).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
        assert_eq!(hosts.refresh.lock().read_count, 2);
        assert!(hosts.refresh.lock().fingerprint.is_some());
    }

    #[test]
    fn missing_mtime_rereads_at_throttled_cadence() {
        let file = TempHostsFile::new("10.0.0.1 nomtime.test\n");
        let hosts = SystemHosts::from_path(&file.path);
        let t0 = Instant::now();

        {
            let fh = std::fs::File::open(&file.path).unwrap();
            let len = fh.metadata().unwrap().len();
            let mut state = hosts.refresh.lock();
            hosts.refresh_with_file(
                &mut state,
                t0,
                Ok((
                    fh,
                    FileMeta {
                        modified: None,
                        len,
                    },
                )),
            );
        }
        assert_eq!(hosts.refresh.lock().read_count, 1);
        assert!(hosts.refresh.lock().fingerprint.is_none());

        // Still throttled within 5s.
        assert_eq!(
            hosts
                .lookup_at("nomtime.test", t0 + Duration::from_secs(4))
                .as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
        assert_eq!(hosts.refresh.lock().read_count, 1);

        // When 5s elapse and mtime is still unavailable, it rereads.
        let t1 = t0 + DEFAULT_REFRESH_INTERVAL;
        {
            let fh = std::fs::File::open(&file.path).unwrap();
            let len = fh.metadata().unwrap().len();
            let mut state = hosts.refresh.lock();
            hosts.refresh_with_file(
                &mut state,
                t1,
                Ok((
                    fh,
                    FileMeta {
                        modified: None,
                        len,
                    },
                )),
            );
        }
        assert_eq!(hosts.refresh.lock().read_count, 2);
    }

    #[test]
    fn concurrent_lookups_run_single_refresh_without_blocking() {
        let file = TempHostsFile::new("10.0.0.1 shared.test\n");
        let hosts = Arc::new(SystemHosts::from_path(&file.path));
        let t0 = Instant::now();

        assert_eq!(
            hosts.lookup_at("shared.test", t0).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );

        // Update file on disk and pause the winning refresher before read().
        file.write("10.0.0.2 shared.test\n10.0.0.3 added.test\n");
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        *hosts.before_read.lock() = Some(Arc::new(move || {
            entered_tx.send(()).expect("signal entered");
            release_rx.lock().recv().expect("wait release");
        }));

        let t1 = t0 + DEFAULT_REFRESH_INTERVAL;
        let hosts_bg = Arc::clone(&hosts);
        let worker = std::thread::spawn(move || hosts_bg.lookup_at("shared.test", t1));

        // Wait until the worker holds the refresh lock and is paused in I/O.
        entered_rx.recv().expect("worker entered refresh");

        // Concurrent caller must NOT block on disk I/O and sees the previous snapshot.
        assert_eq!(
            hosts.lookup_at("shared.test", t1).as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
        assert_eq!(hosts.lookup_at("added.test", t1), None);

        // Release the worker and clear the hook.
        release_tx.send(()).expect("release worker");
        let worker_result = worker.join().expect("worker joined");
        *hosts.before_read.lock() = None;

        assert_eq!(worker_result.as_deref(), Some(&[ip("10.0.0.2")][..]));
        assert_eq!(
            hosts.lookup_at("added.test", t1).as_deref(),
            Some(&[ip("10.0.0.3")][..])
        );
        assert_eq!(
            hosts.refresh.lock().read_count,
            2,
            "concurrent due lookups must trigger only one refresh"
        );
    }

    #[test]
    fn parsing_comments_aliases_normalization_families_and_pattern_rejection() {
        let content = "\u{feff}\
            # Full-line comment\n\
            \n\
            127.0.0.1 localhost localhost.localdomain # inline comment\n\
            ::1 LOCALHOST. # IPv6 for same name with trailing dot\n\
            10.0.0.1 App.Example.COM. alias1.test#nospace-comment\n\
            2001:db8::1 app.example.com\n\
            10.0.0.2 app.example.com\n\
            10.0.0.1 app.example.com\n\
            not-an-ip bad.test\n\
            10.0.0.9 *.wild.test +.plus.test .dot.test * + . .. a..b trail..test ok.test\n\
        ";
        let trie = parse_hosts_content(content);

        // Preserves file order, combines IPv4 + IPv6, deduplicates exact repeats.
        assert_eq!(
            trie.search("localhost").map(AsRef::as_ref),
            Some(&[ip("127.0.0.1"), ip("::1")][..])
        );
        assert_eq!(
            trie.search("LOCALHOST.").map(AsRef::as_ref),
            Some(&[ip("127.0.0.1"), ip("::1")][..])
        );
        assert_eq!(
            trie.search("localhost.localdomain").map(AsRef::as_ref),
            Some(&[ip("127.0.0.1")][..])
        );
        assert_eq!(
            trie.search("app.example.com").map(AsRef::as_ref),
            Some(&[ip("10.0.0.1"), ip("2001:db8::1"), ip("10.0.0.2")][..])
        );
        assert_eq!(
            trie.search("APP.EXAMPLE.COM.").map(AsRef::as_ref),
            Some(&[ip("10.0.0.1"), ip("2001:db8::1"), ip("10.0.0.2")][..])
        );
        // Inline comment without preceding whitespace is stripped cleanly.
        assert_eq!(
            trie.search("alias1.test").map(AsRef::as_ref),
            Some(&[ip("10.0.0.1")][..])
        );
        // Malformed IP line skipped.
        assert!(trie.search("bad.test").is_none());
        // Valid token on same line as rejected wildcard/empty-label tokens still loads.
        assert_eq!(
            trie.search("ok.test").map(AsRef::as_ref),
            Some(&[ip("10.0.0.9")][..])
        );
        // Wildcard/pattern tokens and empty labels must never match anything.
        for rejected in [
            "a.wild.test",
            "wild.test",
            "a.plus.test",
            "plus.test",
            "a.dot.test",
            "dot.test",
            "a..b",
            "trail.test",
        ] {
            assert!(
                trie.search(rejected).is_none(),
                "rejected hosts token must not match '{rejected}'"
            );
        }
    }
}
