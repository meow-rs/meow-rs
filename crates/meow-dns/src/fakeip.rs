//! Fake-IP DNS mode: synthesise a stable IP per hostname so the tunnel can
//! match hostname-based rules against connections whose destination is just
//! an IP literal.
//!
//! Mirrors upstream Go mihomo (`component/fakeip/{pool,memory,cachefile,skipper}.go`)
//! with these concrete divergences:
//!
//! - Persistence backend is a JSON snapshot file (atomic write) instead of
//!   bbolt — meow-rs has no existing bolt dependency. The exposed
//!   semantics (per-family bucket, host↔ip bidirectional, cursor + cycle
//!   sentinel survive restart) are identical.
//! - `Skipper` uses our `DomainTrie` (which already supports `+.suffix`,
//!   `*.suffix`, exact match) for plain patterns, plus matcher closures for
//!   mihomo's `rule-set:` / `geosite:` domain-set imports.
//! - `fake-ip-filter` supports `blacklist`, `whitelist`, and ordered `rule`
//!   modes (`fake-ip-filter-mode`) with `fake-ip` / `real-ip` verdicts.
//!
//! Invariants preserved from upstream:
//! - `.0` (network), `.1` (gateway), `.2`, `.3` reserved; first allocatable
//!   is `network + 4`. Broadcast (`last`) is excluded.
//! - Effective pool capacity = `prefix_size − 4`.
//! - Sequential cursor wraps to `first` once it passes `last`, sets
//!   `cycle = true`, evicts the prior mapping at the cursor on every step
//!   after the first wrap.
//! - All public `Pool` operations are mutex-serialised.
//! - Host is lowercased before any cache or allocation work.

use meow_trie::DomainTrie;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use tracing::{debug, warn};

use ipnet::IpNet;
use lru::LruCache;

/// Shared per-snapshot-path state for single-writer ownership and persisting.
/// A config reload may build a new store on the same `fakeip-v4.json` while
/// the previous resolver generation is still alive; the owner id is checked
/// under `persist_lock` so an old generation's in-flight (or shutdown) write
/// can never rename over the new generation's snapshot.
struct PathState {
    owner: AtomicU32,
    persist_lock: Mutex<()>,
}

static NEXT_FILE_STORE_OWNER: AtomicU32 = AtomicU32::new(1);
static FILE_STORE_PATHS: LazyLock<Mutex<HashMap<PathBuf, Weak<PathState>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(component.as_os_str());
                }
            }
            _ => out.push(component.as_os_str()),
        }
    }
    out
}

/// Stable identity for a persistent store path, resolved once at construction:
/// relative paths are anchored to the current directory, the longest existing
/// ancestor is canonicalized (following symlinks like `/tmp -> /private/tmp`),
/// and the not-yet-existing remainder is normalized lexically. The key does not
/// change when `create_dir_all` later creates missing parent directories.
fn normalize_path_key(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let normalized = lexical_normalize(&absolute);
    let mut suffix = Vec::new();
    let mut current = normalized.as_path();
    loop {
        if let Ok(mut canonical) = current.canonicalize() {
            for part in suffix.into_iter().rev() {
                canonical.push(part);
            }
            return canonical;
        }
        let (Some(parent), Some(name)) = (current.parent(), current.file_name()) else {
            return normalized;
        };
        suffix.push(name.to_os_string());
        current = parent;
    }
}

fn path_state_for(path: &Path) -> Arc<PathState> {
    let key = normalize_path_key(path);
    let mut map = FILE_STORE_PATHS.lock();
    map.retain(|_, state| state.strong_count() > 0);
    if let Some(state) = map.get(&key).and_then(Weak::upgrade) {
        return state;
    }
    let state = Arc::new(PathState {
        owner: AtomicU32::new(0),
        persist_lock: Mutex::new(()),
    });
    map.insert(key, Arc::downgrade(&state));
    state
}

fn load_snapshot_locked(path: &Path) -> (Arc<PathState>, PersistedSnapshot) {
    let path_state = path_state_for(path);
    let snapshot = {
        let _write = path_state.persist_lock.lock();
        load_snapshot(path)
    };
    (path_state, snapshot)
}

/// Bidirectional host↔ip store backing a [`Pool`].
pub trait Store: Send + Sync {
    fn get_by_host(&self, host: &str) -> Option<IpAddr>;
    fn get_by_ip(&self, ip: IpAddr) -> Option<SmolStr>;
    /// Insert the host↔ip mapping in both directions atomically. A single
    /// method (rather than separate `put_by_host`/`put_by_ip`) so no caller
    /// can leave the two directions inconsistent or — for persistent stores —
    /// depend on a fragile call ordering for the dirty-flag flush.
    fn put(&self, host: &str, ip: IpAddr);
    fn del_by_ip(&self, ip: IpAddr);
    fn exists(&self, ip: IpAddr) -> bool;
    fn flush(&self);
    /// Freeze further mutations without blocking on disk I/O. Called on
    /// shutdown/retirement before the final persist is scheduled.
    fn freeze(&self) {}
    /// Persist any pending dirty state after [`Store::freeze`]. Runs off the
    /// async runtime when a final flush may block on fsync.
    fn persist_final(&self) -> io::Result<()> {
        Ok(())
    }
    /// Freeze further mutations and persist the final state. Called after
    /// DNS intake stopped and in-flight queries drained; errors are returned
    /// so shutdown can surface a failed fake-IP snapshot instead of hiding it.
    fn shutdown(&self) -> io::Result<()> {
        self.freeze();
        self.persist_final()
    }
    /// Claim the persistent backing path for this store generation. Called
    /// when a resolver generation is installed (not merely candidate-built).
    fn activate(&self) {}
    /// Persistence sentinels — used by `Pool::store_state` /
    /// `Pool::restore_state` to survive process restart. No-op for the
    /// in-memory store.
    fn put_state(&self, _offset: IpAddr, _cycle: bool) {}
    fn get_state(&self) -> Option<(IpAddr, bool)> {
        None
    }
    /// True if this store persists across restarts.
    fn is_persistent(&self) -> bool {
        false
    }
    /// The backing file for a persistent store, `None` for in-memory.
    /// Config reload keys fake-IP pool reuse on this (together with the
    /// prefix): two stores answering `is_persistent` but bound to
    /// different files are NOT the same state — carrying one into a
    /// resolver configured for the other path would keep writing the old
    /// file and never load the new one.
    fn persistent_path(&self) -> Option<&Path> {
        None
    }
}

// ----------------------------------------------------------------------------
// MemoryStore
// ----------------------------------------------------------------------------

/// Two-LRU in-memory store. Identical Size for both directions so eviction
/// pressure is symmetric. Both LRUs live under ONE mutex: they are always
/// read and written together (the reverse side is touched on every forward
/// hit to keep recency in sync), so a single lock halves the acquisitions
/// per fake-IP query and makes the paired updates atomic.
pub struct MemoryStore {
    inner: Mutex<MemoryInner>,
}

struct MemoryInner {
    by_host: LruCache<SmolStr, IpAddr>,
    by_ip: LruCache<IpAddr, SmolStr>,
    /// Pool capacity, enforced manually in `put`. The LRUs are constructed
    /// unbounded because `LruCache::new(cap)` preallocates the full hash
    /// table up front — for the default /16 fake-ip range that is two
    /// ~65k-slot tables charged at startup even if no query ever arrives.
    cap: usize,
}

impl MemoryStore {
    pub fn new(size: usize) -> Self {
        Self {
            inner: Mutex::new(MemoryInner {
                by_host: LruCache::unbounded(),
                by_ip: LruCache::unbounded(),
                cap: size.max(1),
            }),
        }
    }
}

impl Store for MemoryStore {
    fn get_by_host(&self, host: &str) -> Option<IpAddr> {
        let mut inner = self.inner.lock();
        let ip = *inner.by_host.get(host)?;
        // Touch the reverse side so both LRUs stay synchronised.
        let _ = inner.by_ip.get(&ip);
        Some(ip)
    }
    fn get_by_ip(&self, ip: IpAddr) -> Option<SmolStr> {
        let mut inner = self.inner.lock();
        let host = inner.by_ip.get(&ip).cloned()?;
        let _ = inner.by_host.get(&host);
        Some(host)
    }
    fn put(&self, host: &str, ip: IpAddr) {
        let mut inner = self.inner.lock();
        inner.by_host.put(SmolStr::from(host), ip);
        inner.by_ip.put(ip, SmolStr::from(host));
        // Manual cap enforcement (LRUs are unbounded — see `MemoryInner::cap`).
        // Evict the LRU pair from both directions so the two maps stay
        // consistent — bounded LRUs would evict each side independently.
        if inner.by_ip.len() > inner.cap {
            if let Some((evicted_ip, evicted_host)) = inner.by_ip.pop_lru() {
                // Compare-and-delete: only drop the forward entry while it
                // still points at the just-evicted ip. Same hazard as
                // `del_by_ip` — if `evicted_host` was since remapped to a
                // different address, the stale `by_ip` entry we're evicting
                // here must not destroy that live forward mapping.
                if inner.by_host.peek(&evicted_host) == Some(&evicted_ip) {
                    inner.by_host.pop(&evicted_host);
                }
            }
        }
        if inner.by_host.len() > inner.cap {
            if let Some((evicted_host, evicted_ip)) = inner.by_host.pop_lru() {
                // Mirror image of the guard above, for the reverse direction.
                if inner.by_ip.peek(&evicted_ip) == Some(&evicted_host) {
                    inner.by_ip.pop(&evicted_ip);
                }
            }
        }
    }
    fn del_by_ip(&self, ip: IpAddr) {
        let mut inner = self.inner.lock();
        if let Some(host) = inner.by_ip.pop(&ip) {
            // Compare-and-delete: only drop the forward entry while it still
            // points at `ip`. A stale reverse entry (host since remapped to a
            // different address) must not destroy the host's live mapping.
            if inner.by_host.peek(&host) == Some(&ip) {
                inner.by_host.pop(&host);
            }
        }
    }
    fn exists(&self, ip: IpAddr) -> bool {
        self.inner.lock().by_ip.contains(&ip)
    }
    fn flush(&self) {
        let mut inner = self.inner.lock();
        inner.by_host.clear();
        inner.by_ip.clear();
    }
}

// ----------------------------------------------------------------------------
// FileStore — JSON snapshot persistence
// ----------------------------------------------------------------------------

#[derive(Default, Serialize, Deserialize)]
struct PersistedSnapshot {
    /// host → ip (canonical direction). Reverse is rebuilt on load.
    entries: HashMap<String, IpAddr>,
    /// Cursor sentinel: last-allocated IP (offset), and whether the pool has
    /// wrapped at least once.
    offset: Option<IpAddr>,
    cycle: bool,
}

/// JSON-backed persistent store. One file per address family — the caller
/// supplies the path (e.g. `<workdir>/fakeip-v4.json`).
///
/// Writes are atomic via `tmp + rename`. The in-memory copy is the source of
/// truth between flushes; mutations set a dirty flag and a background tokio
/// task batches the persist after a 1 s debounce so a burst of allocations
/// from a startup-storm hits the disk once. On `Drop` (process shutdown) we
/// do one final synchronous flush so SIGTERM during the debounce window
/// doesn't lose data.
pub struct FileStore {
    path: PathBuf,
    path_state: Arc<PathState>,
    state: Arc<Mutex<PersistedSnapshot>>,
    /// In-memory reverse map rebuilt from `state.entries` at load time and
    /// kept in sync on mutation. Kept separate so `Store::get_by_ip` is O(1).
    reverse: Mutex<HashMap<IpAddr, SmolStr>>,
    dirty: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
    /// Handle to the background debounce-flush task, aborted on drop so the
    /// task (which parks forever on `notify.notified()` and holds `Arc` clones
    /// of `state`/`dirty`/`notify`) does not outlive the store.
    flush_task: Option<tokio::task::JoinHandle<()>>,
    /// Serializes mutations with shutdown/persist: mutators take a read lock
    /// and check `closed`; shutdown takes the write lock, marks `closed`, and
    /// snapshots so no mutation can race past the final persist.
    lifecycle: RwLock<()>,
    closed: Arc<AtomicBool>,
    /// Unique generation id for single-writer ownership of `path_state.owner`.
    owner_id: u32,
    activated: Arc<AtomicBool>,
}

impl FileStore {
    /// Open (or create) the file. Corrupt JSON is treated as "empty" with a
    /// warn — we never refuse to start because of a bad snapshot.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let (path_state, snapshot) = load_snapshot_locked(&path);
        Ok(Self::from_snapshot(path, path_state, snapshot, true))
    }

    /// Async opener for Tokio config-load paths. Snapshot read and JSON parse
    /// run on the blocking pool because this store keeps a sync API for tests
    /// and non-Tokio callers.
    pub async fn open_async(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_with(path.into(), true).await
    }

    /// Candidate-building opener: ownership of the backing file is not
    /// claimed until the resolver generation is installed or the pool is
    /// mutated. A candidate config rejected before commit therefore cannot
    /// steal persistence from the live generation.
    pub async fn open_deferred_async(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_with(path.into(), false).await
    }

    async fn open_with(path: PathBuf, active: bool) -> io::Result<Self> {
        let (path_state, snapshot) = tokio::task::spawn_blocking({
            let path = path.clone();
            move || load_snapshot_locked(&path)
        })
        .await
        .map_err(|e| io::Error::other(format!("fakeip snapshot load task failed: {e}")))?;
        Ok(Self::from_snapshot(path, path_state, snapshot, active))
    }

    fn from_snapshot(
        path: PathBuf,
        path_state: Arc<PathState>,
        snapshot: PersistedSnapshot,
        active: bool,
    ) -> Self {
        let reverse = snapshot
            .entries
            .iter()
            .map(|(h, ip)| (*ip, SmolStr::from(h.as_str())))
            .collect();

        let state = Arc::new(Mutex::new(snapshot));
        let dirty = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(tokio::sync::Notify::new());
        let closed = Arc::new(AtomicBool::new(false));
        let activated = Arc::new(AtomicBool::new(active));
        let owner_id = NEXT_FILE_STORE_OWNER.fetch_add(1, Ordering::Relaxed);
        if active {
            path_state.owner.store(owner_id, Ordering::Release);
        }

        let flush_task = Self::spawn_flush_task(
            path.clone(),
            Arc::clone(&path_state),
            owner_id,
            Arc::clone(&state),
            Arc::clone(&dirty),
            Arc::clone(&notify),
            Arc::clone(&closed),
            Arc::clone(&activated),
        );

        Self {
            path,
            path_state,
            state,
            reverse: Mutex::new(reverse),
            dirty,
            notify,
            flush_task: Some(flush_task),
            lifecycle: RwLock::new(()),
            closed,
            owner_id,
            activated,
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared state handles for the flush task"
    )]
    fn spawn_flush_task(
        path: PathBuf,
        path_state: Arc<PathState>,
        owner_id: u32,
        state: Arc<Mutex<PersistedSnapshot>>,
        dirty: Arc<AtomicBool>,
        notify: Arc<tokio::sync::Notify>,
        closed: Arc<AtomicBool>,
        activated: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        const DEBOUNCE: std::time::Duration = std::time::Duration::from_secs(1);
        const FAILURE_RETRY: std::time::Duration = std::time::Duration::from_secs(5);
        const MAX_FAILURE_RETRY: std::time::Duration = std::time::Duration::from_secs(60);
        tokio::spawn(async move {
            let mut failure_retry = FAILURE_RETRY;
            loop {
                notify.notified().await;
                // Debounce: wait for more mutations to settle.
                tokio::time::sleep(DEBOUNCE).await;

                while dirty.load(Ordering::Acquire)
                    && !closed.load(Ordering::Acquire)
                    && activated.load(Ordering::Acquire)
                    && path_state.owner.load(Ordering::Acquire) == owner_id
                {
                    let block_path = path.clone();
                    let state = Arc::clone(&state);
                    let block_dirty = Arc::clone(&dirty);
                    let path_state = Arc::clone(&path_state);
                    let closed = Arc::clone(&closed);
                    let activated = Arc::clone(&activated);
                    let result = tokio::task::spawn_blocking(move || -> io::Result<()> {
                        // Snapshot, owner check and clear `dirty` all happen
                        // while holding the per-path persist lock: activation
                        // and shutdown take the same lock, so a rename from an
                        // old generation can never land after a new owner.
                        let _write = path_state.persist_lock.lock();
                        if closed.load(Ordering::Acquire)
                            || !activated.load(Ordering::Acquire)
                            || path_state.owner.load(Ordering::Acquire) != owner_id
                        {
                            return Ok(());
                        }
                        if !block_dirty.swap(false, Ordering::AcqRel) {
                            return Ok(());
                        }
                        let snap = {
                            let s = state.lock();
                            serialise(&s)
                        };
                        match persist_to_file(&block_path, &snap) {
                            Ok(()) => Ok(()),
                            Err(e) => {
                                // Keep the state dirty so shutdown/future
                                // flushes retry instead of silently losing it.
                                block_dirty.store(true, Ordering::Release);
                                Err(e)
                            }
                        }
                    })
                    .await;
                    match result {
                        Ok(Ok(())) => {
                            failure_retry = FAILURE_RETRY;
                            if dirty.load(Ordering::Acquire) {
                                tokio::time::sleep(DEBOUNCE).await;
                            }
                        }
                        Ok(Err(e)) => {
                            warn!("fakeip: persist {} failed: {}", path.display(), e);
                            tokio::time::sleep(failure_retry).await;
                            failure_retry = (failure_retry * 2).min(MAX_FAILURE_RETRY);
                        }
                        Err(e) => {
                            warn!("fakeip: persist {} task failed: {}", path.display(), e);
                            tokio::time::sleep(failure_retry).await;
                            failure_retry = (failure_retry * 2).min(MAX_FAILURE_RETRY);
                        }
                    }
                }
            }
        })
    }

    fn claim_if_needed(&self) {
        if self.activated.load(Ordering::Acquire) || self.closed.load(Ordering::Acquire) {
            return;
        }
        // Every disk write checks `is_owner()` while holding `persist_lock`,
        // so flipping ownership atomically here never blocks a Tokio worker
        // on in-flight fsync while still preventing an old rename from landing
        // after a new generation's write.
        if !self.activated.swap(true, Ordering::AcqRel) {
            self.path_state
                .owner
                .store(self.owner_id, Ordering::Release);
            self.notify.notify_one();
        }
    }

    fn is_owner(&self) -> bool {
        self.activated.load(Ordering::Acquire)
            && self.path_state.owner.load(Ordering::Acquire) == self.owner_id
    }

    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
        if self.is_owner() {
            self.notify.notify_one();
        }
    }

    fn begin_mutation(&self) -> Option<parking_lot::RwLockReadGuard<'_, ()>> {
        let life = self.lifecycle.read();
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        // Keep in-memory forward/reverse tables consistent until `freeze()`
        // even if a replacement generation already claimed disk ownership of
        // the same file during reload; disk persistence remains gated on
        // `is_owner()`.
        self.claim_if_needed();
        Some(life)
    }

    fn persist_dirty_locked(&self) -> io::Result<()> {
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let snap = serialise(&self.state.lock());
        match persist_to_file(&self.path, &snap) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.dirty.store(true, Ordering::Release);
                Err(e)
            }
        }
    }

    /// Freeze mutations and stop the debounce task without touching the disk.
    fn freeze_inner(&self) {
        let _life = self.lifecycle.write();
        self.closed.store(true, Ordering::Release);
        // Stop the debounce loop first; an already-running blocking persist
        // is serialized with `persist_final_inner` by the shared path lock.
        if let Some(handle) = &self.flush_task {
            handle.abort();
        }
    }

    /// Persist the post-freeze snapshot if this generation still owns its
    /// path. The shared path lock orders the owner check with activation of a
    /// replacement generation and with debounce writes.
    fn persist_final_inner(&self) -> io::Result<()> {
        if !self.activated.load(Ordering::Acquire) {
            return Ok(());
        }
        let _write = self.path_state.persist_lock.lock();
        if !self.is_owner() {
            return Ok(());
        }
        // A prior failed shutdown leaves dirty set; calling shutdown again
        // (or Drop after it) retries instead of masking the failure.
        self.persist_dirty_locked()
    }

    fn shutdown_inner(&self) -> io::Result<()> {
        self.freeze_inner();
        self.persist_final_inner()
    }

    /// Claim single-writer ownership for this store's path. Called when the
    /// owning resolver generation is installed/published.
    pub fn activate(&self) {
        let _life = self.lifecycle.read();
        self.claim_if_needed();
    }

    fn release_owner(&self) {
        if !self.activated.load(Ordering::Acquire) {
            return;
        }
        let _ = self.path_state.owner.compare_exchange(
            self.owner_id,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

impl Drop for FileStore {
    fn drop(&mut self) {
        if let Err(e) = self.shutdown_inner() {
            warn!(
                "fakeip: final persist {} failed: {}",
                self.path.display(),
                e
            );
        }
        self.release_owner();
    }
}

fn load_snapshot(path: &Path) -> PersistedSnapshot {
    if !path.exists() {
        return PersistedSnapshot::default();
    }
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<PersistedSnapshot>(&bytes).unwrap_or_else(|e| {
            warn!(
                "fakeip: corrupt snapshot {} ({}); starting fresh",
                path.display(),
                e
            );
            PersistedSnapshot::default()
        }),
        Err(e) => {
            warn!(
                "fakeip: cannot read {} ({}); starting fresh",
                path.display(),
                e
            );
            PersistedSnapshot::default()
        }
    }
}

fn persist_to_file(path: &Path, snap: &PersistedSnapshot) -> io::Result<()> {
    // Unique scratch per call — the shutdown/drop flush can overlap the
    // background task's in-flight persist, and a shared tmp would let one
    // writer's rename publish the other's splice (issue #543 review).
    // Also sweep leftovers orphaned by a crash between create and rename
    // (issue #621) — cheap here, once per persist.
    meow_common::fs_util::sweep_scratch_siblings(path, meow_common::fs_util::SCRATCH_STALE_AGE);
    let tmp = scratch_path(path);
    let result = (|| -> io::Result<()> {
        let bytes = serde_json::to_vec(snap).map_err(io::Error::other)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        // File durability before the atomic rename; the parent-directory
        // fsync below makes the rename itself durable.
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        // The snapshot is already atomically visible at `path`; a parent-dir
        // fsync failure (e.g. unreadable but writable dir, or a FUSE/overlay
        // filesystem returning EPERM for directory fsync) must not mark the
        // store dirty and trigger an endless rewrite loop.
        if let Err(e) = sync_parent_dir(path) {
            warn!(
                "fakeip: snapshot {} renamed but parent directory fsync failed: {e}",
                path.display()
            );
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = match fs::File::open(parent) {
        Ok(dir) => dir,
        // Some filesystems (and non-directory target paths) do not support
        // opening/fsyncing a directory; the file's own fsync + rename already
        // landed the snapshot there.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            return Ok(())
        }
        Err(e) => return Err(e),
    };
    match dir.sync_all() {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(not(unix))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "caller handles io::Result uniformly across unix and non-unix"
)]
fn sync_parent_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

fn scratch_path(path: &Path) -> PathBuf {
    // Same unique-suffix scheme as `meow-config::unique_scratch_path`;
    // `AtomicU` resolves to AtomicU32 where 64-bit atomics are missing.
    static COUNTER: meow_common::atomic::AtomicU = meow_common::atomic::AtomicU::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{}.{}.tmp", std::process::id(), n));
    PathBuf::from(name)
}

impl Store for FileStore {
    fn get_by_host(&self, host: &str) -> Option<IpAddr> {
        self.state.lock().entries.get(host).copied()
    }
    fn get_by_ip(&self, ip: IpAddr) -> Option<SmolStr> {
        self.reverse.lock().get(&ip).cloned()
    }
    fn put(&self, host: &str, ip: IpAddr) {
        let Some(_life) = self.begin_mutation() else {
            return;
        };
        self.reverse.lock().insert(ip, SmolStr::from(host));
        let mut s = self.state.lock();
        s.entries.insert(host.to_string(), ip);
        drop(s);
        self.mark_dirty();
    }
    fn del_by_ip(&self, ip: IpAddr) {
        let Some(_life) = self.begin_mutation() else {
            return;
        };
        let host = self.reverse.lock().remove(&ip);
        if let Some(host) = host {
            let mut s = self.state.lock();
            // Compare-and-delete — see `MemoryStore::del_by_ip`. Only mark
            // dirty when `entries` (the persisted map) actually changes —
            // `reverse` is a non-persisted in-memory rebuild aid, so a stale
            // hit there must not trigger a debounced rewrite of an
            // unchanged snapshot.
            let removed = if s.entries.get(host.as_str()) == Some(&ip) {
                s.entries.remove(host.as_str());
                true
            } else {
                false
            };
            drop(s);
            if removed {
                self.mark_dirty();
            }
        }
    }
    fn exists(&self, ip: IpAddr) -> bool {
        self.reverse.lock().contains_key(&ip)
    }
    fn freeze(&self) {
        self.freeze_inner();
    }
    fn persist_final(&self) -> io::Result<()> {
        self.persist_final_inner()
    }
    fn flush(&self) {
        let Some(_life) = self.begin_mutation() else {
            return;
        };
        self.reverse.lock().clear();
        let mut s = self.state.lock();
        s.entries.clear();
        s.offset = None;
        s.cycle = false;
        drop(s);
        self.mark_dirty();
    }
    fn put_state(&self, offset: IpAddr, cycle: bool) {
        let Some(_life) = self.begin_mutation() else {
            return;
        };
        let mut s = self.state.lock();
        s.offset = Some(offset);
        s.cycle = cycle;
        drop(s);
        self.mark_dirty();
    }
    fn get_state(&self) -> Option<(IpAddr, bool)> {
        let s = self.state.lock();
        s.offset.map(|o| (o, s.cycle))
    }
    fn is_persistent(&self) -> bool {
        true
    }
    fn persistent_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
    fn activate(&self) {
        self.claim_if_needed();
    }
}

fn serialise(s: &PersistedSnapshot) -> PersistedSnapshot {
    PersistedSnapshot {
        entries: s.entries.clone(),
        offset: s.offset,
        cycle: s.cycle,
    }
}

// ----------------------------------------------------------------------------
// Pool — IP allocator
// ----------------------------------------------------------------------------

/// IPv4 / IPv6 fake-IP allocator. One per address family.
pub struct Pool {
    /// Network containing the pool (e.g. `198.18.0.0/16`).
    ipnet: IpNet,
    /// network + 1 — excluded from allocation, exposed as gateway.
    gateway: IpAddr,
    /// First allocatable: network + 4.
    first: IpAddr,
    /// Last address in the prefix (broadcast for v4) — excluded.
    last: IpAddr,
    inner: Mutex<PoolInner>,
    store: Arc<dyn Store>,
}

struct PoolInner {
    /// Last-allocated IP. The next allocation is `next_addr(offset)`.
    /// Initialised to `first.prev()` so the first allocation lands on `first`.
    offset: IpAddr,
    /// True once the cursor has wrapped past `last` at least once.
    /// While `cycle == true`, every allocation evicts the prior mapping at
    /// the cursor (LRU-style oldest-first eviction).
    cycle: bool,
    /// Set by `shutdown` while holding the pool mutex. Existing mappings stay
    /// readable, but no new lookup may allocate/mutate after freeze.
    closed: bool,
}

impl Pool {
    /// Build a new pool over `prefix`. `store` is either a [`MemoryStore`] or
    /// a [`FileStore`]; the pool only sees the [`Store`] trait.
    pub fn new(prefix: IpNet, store: Arc<dyn Store>) -> Result<Self, PoolError> {
        let (gateway, first, last) = anchor_addrs(&prefix)?;

        // Initial offset = first.prev() so the first call to `get` produces `first`.
        let mut initial_offset = prev_addr(first);
        let mut initial_cycle = false;
        if let Some((stored_offset, stored_cycle)) = store.get_state() {
            // Validate the persisted offset lies within the range.
            if contained_in_range(stored_offset, first, last) {
                initial_offset = stored_offset;
                initial_cycle = stored_cycle;
            } else {
                warn!(
                    "fakeip: persisted offset {} outside range; resetting",
                    stored_offset
                );
            }
        }

        Ok(Self {
            ipnet: prefix,
            gateway,
            first,
            last,
            inner: Mutex::new(PoolInner {
                offset: initial_offset,
                cycle: initial_cycle,
                closed: false,
            }),
            store,
        })
    }

    /// Lookup or allocate a fake IP for `host`. Lowercases the host before
    /// any work — callers may pass mixed-case. After [`Self::shutdown`] an
    /// already-mapped host still resolves, but a new host returns `None`
    /// instead of mutating an already-finalized snapshot.
    pub fn lookup(&self, host: &str) -> Option<IpAddr> {
        let host = host.to_ascii_lowercase();
        // Hold the pool mutex across BOTH the store read and the allocation
        // (mirrors upstream Go mihomo, whose `Pool.Lookup` holds `p.mux`
        // across the store read and `p.get()`). A check-then-act gap here
        // lets two concurrent lookups for the same unmapped host both miss
        // and both allocate — burning two pool addresses and, once the
        // cursor later wraps onto the orphaned first address, destroying
        // the host's live forward mapping via `del_by_ip` (issue #434).
        let mut inner = self.inner.lock();
        if let Some(existing) = self.store.get_by_host(&host) {
            return Some(existing);
        }
        if inner.closed {
            return None;
        }
        Some(self.allocate(&mut inner, &host))
    }

    /// Reverse lookup: host that `ip` was allocated to, if any. Excludes
    /// the gateway and broadcast addresses — they are not real allocations.
    pub fn look_back(&self, ip: IpAddr) -> Option<SmolStr> {
        if ip == self.gateway || ip == self.last {
            return None;
        }
        self.store.get_by_ip(ip)
    }

    /// True if `ip` is within the pool range AND has an active allocation
    /// (matches upstream `IsFakeIP`). Gateway and broadcast are excluded.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        if !self.ipnet.contains(&ip) {
            return false;
        }
        if ip == self.gateway || ip == self.last {
            return false;
        }
        self.store.exists(ip)
    }

    /// True if `ip` lies within the pool prefix (looser than `is_fake_ip`).
    pub fn in_range(&self, ip: IpAddr) -> bool {
        self.ipnet.contains(&ip)
    }

    pub fn gateway(&self) -> IpAddr {
        self.gateway
    }
    pub fn broadcast(&self) -> IpAddr {
        self.last
    }
    pub fn ipnet(&self) -> IpNet {
        self.ipnet
    }

    /// Whether the backing store persists across restarts (`FileStore`)
    /// or is memory-only (`MemoryStore`). Pool reuse on config reload is
    /// keyed on the stronger [`Pool::store_path`] identity — a pool must
    /// not be carried into a resolver generation whose `store-fake-ip`
    /// flag flipped or whose persistent backing file moved.
    pub fn is_persistent(&self) -> bool {
        self.store.is_persistent()
    }

    /// The backing file of a persistent pool, `None` for an in-memory
    /// one. Stronger than [`Pool::is_persistent`] for reuse decisions:
    /// two persistent pools on *different* files hold different state.
    pub fn store_path(&self) -> Option<&Path> {
        self.store.persistent_path()
    }

    /// Freeze pool mutations and the backing store without blocking on disk
    /// I/O. Used before scheduling a final persist off the async runtime.
    pub(crate) fn freeze(&self) {
        // Hold the pool mutex across the freeze so no allocation can be
        // partway through its del_by_ip/put/put_state sequence.
        let mut inner = self.inner.lock();
        inner.closed = true;
        self.store.freeze();
    }

    /// Persist the post-freeze snapshot (no-op for memory stores or for a
    /// generation whose path is no longer owned).
    pub(crate) fn persist_final(&self) -> std::io::Result<()> {
        self.store.persist_final()
    }

    /// Freeze further store mutations and persist the final snapshot.
    pub fn shutdown(&self) -> std::io::Result<()> {
        self.freeze();
        self.persist_final()
    }

    /// Claim persistent-path ownership for this pool's store generation.
    pub fn activate_persistence(&self) {
        self.store.activate();
    }

    /// Clear every allocation. Subsequent `lookup` calls start fresh from `first`.
    pub fn flush(&self) {
        let mut inner = self.inner.lock();
        if inner.closed {
            return;
        }
        self.store.flush();
        inner.offset = prev_addr(self.first);
        inner.cycle = false;
        if self.store.is_persistent() {
            self.store.put_state(inner.offset, inner.cycle);
        }
    }

    /// Allocate the next cursor address for `host`. The caller must hold the
    /// pool mutex (`self.inner`) and pass the guard's contents in — taking
    /// the lock here, after `lookup`'s store read released it, is exactly
    /// the race window of issue #434.
    fn allocate(&self, inner: &mut PoolInner, host: &str) -> IpAddr {
        // Advance cursor.
        let mut candidate = next_addr(inner.offset);
        if !addr_less(candidate, self.last) {
            // Wrapped past the broadcast — reset and mark cycle.
            inner.cycle = true;
            candidate = self.first;
        }
        if inner.cycle || self.store.exists(candidate) {
            // Evict the prior mapping at the cursor (LRU-style oldest-first).
            self.store.del_by_ip(candidate);
        }
        self.store.put(host, candidate);
        inner.offset = candidate;
        if self.store.is_persistent() {
            self.store.put_state(inner.offset, inner.cycle);
        }
        debug!("fakeip: allocated {} → {}", host, candidate);
        candidate
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PoolError {
    #[error("fakeip prefix '{prefix}' is too small: at least 4 host addresses required")]
    PrefixTooSmall { prefix: IpNet },
    #[error("fakeip prefix '{prefix}' could not derive anchor addresses")]
    InvalidPrefix { prefix: IpNet },
}

// ----------------------------------------------------------------------------
// Address arithmetic helpers
// ----------------------------------------------------------------------------

/// Returns (gateway, first allocatable, last/broadcast).
fn anchor_addrs(prefix: &IpNet) -> Result<(IpAddr, IpAddr, IpAddr), PoolError> {
    match (prefix.network(), prefix.broadcast()) {
        (IpAddr::V4(net), IpAddr::V4(last)) => {
            let net_n = u32::from(net);
            let last_n = u32::from(last);
            // Need gateway (net+1), reserved (net+2, net+3), at least one
            // allocatable host (first = net+4), and broadcast (last > first).
            // Checked difference avoids wrapping top-of-space prefixes like
            // `255.255.255.252/30` to `0.0.0.0`.
            if last_n.saturating_sub(net_n) < 5 {
                return Err(PoolError::PrefixTooSmall { prefix: *prefix });
            }
            Ok((
                IpAddr::V4(Ipv4Addr::from(net_n + 1)),
                IpAddr::V4(Ipv4Addr::from(net_n + 4)),
                IpAddr::V4(last),
            ))
        }
        (IpAddr::V6(net), IpAddr::V6(last)) => {
            let net_n = u128::from(net);
            let last_n = u128::from(last);
            if last_n.saturating_sub(net_n) < 5 {
                return Err(PoolError::PrefixTooSmall { prefix: *prefix });
            }
            Ok((
                IpAddr::V6(Ipv6Addr::from(net_n + 1)),
                IpAddr::V6(Ipv6Addr::from(net_n + 4)),
                IpAddr::V6(last),
            ))
        }
        _ => Err(PoolError::InvalidPrefix { prefix: *prefix }),
    }
}

fn next_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let n: u32 = v4.into();
            IpAddr::V4(Ipv4Addr::from(n.wrapping_add(1)))
        }
        IpAddr::V6(v6) => {
            let n: u128 = v6.into();
            IpAddr::V6(Ipv6Addr::from(n.wrapping_add(1)))
        }
    }
}

fn prev_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let n: u32 = v4.into();
            IpAddr::V4(Ipv4Addr::from(n.wrapping_sub(1)))
        }
        IpAddr::V6(v6) => {
            let n: u128 = v6.into();
            IpAddr::V6(Ipv6Addr::from(n.wrapping_sub(1)))
        }
    }
}

fn addr_less(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => u32::from(a) < u32::from(b),
        (IpAddr::V6(a), IpAddr::V6(b)) => u128::from(a) < u128::from(b),
        _ => false,
    }
}

fn contained_in_range(ip: IpAddr, first: IpAddr, last: IpAddr) -> bool {
    !addr_less(ip, first) && addr_less(ip, last)
}

// ----------------------------------------------------------------------------
// Skipper — fake-ip-filter / fake-ip-filter-mode
// ----------------------------------------------------------------------------

/// Filter mode: BlackList (default) bypasses fake-ip when the host matches;
/// WhiteList bypasses when it does NOT match; Rule evaluates ordered rules
/// top-to-bottom and applies the first matching action (`fake-ip` / `real-ip`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SkipperMode {
    #[default]
    BlackList,
    WhiteList,
    Rule,
}

/// Verdict applied when a rule in `fake-ip-filter-mode: rule` matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipperAction {
    /// Synthesize a fake IP (`fake-ip`).
    FakeIp,
    /// Bypass fake-IP synthesis and resolve normally (`real-ip`).
    RealIp,
}

/// One ordered rule in `fake-ip-filter-mode: rule`.
pub struct SkipperRule {
    pub matcher: DomainMatcher,
    pub action: SkipperAction,
}

/// Predicate for one `rule-set:` / `geosite:` entry in `fake-ip-filter`.
/// Holds the provider/DB handle itself so refreshes are observed without
/// rebuilding the skipper.
pub type DomainMatcher = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Decides whether a hostname should bypass fake-IP synthesis and resolve
/// normally instead.
pub struct Skipper {
    trie: DomainTrie<()>,
    /// Domain-set matchers (`rule-set:` / `geosite:`) evaluated alongside
    /// the trie; any match counts as a filter match.
    matchers: Vec<DomainMatcher>,
    /// Ordered rules evaluated top-to-bottom in `SkipperMode::Rule`.
    rules: Vec<SkipperRule>,
    mode: SkipperMode,
    /// `+.*` covers any single-label apex and all its subdomains.
    match_all: bool,
    /// True if no patterns/rules were configured. WhiteList with an empty trie
    /// is a foot-gun (would bypass everything) — we treat empty WhiteList as
    /// "skip nothing" and emit a warn at construction time.
    empty: bool,
}

impl Skipper {
    pub fn new(patterns: &[String], mode: SkipperMode) -> Self {
        Self::with_matchers(patterns, mode, Vec::new())
    }

    /// Build a rule-mode skipper (`fake-ip-filter-mode: rule`). Rules are
    /// evaluated top-to-bottom and the first match decides `FakeIp` vs
    /// `RealIp`; an unmatched host defaults to `FakeIp` (returns `false`,
    /// matching upstream mihomo `component/fakeip/skipper.go`).
    pub fn from_rules(rules: Vec<SkipperRule>) -> Self {
        let empty = rules.is_empty();
        Self {
            trie: DomainTrie::new(),
            matchers: Vec::new(),
            rules,
            mode: SkipperMode::Rule,
            match_all: false,
            empty,
        }
    }

    /// Build a skipper from plain domain patterns plus already-compiled
    /// domain-set matchers (mihomo `parseDomain` parity). Blacklist mode
    /// skips when either source matches; whitelist mode skips when neither
    /// does.
    pub fn with_matchers(
        patterns: &[String],
        mode: SkipperMode,
        matchers: Vec<DomainMatcher>,
    ) -> Self {
        let mut trie: DomainTrie<()> = DomainTrie::new();
        let mut inserted = 0usize;
        let mut match_all = false;
        for raw in patterns {
            let pat = raw.trim();
            if pat.is_empty() {
                continue;
            }
            // mihomo's `+.` adds both an apex and its subdomains; with
            // the single-label wildcard apex, `+.*` therefore covers every
            // domain depth. Keep bare `*` distinct from this suffix form.
            if pat == "+.*" {
                match_all = true;
                inserted += 1;
                continue;
            }
            // Entries go in as written, matching upstream fake-ip-filter's
            // DomainSet semantics: a plain `example.com` is an EXACT match
            // only (NOT a suffix), `+.` covers the root plus any-depth
            // subdomains, `*.` covers exactly one label, `.` covers
            // subdomains at any depth excluding the root.
            if trie.insert(pat, ()) {
                inserted += 1;
            } else {
                warn!("fakeip: skipper ignoring unparsable pattern '{}'", raw);
            }
        }
        trie.seal();
        let empty = inserted == 0 && matchers.is_empty();
        if empty && mode == SkipperMode::WhiteList {
            warn!(
                "fakeip: fake-ip-filter-mode=whitelist with empty filter bypasses ALL hosts; \
                 treating as 'skip nothing' instead"
            );
        }
        Self {
            trie,
            matchers,
            rules: Vec::new(),
            mode,
            match_all,
            empty,
        }
    }

    /// True if `host` should bypass fake-IP and go to a real resolver.
    pub fn should_skip(&self, host: &str) -> bool {
        if self.empty {
            // Empty filter ⇒ never skip (BlackList / unmatched Rule default).
            return false;
        }
        // Normalize surrounding whitespace and trailing DNS root dots once so
        // every matcher arm observes the same canonical domain spelling.
        let host = host.trim().trim_end_matches('.');
        if self.mode == SkipperMode::Rule {
            let normalized: std::borrow::Cow<'_, str> =
                if host.bytes().any(|b| b.is_ascii_uppercase()) {
                    std::borrow::Cow::Owned(host.to_ascii_lowercase())
                } else {
                    std::borrow::Cow::Borrowed(host)
                };
            for rule in &self.rules {
                if (rule.matcher)(&normalized) {
                    return rule.action == SkipperAction::RealIp;
                }
            }
            return false;
        }
        // An empty or root-only name is never a filter hit: `match_all` and
        // `DomainTrie::search` already exclude it, but a `NOT` or
        // `DOMAIN-REGEX,.*` matcher would read the raw input as a match.
        if host.is_empty() {
            return matches!(self.mode, SkipperMode::WhiteList);
        }
        let matched = self.match_all
            || self.trie.search(host).is_some()
            || self.matchers.iter().any(|matcher| matcher(host));
        match self.mode {
            SkipperMode::BlackList => matched,
            SkipperMode::WhiteList => !matched,
            SkipperMode::Rule => unreachable!(),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn make_pool_v4() -> Pool {
        let net = IpNet::from_str("198.18.0.0/16").unwrap();
        Pool::new(net, Arc::new(MemoryStore::new(1024))).unwrap()
    }

    #[test]
    fn memory_store_caps_at_size_with_paired_eviction() {
        let s = MemoryStore::new(4);
        for i in 0..10u8 {
            let key = format!("h{i}.example");
            s.put(&key, IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)));
        }
        // Oldest entries evicted from BOTH directions...
        assert!(s.get_by_host("h0.example").is_none());
        assert!(s
            .get_by_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)))
            .is_none());
        // ...newest present in both.
        assert_eq!(
            s.get_by_host("h9.example"),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)))
        );
        assert_eq!(
            s.get_by_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)))
                .as_deref(),
            Some("h9.example")
        );
    }

    #[test]
    fn anchors_v4() {
        let net = IpNet::from_str("198.18.0.0/16").unwrap();
        let (gw, first, last) = anchor_addrs(&net).unwrap();
        assert_eq!(gw, IpAddr::from_str("198.18.0.1").unwrap());
        assert_eq!(first, IpAddr::from_str("198.18.0.4").unwrap());
        assert_eq!(last, IpAddr::from_str("198.18.255.255").unwrap());
    }

    #[test]
    fn anchors_v6() {
        let net = IpNet::from_str("fc00::/64").unwrap();
        let (gw, first, _last) = anchor_addrs(&net).unwrap();
        assert_eq!(gw, IpAddr::from_str("fc00::1").unwrap());
        assert_eq!(first, IpAddr::from_str("fc00::4").unwrap());
    }

    #[test]
    fn anchors_too_small() {
        // /30 has 4 addresses total (0,1,2,3): first would be .4, past broadcast.
        let net = IpNet::from_str("192.0.2.0/30").unwrap();
        assert!(matches!(
            anchor_addrs(&net),
            Err(PoolError::PrefixTooSmall { .. })
        ));
    }

    #[test]
    fn allocate_first_is_first_addr() {
        let pool = make_pool_v4();
        let ip = pool.lookup("example.com").unwrap();
        assert_eq!(ip, IpAddr::from_str("198.18.0.4").unwrap());
    }

    #[test]
    fn allocate_distinct_hosts_distinct_ips() {
        let pool = make_pool_v4();
        let a = pool.lookup("example.com").unwrap();
        let b = pool.lookup("other.test").unwrap();
        assert_ne!(a, b);
        assert_eq!(b, IpAddr::from_str("198.18.0.5").unwrap());
    }

    #[test]
    fn allocate_idempotent_per_host() {
        let pool = make_pool_v4();
        let a = pool.lookup("Example.COM").unwrap();
        let b = pool.lookup("example.com").unwrap();
        assert_eq!(a, b, "lookup must lowercase before keying");
    }

    #[test]
    fn concurrent_lookup_same_host_allocates_once() {
        // Issue #434: two workers racing on the same unmapped host must not
        // both allocate. With the store read and the allocation serialised
        // under the pool mutex, every thread gets the same IP and exactly
        // one pool address is consumed.
        let pool = Arc::new(make_pool_v4());
        #[allow(
            clippy::needless_collect,
            reason = "the intermediate Vec is load-bearing: all threads must be \
                      spawned before any is joined, or the lookups run serially"
        )]
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let pool = Arc::clone(&pool);
                std::thread::spawn(move || pool.lookup("x.example").unwrap())
            })
            .collect();
        let ips: Vec<IpAddr> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(
            ips.iter().all(|ip| *ip == ips[0]),
            "all concurrent lookups must return one IP, got {ips:?}"
        );
        assert_eq!(ips[0], IpAddr::from_str("198.18.0.4").unwrap());
        // Cursor advanced by exactly one: the next host gets the next slot,
        // proving no orphaned second allocation was burned.
        assert_eq!(
            pool.lookup("y.example").unwrap(),
            IpAddr::from_str("198.18.0.5").unwrap()
        );
    }

    #[test]
    fn memory_store_del_by_ip_spares_remapped_host() {
        let s = MemoryStore::new(16);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        s.put("h.example", ip1);
        s.put("h.example", ip2); // ip1's reverse entry is now stale
        s.del_by_ip(ip1);
        assert!(s.get_by_ip(ip1).is_none(), "stale reverse entry removed");
        assert_eq!(
            s.get_by_host("h.example"),
            Some(ip2),
            "evicting a stale reverse entry must not delete the live forward mapping"
        );
        // Deleting the live pair still removes both directions.
        s.del_by_ip(ip2);
        assert!(s.get_by_host("h.example").is_none());
        assert!(s.get_by_ip(ip2).is_none());
    }

    #[test]
    fn memory_store_cap_eviction_spares_remapped_host() {
        // Same hazard as `memory_store_del_by_ip_spares_remapped_host`, but
        // triggered via the cap-eviction path in `put` rather than an
        // explicit `del_by_ip` call. cap=2: put "a"->ip1, "b"->ip2, then
        // re-put "a"->ip3. by_ip now holds 3 entries (ip1, ip2, ip3) with
        // ip1 the LRU (untouched since step 1), so the cap check evicts
        // ip1 from by_ip. Without the compare-and-delete guard this would
        // unconditionally pop by_host["a"] too — destroying the live
        // "a" -> ip3 mapping just written.
        let s = MemoryStore::new(2);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        s.put("a", ip1);
        s.put("b", ip2);
        s.put("a", ip3); // ip1's reverse entry is now stale, cap exceeded on by_ip
        assert!(s.get_by_ip(ip1).is_none(), "stale by_ip entry evicted");
        assert_eq!(
            s.get_by_host("a"),
            Some(ip3),
            "cap eviction of a stale by_ip entry must not delete the live forward mapping"
        );
        assert_eq!(s.get_by_ip(ip3).as_deref(), Some("a"));
        assert_eq!(s.get_by_host("b"), Some(ip2));
        assert_eq!(s.get_by_ip(ip2).as_deref(), Some("b"));
    }

    #[tokio::test]
    async fn file_store_del_by_ip_stale_does_not_mark_dirty() {
        // Companion to `file_store_del_by_ip_spares_remapped_host`: a
        // compare-and-delete that finds the reverse entry stale (host since
        // remapped) must leave the persisted `entries` map untouched, so it
        // must not schedule a debounced rewrite of an identical snapshot.
        let tmp = tempdir();
        let path = tmp.join("fakeip-del-dirty.json");
        let s = FileStore::open(&path).unwrap();
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        s.put("h.example", ip1);
        s.put("h.example", ip2); // ip1's reverse entry is now stale
                                 // Isolate the del_by_ip call from the dirty flag set by the puts above.
        s.dirty.store(false, Ordering::Relaxed);
        s.del_by_ip(ip1); // stale — compare-and-delete must no-op
        assert!(
            !s.dirty.load(Ordering::Relaxed),
            "a no-op compare-and-delete must not mark the store dirty"
        );
        assert_eq!(s.get_by_host("h.example"), Some(ip2));
        let _ = fs::remove_file(&path);
    }

    #[tokio::test]
    async fn file_store_del_by_ip_spares_remapped_host() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-del.json");
        let s = FileStore::open(&path).unwrap();
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        s.put("h.example", ip1);
        s.put("h.example", ip2);
        s.del_by_ip(ip1);
        assert!(s.get_by_ip(ip1).is_none());
        assert_eq!(s.get_by_host("h.example"), Some(ip2));
        s.del_by_ip(ip2);
        assert!(s.get_by_host("h.example").is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn look_back_recovers_host() {
        let pool = make_pool_v4();
        let ip = pool.lookup("example.com").unwrap();
        assert_eq!(pool.look_back(ip).as_deref(), Some("example.com"));
    }

    #[test]
    fn look_back_excludes_gateway_and_broadcast() {
        let pool = make_pool_v4();
        assert!(pool.look_back(pool.gateway()).is_none());
        assert!(pool.look_back(pool.broadcast()).is_none());
    }

    #[test]
    fn is_fake_ip_excludes_out_of_range() {
        let pool = make_pool_v4();
        let ip = pool.lookup("example.com").unwrap();
        assert!(pool.is_fake_ip(ip));
        assert!(!pool.is_fake_ip(IpAddr::from_str("8.8.8.8").unwrap()));
        assert!(!pool.is_fake_ip(pool.gateway()));
    }

    #[test]
    fn flush_resets_cursor() {
        let pool = make_pool_v4();
        let _ = pool.lookup("a").unwrap();
        let _ = pool.lookup("b").unwrap();
        pool.flush();
        let ip = pool.lookup("c").unwrap();
        assert_eq!(ip, IpAddr::from_str("198.18.0.4").unwrap());
    }

    #[test]
    fn cycle_wrap_evicts_oldest() {
        // Use a small /28 prefix: 16 addrs, first=.4, last=.15 ⇒ 11 slots (.4..=.14).
        let net = IpNet::from_str("10.0.0.0/28").unwrap();
        let pool = Pool::new(net, Arc::new(MemoryStore::new(64))).unwrap();
        let first_host = "first.test";
        let first_ip = pool.lookup(first_host).unwrap();
        // Fill the pool until we wrap. Slots = first..last (exclusive) = .4..=.14 = 11 slots.
        for i in 0..11 {
            let _ = pool.lookup(&format!("h{i}")).unwrap();
        }
        // After wrap, first_ip should have been re-issued to a later host (h7 or so).
        assert!(
            pool.look_back(first_ip).as_deref() != Some(first_host),
            "after wrap, original first_host mapping must be evicted"
        );
    }

    #[test]
    fn skipper_wildcard_suffix_covers_all_domain_depths() {
        for mode in [SkipperMode::BlackList, SkipperMode::WhiteList] {
            let skipper = Skipper::new(&["+.*".to_string()], mode);
            for host in [
                "localhost",
                "example.com",
                "a.b.example.com",
                "EXAMPLE.COM.",
            ] {
                assert_eq!(
                    skipper.should_skip(host),
                    mode == SkipperMode::BlackList,
                    "{mode:?}: {host}"
                );
            }
        }

        // The guard's exclusion side: empty and dots-only names never match,
        // and a bare `*` entry keeps its distinct (literal-label) meaning.
        let skipper = Skipper::new(&["+.*".to_string()], SkipperMode::BlackList);
        for host in ["", ".", "..."] {
            assert!(
                !skipper.should_skip(host),
                "all-dot or empty host must not match: {host:?}"
            );
        }
        let bare = Skipper::new(&["*".to_string()], SkipperMode::BlackList);
        assert!(
            !bare.should_skip("example.com"),
            "bare * must stay distinct from the +.* all-domain form"
        );
    }

    #[test]
    fn skipper_matchers_combine_with_trie_in_both_modes() {
        let matcher = |host_name: &'static str| -> DomainMatcher {
            Arc::new(move |host: &str| host.eq_ignore_ascii_case(host_name))
        };

        let black = Skipper::with_matchers(
            &["+.local".to_string()],
            SkipperMode::BlackList,
            vec![matcher("ads.example")],
        );
        assert!(black.should_skip("ads.example"));
        assert!(black.should_skip("x.local"));
        assert!(!black.should_skip("other.example"));

        let white = Skipper::with_matchers(
            &["+.keep.example".to_string()],
            SkipperMode::WhiteList,
            vec![matcher("ads.example")],
        );
        assert!(
            !white.should_skip("ads.example"),
            "a matcher hit must keep fake-IP in whitelist mode"
        );
        assert!(!white.should_skip("x.keep.example"));
        assert!(
            white.should_skip("other.example"),
            "an unmatched host must skip fake-IP in whitelist mode"
        );

        // Matchers alone count as configured filter entries: whitelist must
        // not hit the empty-filter guard and bypass every host.
        let white_only =
            Skipper::with_matchers(&[], SkipperMode::WhiteList, vec![matcher("keep.example")]);
        assert!(!white_only.should_skip("keep.example"));
        assert!(white_only.should_skip("other.example"));
    }

    #[test]
    fn skipper_rule_mode_evaluates_top_to_bottom_and_defaults_to_fake_ip() {
        let skipper = Skipper::from_rules(vec![
            SkipperRule {
                matcher: Arc::new(|h: &str| h == "api.example.com"),
                action: SkipperAction::FakeIp,
            },
            SkipperRule {
                matcher: Arc::new(|h: &str| h == "example.com" || h.ends_with(".example.com")),
                action: SkipperAction::RealIp,
            },
        ]);
        // First match wins, case-insensitive + trailing-dot normalized.
        assert!(!skipper.should_skip("api.example.com"));
        assert!(!skipper.should_skip("API.EXAMPLE.COM."));
        assert!(skipper.should_skip("www.example.com"));
        assert!(skipper.should_skip("example.com."));
        // Unmatched hosts default to fake-ip (do not skip), matching mihomo.
        assert!(!skipper.should_skip("other.org"));

        // Empty rule list defaults to fake-ip.
        let empty = Skipper::from_rules(Vec::new());
        assert!(!empty.should_skip("example.com"));
    }

    #[test]
    fn skipper_empty_and_root_hosts_never_hit_matchers() {
        // The matcher shape a `NOT` / `DOMAIN-REGEX,.*` classical rule-set
        // compiles to reads any input as a hit; an empty or root-only name
        // must not reach it.
        let always: DomainMatcher = Arc::new(|_: &str| true);
        for mode in [SkipperMode::BlackList, SkipperMode::WhiteList] {
            let skipper = Skipper::with_matchers(&[], mode, vec![Arc::clone(&always)]);
            for host in ["", ".", "..."] {
                assert_eq!(
                    skipper.should_skip(host),
                    mode == SkipperMode::WhiteList,
                    "{mode:?}: {host:?}"
                );
            }
            assert_eq!(
                skipper.should_skip("example.com"),
                mode == SkipperMode::BlackList,
                "{mode:?}: a real host still matches"
            );
        }
    }

    /// Table-driven merge of the former `skipper_blacklist_skips_matched`,
    /// `skipper_whitelist_skips_unmatched`, `skipper_plain_entry_is_suffix`
    /// and `skipper_empty_filter_never_skips` cases. Every row is evaluated
    /// even if an earlier one fails; all failures are reported together with
    /// their case label.
    #[test]
    fn skipper_table_driven_cases() {
        struct Case {
            label: &'static str,
            patterns: &'static [&'static str],
            mode: SkipperMode,
            host: &'static str,
            expect_skip: bool,
        }

        let cases = [
            // BlackList: a `+.` pattern matches sub-domains AND the bare root.
            Case {
                label: "blacklist/+.local/sub",
                patterns: &["+.local"],
                mode: SkipperMode::BlackList,
                host: "foo.local",
                expect_skip: true,
            },
            Case {
                label: "blacklist/+.local/root",
                patterns: &["+.local"],
                mode: SkipperMode::BlackList,
                host: "local",
                expect_skip: true,
            },
            Case {
                label: "blacklist/+.local/unrelated",
                patterns: &["+.local"],
                mode: SkipperMode::BlackList,
                host: "example.com",
                expect_skip: false,
            },
            // WhiteList inverts: matched hosts keep fake-ip, others bypass.
            Case {
                label: "whitelist/+.example.com/matched",
                patterns: &["+.example.com"],
                mode: SkipperMode::WhiteList,
                host: "foo.example.com",
                expect_skip: false,
            },
            Case {
                label: "whitelist/+.example.com/unmatched",
                patterns: &["+.example.com"],
                mode: SkipperMode::WhiteList,
                host: "other.test",
                expect_skip: true,
            },
            // A plain entry is an exact match (upstream DomainSet semantics):
            // it covers only the root itself, never subdomains, and still
            // respects label boundaries.
            Case {
                label: "blacklist/plain/sub",
                patterns: &["example.com"],
                mode: SkipperMode::BlackList,
                host: "foo.example.com",
                expect_skip: false,
            },
            Case {
                label: "blacklist/plain/root",
                patterns: &["example.com"],
                mode: SkipperMode::BlackList,
                host: "example.com",
                expect_skip: true,
            },
            Case {
                label: "blacklist/plain/label-boundary",
                patterns: &["example.com"],
                mode: SkipperMode::BlackList,
                host: "notexample.com",
                expect_skip: false,
            },
            // Empty filter never skips — including WhiteList, where the naive
            // reading would bypass every host (defensive foot-gun guard).
            Case {
                label: "empty/blacklist",
                patterns: &[],
                mode: SkipperMode::BlackList,
                host: "foo.test",
                expect_skip: false,
            },
            Case {
                label: "empty/whitelist-defensive",
                patterns: &[],
                mode: SkipperMode::WhiteList,
                host: "foo.test",
                expect_skip: false,
            },
        ];

        let mut failures = Vec::new();
        for c in &cases {
            let patterns: Vec<String> = c.patterns.iter().copied().map(String::from).collect();
            let skipper = Skipper::new(&patterns, c.mode);
            let got = skipper.should_skip(c.host);
            if got != c.expect_skip {
                failures.push(format!(
                    "[{}] Skipper::new({:?}, {:?}).should_skip({:?}) = {got}, want {}",
                    c.label, c.patterns, c.mode, c.host, c.expect_skip
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "skipper cases failed:\n{}",
            failures.join("\n")
        );
    }

    #[tokio::test]
    async fn file_store_roundtrip() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-v4.json");
        let net = IpNet::from_str("198.18.0.0/16").unwrap();
        let ip;
        {
            let store = Arc::new(FileStore::open(&path).unwrap());
            let pool = Pool::new(net, store).unwrap();
            ip = pool.lookup("example.com").unwrap();
            // Poll for the debounced (1 s) background persistence instead
            // of betting on a fixed settle (issue #641): the snapshot is
            // atomic (tmp + rename), so a parsed `entries` hit means the
            // flush completed.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let done = fs::read_to_string(&path)
                    .ok()
                    .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                    .is_some_and(|snap| snap["entries"]["example.com"].is_string());
                if done {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "fakeip snapshot never persisted to {path:?}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
        // Re-open; mapping must survive.
        {
            let store = Arc::new(FileStore::open(&path).unwrap());
            let pool = Pool::new(net, store).unwrap();
            // Same host returns same IP — no new allocation.
            let again = pool.lookup("example.com").unwrap();
            assert_eq!(again, ip, "persistence must preserve host→ip mapping");
            // Reverse lookup also works.
            assert_eq!(pool.look_back(ip).as_deref(), Some("example.com"));
            // Cursor survived: next host gets the NEXT slot, not .4 again.
            let other = pool.lookup("other.test").unwrap();
            assert_ne!(other, ip);
            assert_eq!(other, IpAddr::from_str("198.18.0.5").unwrap());
        }
        let _ = fs::remove_file(&path);
    }

    #[tokio::test]
    async fn file_store_shutdown_flushes_while_store_is_alive() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-v4.json");
        let net = IpNet::from_str("198.18.0.0/16").unwrap();
        let store: Arc<dyn Store> = Arc::new(FileStore::open(&path).unwrap());
        let pool = Pool::new(net, Arc::clone(&store)).unwrap();
        let ip = pool.lookup("shutdown.test").unwrap();
        assert!(
            !path.exists(),
            "lookup must only mark dirty, not write synchronously"
        );
        pool.shutdown().unwrap();
        let snap: PersistedSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(snap.entries.get("shutdown.test"), Some(&ip));
        assert_eq!(snap.offset, Some(ip));
        // Keeping the store alive mirrors the global resolver hook holding an
        // Arc past shutdown; Drop must not need to run for the flush to land.
        drop(pool);
        assert!(path.exists());
        drop(store);
        let _ = fs::remove_file(&path);
    }

    #[tokio::test]
    async fn file_store_owner_key_is_stable_before_parent_directory_exists() {
        let tmp = tempdir();
        // Relative path under a not-yet-created cache directory: the first
        // claim happens before `persist_to_file` creates the directory, and
        // later persists/shutdown must still recognize the same owner key.
        let missing = tmp.join("fresh-cache");
        let path = missing.join("fakeip-v4.json");
        let store = FileStore::open_deferred_async(&path).await.unwrap();
        store.activate();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        store.put("first.test", ip);
        store.shutdown().unwrap();
        let snap: PersistedSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(snap.entries.get("first.test"), Some(&ip));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn file_store_shutdown_freezes_mutations_and_persists_final_state() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-shutdown.json");
        let s = Arc::new(FileStore::open(&path).unwrap());
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        s.put("before.test", ip1);
        assert!(!path.exists(), "put stays debounced before shutdown");
        s.shutdown().unwrap();
        let snap: PersistedSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(snap.entries.get("before.test"), Some(&ip1));

        // The shutdown epoch accepts no further mutations.
        s.put("after.test", ip2);
        s.del_by_ip(ip1);
        s.flush();
        s.put_state(ip2, true);
        assert_eq!(s.get_by_host("before.test"), Some(ip1));
        assert!(s.get_by_host("after.test").is_none());
        assert!(s.get_by_ip(ip2).is_none());
        assert!(s.get_state().is_none());
        // Idempotent; still the same snapshot.
        s.shutdown().unwrap();
        drop(s);

        let reopened = FileStore::open(&path).unwrap();
        assert_eq!(reopened.get_by_host("before.test"), Some(ip1));
        assert!(reopened.get_by_host("after.test").is_none());
        assert!(reopened.get_state().is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn file_store_shutdown_failure_preserves_old_target_and_dirty_state() {
        let tmp = tempdir();
        // A non-empty directory at the target path makes rename fail after
        // the temp file was fully written and synced.
        let target = tmp.join("fakeip-target");
        fs::create_dir(&target).unwrap();
        let sentinel = target.join("old-state");
        fs::write(&sentinel, b"old-state").unwrap();
        let s = FileStore::open(&target).unwrap();
        s.put("h.test", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let err = s.shutdown().unwrap_err();
        assert!(
            s.dirty.load(Ordering::Acquire),
            "failed persist must keep state dirty for a retry: {err}"
        );
        assert_eq!(fs::read(&sentinel).unwrap(), b"old-state");
        let leftovers: Vec<_> = fs::read_dir(&tmp)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "scratch files must be cleaned up");
        // A repeated shutdown retries and still reports the failure instead
        // of pretending it succeeded once closed.
        assert!(s.shutdown().is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn file_store_corrupt_snapshot_starts_fresh_and_rewrites_on_new_state() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-corrupt.json");
        fs::write(&path, b"{not valid json").unwrap();
        let s = FileStore::open(&path).unwrap();
        assert!(s.get_by_host("anything.test").is_none());
        drop(s);
        assert_eq!(
            fs::read(&path).unwrap(),
            b"{not valid json",
            "a read-only open must not overwrite the unreadable snapshot"
        );
        let s = FileStore::open(&path).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        s.put("fresh.test", ip);
        s.shutdown().unwrap();
        let snap: PersistedSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(snap.entries.get("fresh.test"), Some(&ip));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_store_shutdown_races_concurrent_puts_without_late_mutations() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-race.json");
        let store = Arc::new(FileStore::open(&path).unwrap());
        let post_epoch = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::new();
        for worker in 0..4u8 {
            let store = Arc::clone(&store);
            let post_epoch = Arc::clone(&post_epoch);
            workers.push(std::thread::spawn(move || {
                for i in 0..200u8 {
                    let post = post_epoch.load(Ordering::Acquire);
                    let host = if post {
                        format!("post-{worker}-{i}.test")
                    } else {
                        format!("pre-{worker}-{i}.test")
                    };
                    let ip = IpAddr::V4(Ipv4Addr::new(10, 1, worker, i));
                    store.put(&host, ip);
                    std::thread::yield_now();
                }
            }));
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        store.shutdown().unwrap();
        post_epoch.store(true, Ordering::Release);
        for worker in workers {
            worker.join().unwrap();
        }
        let snap: PersistedSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(
            !snap.entries.keys().any(|host| host.starts_with("post-")),
            "mutations after shutdown must not reach the persisted snapshot"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn pool_shutdown_rejects_late_allocations_and_snapshot_matches_freeze() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-freeze.json");
        let net = IpNet::from_str("198.18.0.0/16").unwrap();
        let store = Arc::new(FileStore::open(&path).unwrap());
        let pool = Pool::new(net, store).unwrap();
        let before = pool.lookup("before.test").expect("pre-freeze allocation");
        pool.shutdown().unwrap();

        assert_eq!(
            pool.lookup("before.test"),
            Some(before),
            "already-persisted host stays readable after freeze"
        );
        assert_eq!(
            pool.lookup("late.test"),
            None,
            "a new host must not allocate against a frozen store"
        );
        let snap: PersistedSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(snap.entries.len(), 1);
        assert!(snap.entries.contains_key("before.test"));
        assert!(!snap.entries.contains_key("late.test"));
        drop(pool);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn old_file_store_generation_cannot_overwrite_new_owner_snapshot() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-owner.json");
        let old = Arc::new(FileStore::open(&path).unwrap());
        let old_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        old.put("old.test", old_ip);
        assert!(!path.exists(), "old mutation stays in debounce window");

        // Candidate generation opens the same path without claiming it.
        let new = FileStore::open_deferred_async(&path).await.unwrap();
        // Commit: activate claims single-writer ownership, then persist new state.
        new.activate();
        let new_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        new.put("new.test", new_ip);
        new.shutdown().unwrap();

        // Old generation shutdown/Drop must skip its stale snapshot.
        old.shutdown().unwrap();
        drop(old);
        drop(new);
        let snap: PersistedSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(snap.entries.contains_key("new.test"));
        assert!(!snap.entries.contains_key("old.test"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn rejected_candidate_store_does_not_steal_owner_from_live_store() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-candidate.json");
        let live = FileStore::open(&path).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        live.put("live.test", ip);
        {
            let candidate = FileStore::open_deferred_async(&path).await.unwrap();
            // Candidate never activated/mutated; dropping it must not write
            // or take ownership from the live generation.
            drop(candidate);
        }
        live.shutdown().unwrap();
        let snap: PersistedSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(snap.entries.get("live.test"), Some(&ip));
        drop(live);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn superseded_pool_lookup_stays_mapped_in_memory_without_touching_disk() {
        let tmp = tempdir();
        let path = tmp.join("fakeip-superseded.json");
        let old_store = FileStore::open_async(&path).await.unwrap();
        let old_pool = Pool::new("198.18.0.0/24".parse().unwrap(), Arc::new(old_store)).unwrap();

        let new_store = FileStore::open_deferred_async(&path).await.unwrap();
        let new_pool = Pool::new("198.19.0.0/24".parse().unwrap(), Arc::new(new_store)).unwrap();
        new_pool.store.activate();
        let new_ip = new_pool.lookup("new.test").unwrap();
        new_pool.shutdown().unwrap();

        // Simulate a concurrent query hitting `old_pool` during the reload
        // window after `new_pool.activate()` claimed disk ownership but before
        // `old_pool.freeze()` runs: the returned IP must remain mapped in
        // `old_pool` in memory without overwriting `new_pool`'s snapshot.
        let late_ip = old_pool.lookup("late.test").unwrap();
        assert_eq!(
            old_pool.look_back(late_ip).as_deref(),
            Some("late.test"),
            "returned fake IP must be recorded in reverse table"
        );
        assert_eq!(old_pool.lookup("late.test"), Some(late_ip));
        old_pool.shutdown().unwrap();

        let snap: PersistedSnapshot = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(snap.entries.get("new.test"), Some(&new_ip));
        assert!(!snap.entries.contains_key("late.test"));
        drop((old_pool, new_pool));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn anchor_addrs_rejects_top_of_space_small_prefixes_without_wrapping() {
        for bad in [
            "255.255.255.252/30",
            "255.255.255.254/31",
            "255.255.255.255/32",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffc/126",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        ] {
            let net: IpNet = bad.parse().unwrap();
            assert!(
                matches!(anchor_addrs(&net), Err(PoolError::PrefixTooSmall { .. })),
                "{bad} must fail with PrefixTooSmall instead of wrapping"
            );
        }
        let ok: IpNet = "255.255.255.248/29".parse().unwrap();
        let (gw, first, last) = anchor_addrs(&ok).unwrap();
        assert_eq!(gw, IpAddr::V4(Ipv4Addr::new(255, 255, 255, 249)));
        assert_eq!(first, IpAddr::V4(Ipv4Addr::new(255, 255, 255, 252)));
        assert_eq!(last, IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)));
    }

    fn tempdir() -> PathBuf {
        let mut d = std::env::temp_dir();
        let nonce = format!(
            "meow-fakeip-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        d.push(nonce);
        fs::create_dir_all(&d).unwrap();
        d
    }
}
