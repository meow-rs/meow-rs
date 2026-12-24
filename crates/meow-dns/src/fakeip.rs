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
//! - The full "rules-mode" skipper (`fake-ip-filter-mode: rule` with
//!   `UseFakeIP` / `UseRealIP` ordered rules) is not implemented — the
//!   BlackList/WhiteList paths (with domain-set imports) are supported.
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
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock};
use tracing::{debug, warn};

use ipnet::IpNet;
use lru::LruCache;

/// One active persistent writer per snapshot path. A config reload that
/// changes the fake-IP range/cache dir may build a new store on the same
/// `fakeip-v4.json` while the previous resolver generation is still alive
/// (startup `Config` / pending publish); without single-writer ownership the
/// old debounce task or `Drop` would overwrite the final new snapshot.
/// Stores are unclaimed until activated/first mutation, so a rejected
/// candidate never steals ownership from the live generation.
static NEXT_FILE_STORE_OWNER: AtomicU32 = AtomicU32::new(1);
static FILE_STORE_OWNERS: LazyLock<Mutex<HashMap<PathBuf, u32>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn owner_path_key(path: &Path) -> PathBuf {
    let Some(name) = path.file_name() else {
        return path.to_path_buf();
    };
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent
            .canonicalize()
            .map_or_else(|_| path.to_path_buf(), |p| p.join(name)),
        _ => path.to_path_buf(),
    }
}

fn claim_file_owner(path: &Path, owner: u32) {
    FILE_STORE_OWNERS.lock().insert(owner_path_key(path), owner);
}

fn release_file_owner(path: &Path, owner: u32) {
    let mut owners = FILE_STORE_OWNERS.lock();
    let key = owner_path_key(path);
    if owners.get(&key) == Some(&owner) {
        owners.remove(&key);
    }
}

fn is_file_owner(path: &Path, owner: u32) -> bool {
    FILE_STORE_OWNERS.lock().get(&owner_path_key(path)).copied() == Some(owner)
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
    /// Synchronously persist any pending dirty state for a persistent store.
    /// Called on clean process shutdown before the runtime stops, where a
    /// static resolver reference can keep the store alive past `Drop`.
    fn persist_now(&self) {}
    /// Freeze further mutations and persist the final state. Called after
    /// DNS intake stopped and in-flight queries drained; errors are returned
    /// so shutdown can surface a failed faked-IP snapshot instead of hiding it.
    fn shutdown(&self) -> io::Result<()> {
        self.persist_now();
        Ok(())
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
    state: Arc<Mutex<PersistedSnapshot>>,
    /// In-memory reverse map rebuilt from `state.entries` at load time and
    /// kept in sync on mutation. Kept separate so `Store::get_by_ip` is O(1).
    reverse: Mutex<HashMap<IpAddr, SmolStr>>,
    dirty: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
    /// Serializes `persist_to_file` between the debounce task and the
    /// `Drop` flush — without it a still-running background persist could
    /// rename an older snapshot over the shutdown flush (issue #621).
    /// Under the lock writers always re-snapshot `state`, so the rename
    /// that lands last carries the newest data.
    persist_lock: Arc<Mutex<()>>,
    /// Handle to the background debounce-flush task, aborted on drop so the
    /// task (which parks forever on `notify.notified()` and holds `Arc` clones
    /// of `state`/`dirty`/`notify`) does not outlive the store.
    flush_task: Option<tokio::task::JoinHandle<()>>,
    /// Serializes mutations with shutdown/persist: mutators take a read lock
    /// and check `closed`; shutdown takes the write lock, marks `closed`, and
    /// snapshots so no mutation can race past the final persist.
    lifecycle: RwLock<()>,
    closed: Arc<AtomicBool>,
    /// Unique generation id for single-writer ownership of `path`.
    owner_id: u32,
    activated: Arc<AtomicBool>,
    retired: Arc<AtomicBool>,
}

impl FileStore {
    /// Open (or create) the file. Corrupt JSON is treated as "empty" with a
    /// warn — we never refuse to start because of a bad snapshot.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let snapshot = load_snapshot(&path);
        Ok(Self::from_snapshot(path, snapshot, true))
    }

    /// Async opener for Tokio config-load paths. Snapshot read and JSON parse
    /// run on the blocking pool because this store keeps a sync API for tests
    /// and non-Tokio callers.
    pub async fn open_async(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let snapshot = tokio::task::spawn_blocking({
            let path = path.clone();
            move || load_snapshot(&path)
        })
        .await
        .map_err(|e| io::Error::other(format!("fakeip snapshot load task failed: {e}")))?;
        Ok(Self::from_snapshot(path, snapshot, true))
    }

    /// Candidate-building opener: ownership of the backing file is not
    /// claimed until the resolver generation is installed or the pool is
    /// mutated. A candidate config rejected before commit therefore cannot
    /// steal persistence from the live generation.
    pub async fn open_deferred_async(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let snapshot = tokio::task::spawn_blocking({
            let path = path.clone();
            move || load_snapshot(&path)
        })
        .await
        .map_err(|e| io::Error::other(format!("fakeip snapshot load task failed: {e}")))?;
        Ok(Self::from_snapshot(path, snapshot, false))
    }

    fn from_snapshot(path: PathBuf, snapshot: PersistedSnapshot, active: bool) -> Self {
        let reverse = snapshot
            .entries
            .iter()
            .map(|(h, ip)| (*ip, SmolStr::from(h.as_str())))
            .collect();

        let state = Arc::new(Mutex::new(snapshot));
        let dirty = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(tokio::sync::Notify::new());
        let persist_lock = Arc::new(Mutex::new(()));
        let closed = Arc::new(AtomicBool::new(false));
        let activated = Arc::new(AtomicBool::new(active));
        let retired = Arc::new(AtomicBool::new(false));
        let owner_id = NEXT_FILE_STORE_OWNER.fetch_add(1, Ordering::Relaxed);
        if active {
            claim_file_owner(&path, owner_id);
        }

        let flush_task = Self::spawn_flush_task(
            path.clone(),
            owner_id,
            Arc::clone(&state),
            Arc::clone(&dirty),
            Arc::clone(&notify),
            Arc::clone(&persist_lock),
            Arc::clone(&closed),
            Arc::clone(&activated),
            Arc::clone(&retired),
        );

        Self {
            path,
            state,
            reverse: Mutex::new(reverse),
            dirty,
            notify,
            persist_lock,
            flush_task: Some(flush_task),
            lifecycle: RwLock::new(()),
            closed,
            owner_id,
            activated,
            retired,
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared state handles for the flush task"
    )]
    fn spawn_flush_task(
        path: PathBuf,
        owner_id: u32,
        state: Arc<Mutex<PersistedSnapshot>>,
        dirty: Arc<AtomicBool>,
        notify: Arc<tokio::sync::Notify>,
        persist_lock: Arc<Mutex<()>>,
        closed: Arc<AtomicBool>,
        activated: Arc<AtomicBool>,
        retired: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        const DEBOUNCE: std::time::Duration = std::time::Duration::from_secs(1);
        const FAILURE_RETRY: std::time::Duration = std::time::Duration::from_secs(5);
        tokio::spawn(async move {
            loop {
                notify.notified().await;
                // Debounce: wait for more mutations to settle.
                tokio::time::sleep(DEBOUNCE).await;

                while dirty.load(Ordering::Acquire)
                    && !closed.load(Ordering::Acquire)
                    && activated.load(Ordering::Acquire)
                    && !retired.load(Ordering::Acquire)
                    && is_file_owner(&path, owner_id)
                {
                    let block_path = path.clone();
                    let state = Arc::clone(&state);
                    let block_dirty = Arc::clone(&dirty);
                    let persist_lock = Arc::clone(&persist_lock);
                    let closed = Arc::clone(&closed);
                    let activated = Arc::clone(&activated);
                    let retired = Arc::clone(&retired);
                    let result = tokio::task::spawn_blocking(move || -> io::Result<()> {
                        // Snapshot and clear `dirty` *inside* the persist lock:
                        // the rename that lands last then always carries the
                        // newest state and shutdown can never raced past an
                        // unpersisted write after `dirty` was cleared.
                        let _write = persist_lock.lock();
                        if closed.load(Ordering::Acquire)
                            || !activated.load(Ordering::Acquire)
                            || retired.load(Ordering::Acquire)
                            || !is_file_owner(&block_path, owner_id)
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
                            if dirty.load(Ordering::Acquire) {
                                tokio::time::sleep(DEBOUNCE).await;
                            }
                        }
                        Ok(Err(e)) => {
                            warn!("fakeip: persist {} failed: {}", path.display(), e);
                            tokio::time::sleep(FAILURE_RETRY).await;
                        }
                        Err(e) => {
                            warn!("fakeip: persist {} task failed: {}", path.display(), e);
                            tokio::time::sleep(FAILURE_RETRY).await;
                        }
                    }
                }
            }
        })
    }

    fn claim_if_needed(&self) -> bool {
        if self.retired.load(Ordering::Acquire) {
            return false;
        }
        if !self.activated.load(Ordering::Acquire) {
            claim_file_owner(&self.path, self.owner_id);
            self.activated.store(true, Ordering::Release);
            self.notify.notify_one();
        }
        true
    }

    fn is_active_owner(&self) -> bool {
        self.activated.load(Ordering::Acquire)
            && !self.retired.load(Ordering::Acquire)
            && is_file_owner(&self.path, self.owner_id)
    }

    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
        self.notify.notify_one();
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

    /// Persist dirty state now, serializing with the debounce task's write so
    /// the last rename always carries the newest snapshot.
    fn persist_pending(&self) -> io::Result<()> {
        let _life = self.lifecycle.read();
        if self.closed.load(Ordering::Acquire) || !self.is_active_owner() {
            return Ok(());
        }
        let _write = self.persist_lock.lock();
        self.persist_dirty_locked()
    }

    fn shutdown_inner(&self) -> io::Result<()> {
        let _life = self.lifecycle.write();
        self.closed.store(true, Ordering::Release);
        // Stop the debounce loop first; if it is already inside a blocking
        // persist, `persist_lock` below waits for that write to finish.
        if let Some(handle) = &self.flush_task {
            handle.abort();
        }
        // A candidate that was never activated, or an old generation whose
        // path has been claimed by the new resolver, must never persist over
        // the active writer. Only the live owner writes a final snapshot.
        if !self.is_active_owner() {
            return Ok(());
        }
        let _write = self.persist_lock.lock();
        // A prior failed shutdown leaves dirty set; calling shutdown again
        // (or Drop after it) retries instead of masking the failure.
        self.persist_dirty_locked()
    }

    /// Claim single-writer ownership for this store's path. Called when the
    /// owning resolver generation is installed/published.
    pub fn activate(&self) {
        let _ = self.claim_if_needed();
    }

    /// Stop background persistence and drop path ownership on destruction.
    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
        if let Some(handle) = &self.flush_task {
            handle.abort();
        }
        release_file_owner(&self.path, self.owner_id);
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
        // Abort and release the background flush task. It parks forever on
        // `notify.notified()` (nothing signals it after the store drops) and
        // holds `Arc` clones of `state`/`dirty`/`notify`.
        if let Some(handle) = self.flush_task.take() {
            handle.abort();
        }
        self.retire();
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
        sync_parent_dir(path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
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
        let _life = self.lifecycle.read();
        if self.closed.load(Ordering::Acquire) || !self.claim_if_needed() {
            return;
        }
        self.reverse.lock().insert(ip, SmolStr::from(host));
        let mut s = self.state.lock();
        s.entries.insert(host.to_string(), ip);
        drop(s);
        self.mark_dirty();
    }
    fn del_by_ip(&self, ip: IpAddr) {
        let _life = self.lifecycle.read();
        if self.closed.load(Ordering::Acquire) || !self.claim_if_needed() {
            return;
        }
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
    fn persist_now(&self) {
        if let Err(e) = self.persist_pending() {
            warn!("fakeip: persist {} failed: {}", self.path.display(), e);
        }
    }
    fn shutdown(&self) -> io::Result<()> {
        self.shutdown_inner()
    }
    fn flush(&self) {
        let _life = self.lifecycle.read();
        if self.closed.load(Ordering::Acquire) || !self.claim_if_needed() {
            return;
        }
        self.reverse.lock().clear();
        let mut s = self.state.lock();
        s.entries.clear();
        s.offset = None;
        s.cycle = false;
        drop(s);
        self.mark_dirty();
    }
    fn put_state(&self, offset: IpAddr, cycle: bool) {
        let _life = self.lifecycle.read();
        if self.closed.load(Ordering::Acquire) || !self.claim_if_needed() {
            return;
        }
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

    /// Synchronously flush pending persistent state (no-op for memory stores).
    pub fn persist_now(&self) {
        self.store.persist_now();
    }

    /// Freeze further store mutations and persist the final snapshot.
    pub fn shutdown(&self) -> std::io::Result<()> {
        // Hold the pool mutex across the freeze+persist so no allocation can
        // be partway through its del_by_ip/put/put_state sequence when the
        // snapshot is taken.
        let mut inner = self.inner.lock();
        inner.closed = true;
        self.store.shutdown()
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
/// WhiteList bypasses when it does NOT match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SkipperMode {
    #[default]
    BlackList,
    WhiteList,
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
    mode: SkipperMode,
    /// `+.*` covers any single-label apex and all its subdomains.
    match_all: bool,
    /// True if no patterns were configured. WhiteList with an empty trie is
    /// a foot-gun (would bypass everything) — we treat empty WhiteList as
    /// "skip nothing" and emit a warn at construction time.
    empty: bool,
}

impl Skipper {
    pub fn new(patterns: &[String], mode: SkipperMode) -> Self {
        Self::with_matchers(patterns, mode, Vec::new())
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
            mode,
            match_all,
            empty,
        }
    }

    /// True if `host` should bypass fake-IP and go to a real resolver.
    pub fn should_skip(&self, host: &str) -> bool {
        if self.empty {
            // Empty filter ⇒ never skip (BlackList semantics by default).
            return false;
        }
        // An empty or root-only name is never a filter hit: `match_all` and
        // `DomainTrie::search` already exclude it, but a `NOT` or
        // `DOMAIN-REGEX,.*` matcher would read the raw input as a match.
        let host = host.trim().trim_end_matches('.');
        if host.is_empty() {
            return matches!(self.mode, SkipperMode::WhiteList);
        }
        let matched = self.match_all
            || self.trie.search(host).is_some()
            || self.matchers.iter().any(|matcher| matcher(host));
        match self.mode {
            SkipperMode::BlackList => matched,
            SkipperMode::WhiteList => !matched,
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
    async fn file_store_persist_now_flushes_while_store_is_alive() {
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
        pool.persist_now();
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
