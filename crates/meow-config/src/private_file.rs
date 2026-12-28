use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const OWNER_READ_WRITE: u32 = 0o600;

pub(crate) fn save_config(path: &Path, yaml: &str) -> io::Result<()> {
    stage_config(path, yaml)?.publish(None)
}

/// Keep each new file provisional until the pair imports and the profile is committed.
#[cfg(feature = "surge-module-core")]
pub(crate) struct NewPrivateFile {
    path: PathBuf,
    committed: bool,
}

#[cfg(feature = "surge-module-core")]
impl NewPrivateFile {
    pub(crate) fn keep(mut self) {
        self.committed = true;
    }
}

#[cfg(feature = "surge-module-core")]
impl Drop for NewPrivateFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(feature = "surge-module-core")]
pub(crate) fn create_private(path: &Path, bytes: &[u8]) -> io::Result<NewPrivateFile> {
    let mut dirs = fs::DirBuilder::new();
    #[cfg(not(windows))]
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        dirs.mode(0o700);
        options.mode(OWNER_READ_WRITE);
    }
    if let Some(parent) = path.parent() {
        dirs.recursive(true).create(parent)?;
    }
    #[cfg(windows)]
    let mut file = meow_common::fs_util::OwnerSecurity::create_file(path)?;
    #[cfg(not(windows))]
    let mut file = options.write(true).create_new(true).open(path)?;
    let pending = NewPrivateFile {
        path: path.to_owned(),
        committed: false,
    };
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    result?;
    Ok(pending)
}

// Keep the lock independent of the profile inode, which changes on each
// publication. Hold it only across the final disk check and atomic renames.
#[cfg(feature = "surge-module-core")]
fn profile_lock(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // LockFileEx needs a regular file. Reuse the empty sibling even after
        // a crash and disallow replacement while a writer holds it open.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_SHARE_READ_WRITE: u32 = 3;
        let mut lock = path.as_os_str().to_os_string();
        lock.push(".meow.lock");
        OpenOptions::new()
            .write(true)
            .read(true)
            .create(true)
            .truncate(false)
            .share_mode(FILE_SHARE_READ_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(lock)
    }
    #[cfg(not(windows))]
    {
        let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
        File::open(parent.unwrap_or_else(|| Path::new(".")))
    }
}

#[cfg(feature = "surge-module-core")]
pub(crate) fn save_config_if_unchanged(path: &Path, original: &[u8], yaml: &str) -> io::Result<()> {
    let staged = stage_config(path, yaml)?;
    let lock = profile_lock(path)?;
    lock.try_lock()?;
    if !fs::symlink_metadata(path)?.is_file() || fs::read(path)? != original {
        return Err(io::Error::other("profile changed during generation, retry"));
    }
    staged.publish_locked()
}

pub(crate) async fn save_config_async(
    path: &Path,
    yaml: String,
    expected: Option<[u8; 32]>,
) -> anyhow::Result<()> {
    let path = path.to_path_buf();
    let config =
        crate::spawn_blocking_with_current_dispatcher(move || stage_config(&path, &yaml)).await??;
    crate::spawn_blocking_with_current_dispatcher(move || config.publish(expected)).await??;
    Ok(())
}

#[cfg(all(
    feature = "surge-module",
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "ios")
))]
pub(crate) fn write_script_value(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    stage_write(path, OWNER_READ_WRITE, |file| file.write_all(bytes))?.publish()
}

pub(crate) async fn write_cache(path: &Path, bytes: Vec<u8>) {
    let path = path.to_path_buf();
    let staged = crate::spawn_blocking_with_current_dispatcher(move || {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        stage_write(&path, OWNER_READ_WRITE, |file| file.write_all(&bytes))
    })
    .await;
    if let Ok(Ok(staged)) = staged {
        let _ = crate::spawn_blocking_with_current_dispatcher(move || staged.publish()).await;
    }
}

pub(crate) async fn touch_cache(path: &Path, modified: SystemTime) -> bool {
    let path = path.to_path_buf();
    crate::spawn_blocking_with_current_dispatcher(move || touch_file(&path, modified))
        .await
        .is_ok_and(|res| res.is_ok())
}

fn touch_file(path: &Path, modified: SystemTime) -> io::Result<()> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.read(true);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        options.write(true);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    file.set_modified(modified)
}

struct StagedConfig {
    config: StagedWrite,
    backup: Option<StagedWrite>,
}

impl StagedConfig {
    fn publish(self, expected: Option<[u8; 32]>) -> io::Result<()> {
        #[cfg(feature = "surge-module-core")]
        let lock = profile_lock(&self.config.target)?;
        #[cfg(feature = "surge-module-core")]
        lock.lock()?;
        if let Some(hash) = expected {
            // A CLI generation may have committed after the daemon merged
            // the on-disk profile into its in-memory changes.
            if crate::sha256_bytes(&fs::read(&self.config.target)?) != hash {
                return Err(io::Error::other("profile changed during save, retry"));
            }
        }
        self.publish_locked()
    }

    fn publish_locked(self) -> io::Result<()> {
        if let Some(backup) = self.backup {
            let _ = backup.publish();
        }
        self.config.publish()
    }
}

fn stage_config(path: &Path, yaml: &str) -> io::Result<StagedConfig> {
    let config = stage_write(path, OWNER_READ_WRITE, |file| {
        file.write_all(yaml.as_bytes())
    })?;
    // Keep the backup best-effort and the live file in place until the
    // replacement is ready to publish.
    let backup = stage_backup(path);
    Ok(StagedConfig { config, backup })
}

fn stage_backup(path: &Path) -> Option<StagedWrite> {
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    // A config path changed during staging must not redirect the backup
    // to another file or cause us to block opening a FIFO.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut source = options.open(path).ok()?;
    let metadata = source.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let mut backup_path = path.as_os_str().to_os_string();
    backup_path.push(".bak");
    stage_write(Path::new(&backup_path), private_mode(&metadata), |file| {
        io::copy(&mut source, file)?;
        Ok(())
    })
    .ok()
}

struct StagedWrite {
    scratch: PathBuf,
    target: PathBuf,
    published: bool,
}

impl StagedWrite {
    fn publish(mut self) -> io::Result<()> {
        fs::rename(&self.scratch, &self.target)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for StagedWrite {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.scratch);
        }
    }
}

/// Creates the scratch file with private permissions before writing any
/// credentials. Exclusive creation keeps each writer on its own inode.
fn stage_write(
    path: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<StagedWrite> {
    meow_common::fs_util::sweep_scratch_siblings(path, meow_common::fs_util::SCRATCH_STALE_AGE);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let existing_mode = fs::metadata(path)
            .ok()
            .filter(fs::Metadata::is_file)
            .map_or(OWNER_READ_WRITE, |metadata| private_mode(&metadata));
        options.mode(mode & existing_mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let (scratch, mut file) = loop {
        let scratch = crate::unique_scratch_path(path);
        match options.open(&scratch) {
            Ok(file) => break (scratch, file),
            // A recent scratch file can survive a restart with the same
            // PID, notably when the process runs as PID 1 in a container.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };
    let staged = StagedWrite {
        scratch,
        target: path.to_path_buf(),
        published: false,
    };
    let result = write(&mut file);
    drop(file);
    result?;
    Ok(staged)
}

fn private_mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        metadata.permissions().mode() & OWNER_READ_WRITE
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        OWNER_READ_WRITE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "surge-module-core")]
    #[test]
    fn concurrent_or_stale_generation_preserves_the_current_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("meow.yaml");
        fs::write(&path, "mode: rule").unwrap();
        let lock = profile_lock(&path).unwrap();
        lock.lock().unwrap();
        assert!(save_config_if_unchanged(&path, b"mode: rule", "mode: global").is_err());
        drop(lock);
        assert_eq!(fs::read_to_string(&path).unwrap(), "mode: rule");
        let stale = stage_config(&path, "mode: global").unwrap();
        save_config_if_unchanged(&path, b"mode: rule", "mode: direct").unwrap();
        assert!(save_config_if_unchanged(&path, b"mode: rule", "mode: global").is_err());
        assert!(stale
            .publish(Some(crate::sha256_bytes(b"mode: rule")))
            .is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "mode: direct");
        assert_eq!(
            fs::read(dir.path().join("meow.yaml.bak")).unwrap(),
            b"mode: rule"
        );
        let count = if cfg!(windows) { 3 } else { 2 };
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), count);
    }

    #[test]
    fn discarded_save_leaves_live_files_and_removes_scratch() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let backup = dir.path().join("config.yaml.bak");
        fs::write(&config, "mode: rule").unwrap();
        fs::write(&backup, "mode: global").unwrap();

        let pending = stage_config(&config, "mode: direct").unwrap();
        assert!(pending.backup.is_some());
        assert_eq!(fs::read_to_string(&config).unwrap(), "mode: rule");
        assert_eq!(fs::read_to_string(&backup).unwrap(), "mode: global");
        drop(pending);

        assert_eq!(fs::read_to_string(&config).unwrap(), "mode: rule");
        assert_eq!(fs::read_to_string(&backup).unwrap(), "mode: global");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
