//! Optional auto-download for a third-party web dashboard (issue #223).
//!
//! Compiled with the `external-ui-download` feature (included in `full`,
//! excluded from `minimal` per ADR-0007 size caps). Fetches the zip named by
//! `external-ui-url` and extracts it into the target UI directory so the API
//! server can serve it at `/ui/`.

use anyhow::Context;
use meow_common::adapter::Proxy;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::info;

/// Upstream mihomo default dashboard archive URL used by `POST /upgrade/ui`
/// when `external-ui-url` is not explicitly configured.
pub const DEFAULT_EXTERNAL_UI_URL: &str =
    "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip";

/// Maximum number of entries accepted from an external UI zip archive.
const MAX_EXTRACTED_FILES: usize = 4096;
/// Maximum total decompressed bytes accepted from an external UI zip archive (128 MiB).
const MAX_EXTRACTED_BYTES: u64 = 128 * 1024 * 1024;

/// Download the archive at `url` directly and extract it into `dir`.
///
/// GitHub branch/release zips wrap every entry in a single `<repo>-<ref>/`
/// directory; that common top-level prefix is stripped so the dashboard's
/// `index.html` lands directly in `dir`. Returns an error for the caller to log
/// — a failed download is non-fatal (the server falls back to the built-in UI).
pub async fn download_external_ui(url: &str, dir: &Path) -> anyhow::Result<()> {
    download_external_ui_with_proxy(url, dir, None).await
}

/// Validate an `external-ui-url` and extract its `(host, port)` target for
/// tunnel routing. Only `http://` and `https://` URLs with a non-empty host
/// are accepted.
pub fn parse_external_ui_url(url: &str) -> anyhow::Result<(String, u16)> {
    let parsed = url::Url::parse(url).with_context(|| format!("invalid URL '{url}'"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            anyhow::bail!("unsupported external-ui-url scheme '{other}'; expected http or https")
        }
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow::anyhow!("external-ui-url has no host"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("external-ui-url has no port"))?;
    Ok((host, port))
}

/// Download the archive at `url` (directly or through `proxy`) and replace
/// `dir` atomically once extraction succeeds.
///
/// If download, zip validation, size/file limits, or extraction fails, any
/// pre-existing files in `dir` remain untouched.
pub async fn download_external_ui_with_proxy(
    url: &str,
    dir: &Path,
    proxy: Option<&Arc<dyn Proxy>>,
) -> anyhow::Result<()> {
    let _ = parse_external_ui_url(url)?;
    info!("Downloading external UI from {url} into {}", dir.display());
    let bytes = crate::internal_http::fetch(url, proxy, &[])
        .await
        .with_context(|| format!("request to {url} failed"))?;

    let dir_owned = dir.to_path_buf();
    // Zip extraction is synchronous and CPU/IO bound; keep it off the runtime.
    tokio::task::spawn_blocking(move || extract_zip(&bytes, &dir_owned))
        .await
        .context("extraction task panicked")??;
    info!("external UI extracted to {}", dir.display());
    Ok(())
}

fn extract_zip(bytes: &[u8], dir: &Path) -> anyhow::Result<()> {
    extract_zip_with_limits(bytes, dir, MAX_EXTRACTED_FILES, MAX_EXTRACTED_BYTES)
}

enum StagingLocation {
    /// Staging directory is a sibling of `dir` (enables atomic rename swap).
    Sibling {
        path: PathBuf,
        created_parent: Option<PathBuf>,
    },
    /// Parent directory was not writable (e.g. bind-mounted `dir` under a
    /// read-only parent); staging lives inside `dir` under this hidden name.
    InsideTarget { path: PathBuf, entry_name: String },
}

impl StagingLocation {
    fn path(&self) -> &Path {
        match self {
            Self::Sibling { path, .. } | Self::InsideTarget { path, .. } => path,
        }
    }

    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(self.path());
        if let Self::Sibling {
            created_parent: Some(parent),
            ..
        } = self
        {
            // Only removes empty directories — never touches pre-existing sibling panels.
            let _ = std::fs::remove_dir(parent);
        }
    }
}

fn next_staging_seq() -> usize {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn create_staging_dir(dir: &Path) -> anyhow::Result<StagingLocation> {
    let base = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("external UI target path {} is invalid", dir.display()))?;
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let parent_existed = parent.exists();
    let sibling_attempt = (|| -> std::io::Result<PathBuf> {
        std::fs::create_dir_all(parent)?;
        loop {
            let seq = next_staging_seq();
            let candidate = parent.join(format!(".{base}.extract.{}.{seq}", std::process::id()));
            match std::fs::create_dir(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    })();

    match sibling_attempt {
        Ok(path) => Ok(StagingLocation::Sibling {
            path,
            created_parent: (!parent_existed).then(|| parent.to_path_buf()),
        }),
        Err(parent_err) if dir.is_dir() => loop {
            let seq = next_staging_seq();
            let entry_name = format!(".meow-ui-extract.{}.{seq}", std::process::id());
            let candidate = dir.join(&entry_name);
            match std::fs::create_dir(&candidate) {
                Ok(()) => {
                    return Ok(StagingLocation::InsideTarget {
                        path: candidate,
                        entry_name,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(inner_err) => {
                    return Err(anyhow::anyhow!(
                        "creating external UI staging dir failed (parent: {parent_err}; inside {}: {inner_err})",
                        dir.display()
                    ));
                }
            }
        },
        Err(e) => Err(e).with_context(|| {
            format!(
                "creating external UI staging dir under {}",
                parent.display()
            )
        }),
    }
}

fn unique_sibling_path(dir: &Path, kind: &str) -> anyhow::Result<PathBuf> {
    let base = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("external UI target path {} is invalid", dir.display()))?;
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    loop {
        let seq = next_staging_seq();
        let candidate = parent.join(format!(".{base}.{kind}.{}.{seq}", std::process::id()));
        if candidate.symlink_metadata().is_err() {
            return Ok(candidate);
        }
    }
}

fn extract_zip_with_limits(
    bytes: &[u8],
    dir: &Path,
    max_files: usize,
    max_bytes: u64,
) -> anyhow::Result<()> {
    if dir.file_name().is_none() {
        anyhow::bail!(
            "external UI target path {} cannot be replaced safely",
            dir.display()
        );
    }
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).context("not a valid zip archive")?;
    if archive.len() > max_files {
        anyhow::bail!(
            "external UI archive contains {} entries, exceeding limit of {max_files}",
            archive.len()
        );
    }
    let strip = common_top_level(&archive);
    // Extract into a fresh staging dir so a mid-archive failure (corrupt
    // deflate stream, empty archive, or size-cap rejection) never leaves a
    // partial `external-ui` directory on disk or clobbers an existing panel.
    let staging = create_staging_dir(dir)?;
    let extract_result = (|| -> anyhow::Result<usize> {
        let mut total_bytes: u64 = 0;
        let mut extracted_files: usize = 0;

        for i in 0..archive.len() {
            let entry = archive.by_index(i)?;
            if entry.is_symlink() {
                continue;
            }
            // `enclosed_name` rejects absolute paths and `..` traversal — skip any
            // entry that does not resolve to a safe relative path (zip-slip guard).
            let Some(name) = entry.enclosed_name() else {
                continue;
            };
            let rel = match &strip {
                Some(prefix) => match name.strip_prefix(prefix) {
                    Ok(r) if !r.as_os_str().is_empty() => r.to_path_buf(),
                    _ => continue,
                },
                None => name,
            };
            let out = staging.path().join(rel);
            if entry.is_dir() {
                std::fs::create_dir_all(&out)?;
            } else {
                if let Some(parent) = out.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut f = std::fs::File::create(&out)
                    .with_context(|| format!("creating {}", out.display()))?;
                let remaining = max_bytes.saturating_sub(total_bytes);
                let mut limited = entry.take(remaining.saturating_add(1));
                let written = std::io::copy(&mut limited, &mut f)?;
                if written > remaining {
                    anyhow::bail!(
                        "external UI archive exceeds maximum extracted size of {max_bytes} bytes"
                    );
                }
                total_bytes += written;
                extracted_files += 1;
            }
        }
        Ok(extracted_files)
    })();

    let extracted_files = match extract_result {
        Ok(n) => n,
        Err(err) => {
            staging.cleanup();
            return Err(err);
        }
    };
    if extracted_files == 0 {
        staging.cleanup();
        anyhow::bail!("external UI archive contains no extractable files");
    }

    commit_staged_dir(&staging, dir)
}

fn commit_staged_dir(staging: &StagingLocation, dir: &Path) -> anyhow::Result<()> {
    match staging {
        StagingLocation::InsideTarget { path, entry_name } => {
            let res = replace_dir_contents_in_place(path, dir, Some(entry_name.as_str()));
            let _ = std::fs::remove_dir_all(path);
            res
        }
        StagingLocation::Sibling {
            path: staging_path, ..
        } => {
            let existing = match dir.symlink_metadata() {
                Ok(meta) => Some(meta),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    staging.cleanup();
                    return Err(e)
                        .with_context(|| format!("inspecting external UI path {}", dir.display()));
                }
            };

            let Some(meta) = existing else {
                if let Err(err) = std::fs::rename(staging_path, dir) {
                    staging.cleanup();
                    return Err(err).with_context(|| {
                        format!("committing external UI directory {}", dir.display())
                    });
                }
                return Ok(());
            };

            if meta.file_type().is_symlink() {
                // Preserve a user-managed symlink to a target directory by
                // replacing entries inside the referenced directory rather than
                // overwriting the symlink itself.
                if !dir.is_dir() {
                    staging.cleanup();
                    anyhow::bail!(
                        "external UI path {} is a symlink that does not point to a directory",
                        dir.display()
                    );
                }
                let res = replace_dir_contents_in_place(staging_path, dir, None);
                let _ = std::fs::remove_dir_all(staging_path);
                return res;
            }

            if !meta.is_dir() {
                staging.cleanup();
                anyhow::bail!(
                    "external UI path {} exists and is not a directory",
                    dir.display()
                );
            }

            // Prefer atomic sibling swap with rollback so a mid-swap failure
            // restores the previous working panel.
            let backup = match unique_sibling_path(dir, "backup") {
                Ok(p) => p,
                Err(e) => {
                    staging.cleanup();
                    return Err(e);
                }
            };
            match std::fs::rename(dir, &backup) {
                Ok(()) => match std::fs::rename(staging_path, dir) {
                    Ok(()) => {
                        let _ = std::fs::remove_dir_all(&backup);
                        Ok(())
                    }
                    Err(err) => {
                        let _ = std::fs::rename(&backup, dir);
                        staging.cleanup();
                        Err(err).with_context(|| {
                            format!("committing external UI directory {}", dir.display())
                        })
                    }
                },
                Err(_) => {
                    // Mount points (e.g. Docker bind-mounts) cannot be renamed
                    // as a whole; fall back to replacing entries in place.
                    let res = replace_dir_contents_in_place(staging_path, dir, None);
                    let _ = std::fs::remove_dir_all(staging_path);
                    res
                }
            }
        }
    }
}

fn replace_dir_contents_in_place(
    staging: &Path,
    dir: &Path,
    preserve_entry: Option<&str>,
) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        if let Some(keep) = preserve_entry {
            if entry.file_name() == keep {
                continue;
            }
        }
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() && !ft.is_symlink() {
            std::fs::remove_dir_all(&path)
                .with_context(|| format!("removing old directory {}", path.display()))?;
        } else {
            std::fs::remove_file(&path)
                .with_context(|| format!("removing old entry {}", path.display()))?;
        }
    }

    for entry in
        std::fs::read_dir(staging).with_context(|| format!("reading {}", staging.display()))?
    {
        let entry = entry?;
        let src = entry.path();
        let dest = dir.join(entry.file_name());
        move_entry(&src, &dest)?;
    }
    Ok(())
}

fn move_entry(src: &Path, dest: &Path) -> anyhow::Result<()> {
    match std::fs::rename(src, dest) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            // Cross-device move fallback (e.g. bind-mount on a different mount
            // than the sibling staging directory).
            copy_tree(src, dest).with_context(|| {
                format!(
                    "moving {} to {} (rename failed: {rename_err})",
                    src.display(),
                    dest.display()
                )
            })?;
            let meta = src.symlink_metadata()?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let _ = std::fs::remove_dir_all(src);
            } else {
                let _ = std::fs::remove_file(src);
            }
            Ok(())
        }
    }
}

fn copy_tree(src: &Path, dest: &Path) -> anyhow::Result<()> {
    let meta = src.symlink_metadata()?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dest)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            copy_tree(&entry.path(), &dest.join(entry.file_name()))?;
        }
    } else {
        std::fs::copy(src, dest)?;
    }
    Ok(())
}

/// If every entry sits under one shared top-level directory, return it so it can
/// be stripped; otherwise `None`.
fn common_top_level(archive: &zip::ZipArchive<Cursor<&[u8]>>) -> Option<PathBuf> {
    // A name that does not decode is skipped: `extract_zip` never writes that
    // entry either (its `enclosed_name` is `None`).
    let mut names = archive.file_names().filter_map(Result::ok);
    let first = names.next()?;
    let top = first.split('/').next().filter(|s| !s.is_empty())?;
    let prefix = format!("{top}/");
    // Require at least one `<top>/...` entry so a single root-level file like
    // `index.html` is never mistaken for a wrapper directory and stripped away.
    let mut saw_nested = false;
    for n in archive.file_names().filter_map(Result::ok) {
        if n.starts_with(&prefix) {
            saw_nested = true;
        } else if n != top {
            return None;
        }
    }
    saw_nested.then(|| PathBuf::from(top))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::{SimpleFileOptions, ZipWriter};

    /// Build an in-memory zip from `(path, contents)` entries (Stored, no codec
    /// feature needed).
    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut w = ZipWriter::new(Cursor::new(&mut buf));
            let opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (path, contents) in entries {
                w.start_file(*path, opts).unwrap();
                w.write_all(contents).unwrap();
            }
            w.finish().unwrap();
        }
        buf
    }

    #[test]
    fn strips_common_github_top_level_dir() {
        // GitHub-style: everything under `metacubexd-gh-pages/`.
        let zip = make_zip(&[
            ("metacubexd-gh-pages/index.html", b"<html>dash</html>"),
            ("metacubexd-gh-pages/assets/app.js", b"console.log(1)"),
        ]);
        let dir = tempfile::tempdir().unwrap();
        extract_zip(&zip, dir.path()).unwrap();

        // The wrapping directory is stripped: index.html lands at the root.
        assert_eq!(
            std::fs::read_to_string(dir.path().join("index.html")).unwrap(),
            "<html>dash</html>"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("assets/app.js")).unwrap(),
            "console.log(1)"
        );
        assert!(!dir.path().join("metacubexd-gh-pages").exists());
    }

    #[test]
    fn keeps_layout_when_no_common_prefix() {
        let zip = make_zip(&[("index.html", b"root"), ("vendor/lib.js", b"v")]);
        let dir = tempfile::tempdir().unwrap();
        extract_zip(&zip, dir.path()).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("index.html")).unwrap(),
            "root"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("vendor/lib.js")).unwrap(),
            "v"
        );
    }

    #[test]
    fn rejects_zip_slip_traversal() {
        // `enclosed_name()` returns None for `..` escapes, so the entry is
        // skipped and nothing is written outside `dir`.
        let zip = make_zip(&[("../escape.txt", b"pwned"), ("safe.txt", b"ok")]);
        let dir = tempfile::tempdir().unwrap();
        extract_zip(&zip, dir.path()).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("safe.txt")).unwrap(),
            "ok"
        );
        assert!(!dir.path().parent().unwrap().join("escape.txt").exists());
    }

    #[test]
    fn rejects_archive_exceeding_file_count_limit() {
        let zip = make_zip(&[
            ("a.txt", b"1"),
            ("b.txt", b"2"),
            ("c.txt", b"3"),
            ("d.txt", b"4"),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let err = extract_zip_with_limits(&zip, dir.path(), 3, 1024).unwrap_err();
        assert!(err.to_string().contains("exceeding limit of 3"), "{err}");
        assert!(!dir.path().join("a.txt").exists());
    }

    #[test]
    fn rejects_archive_exceeding_extracted_bytes_limit() {
        let zip = make_zip(&[("a.txt", b"12345678"), ("b.txt", b"12345678")]);
        let parent = tempfile::tempdir().unwrap();
        let target = parent.path().join("external-ui");
        let err = extract_zip_with_limits(&zip, &target, 16, 12).unwrap_err();
        assert!(
            err.to_string()
                .contains("exceeds maximum extracted size of 12 bytes"),
            "{err}"
        );
        // Atomic staging: neither partial entries nor the target directory exist on failure.
        assert!(!target.exists());
        assert!(!target.join("a.txt").exists());
        assert!(!target.join("b.txt").exists());
        // No leftover staging directory either.
        assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 0);
    }

    #[test]
    fn replaces_existing_nested_dir_and_cleans_stale_files() {
        let parent = tempfile::tempdir().unwrap();
        let target = parent.path().join("ui");

        let v1 = make_zip(&[
            ("panel-v1/index.html", b"v1"),
            ("panel-v1/_nuxt/old.js", b"old"),
            ("panel-v1/legacy.txt", b"stale"),
        ]);
        extract_zip(&v1, &target).unwrap();
        assert_eq!(
            std::fs::read_to_string(target.join("index.html")).unwrap(),
            "v1"
        );
        assert!(target.join("_nuxt/old.js").is_file());
        assert!(target.join("legacy.txt").is_file());

        let v2 = make_zip(&[
            ("panel-v2/index.html", b"v2"),
            ("panel-v2/_nuxt/new.js", b"new"),
        ]);
        extract_zip(&v2, &target).unwrap();
        assert_eq!(
            std::fs::read_to_string(target.join("index.html")).unwrap(),
            "v2"
        );
        assert_eq!(
            std::fs::read_to_string(target.join("_nuxt/new.js")).unwrap(),
            "new"
        );
        assert!(!target.join("_nuxt/old.js").exists());
        assert!(!target.join("legacy.txt").exists());
        // Only the final `ui` directory remains in parent (no leftover staging/backup).
        assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 1);
    }

    #[test]
    fn rejects_empty_or_corrupt_archive_without_clobbering_existing_ui() {
        let parent = tempfile::tempdir().unwrap();
        let target = parent.path().join("ui");
        let v1 = make_zip(&[("index.html", b"keep-me")]);
        extract_zip(&v1, &target).unwrap();

        let empty = make_zip(&[]);
        let err = extract_zip(&empty, &target).unwrap_err();
        assert!(err.to_string().contains("no extractable files"), "{err}");
        assert_eq!(
            std::fs::read_to_string(target.join("index.html")).unwrap(),
            "keep-me"
        );

        let err = extract_zip(b"<html>404 not a zip</html>", &target).unwrap_err();
        assert!(err.to_string().contains("not a valid zip archive"), "{err}");
        assert_eq!(
            std::fs::read_to_string(target.join("index.html")).unwrap(),
            "keep-me"
        );
        assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 1);
    }

    #[test]
    fn in_place_replacement_cleans_nested_dirs_and_preserves_target() {
        let target = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(target.path().join("_nuxt")).unwrap();
        std::fs::write(target.path().join("_nuxt/old.js"), "old").unwrap();
        std::fs::write(target.path().join("index.html"), "old").unwrap();

        let staging = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(staging.path().join("_nuxt")).unwrap();
        std::fs::write(staging.path().join("_nuxt/new.js"), "new").unwrap();
        std::fs::write(staging.path().join("index.html"), "new").unwrap();

        replace_dir_contents_in_place(staging.path(), target.path(), None).unwrap();
        assert_eq!(
            std::fs::read_to_string(target.path().join("index.html")).unwrap(),
            "new"
        );
        assert_eq!(
            std::fs::read_to_string(target.path().join("_nuxt/new.js")).unwrap(),
            "new"
        );
        assert!(!target.path().join("_nuxt/old.js").exists());
    }

    #[test]
    fn parse_external_ui_url_validates_scheme_and_extracts_host_port() {
        assert_eq!(
            parse_external_ui_url(DEFAULT_EXTERNAL_UI_URL).unwrap(),
            ("github.com".to_owned(), 443)
        );
        assert_eq!(
            parse_external_ui_url("http://127.0.0.1:8080/ui.zip").unwrap(),
            ("127.0.0.1".to_owned(), 8080)
        );
        assert_eq!(
            parse_external_ui_url("http://[::1]:9000/ui.zip").unwrap(),
            ("::1".to_owned(), 9000)
        );
        assert!(parse_external_ui_url("file:///etc/passwd").is_err());
        assert!(parse_external_ui_url("ftp://example.com/ui.zip").is_err());
        assert!(parse_external_ui_url("not-a-url").is_err());
    }
}
