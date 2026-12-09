//! Optional auto-download for a third-party web dashboard (issue #223).
//!
//! Compiled only with the `external-ui-download` feature. Fetches the zip named
//! by `external-ui-url` and extracts it into the `external-ui` directory, so the
//! API server can then serve it at `/ui`. Kept behind a feature because the
//! `zip` dependency grows the binary against the ADR-0007 size caps.

use anyhow::Context;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use tracing::info;

/// Maximum number of entries accepted from an external UI zip archive.
const MAX_EXTRACTED_FILES: usize = 4096;
/// Maximum total decompressed bytes accepted from an external UI zip archive (128 MiB).
const MAX_EXTRACTED_BYTES: u64 = 128 * 1024 * 1024;

/// Download the archive at `url` and extract it into `dir`.
///
/// GitHub branch/release zips wrap every entry in a single `<repo>-<ref>/`
/// directory; that common top-level prefix is stripped so the dashboard's
/// `index.html` lands directly in `dir`. Returns an error for the caller to log
/// — a failed download is non-fatal (the server falls back to the built-in UI).
pub async fn download_external_ui(url: &str, dir: &Path) -> anyhow::Result<()> {
    info!("Downloading external UI from {url} into {}", dir.display());
    let bytes = crate::internal_http::fetch_direct(url)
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

fn create_staging_dir(dir: &Path) -> anyhow::Result<PathBuf> {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory {}", parent.display()))?;
    let base = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("external-ui");
    loop {
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = parent.join(format!(".{base}.extract.{}.{seq}", std::process::id()));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("creating external UI staging dir {}", candidate.display())
                });
            }
        }
    }
}

fn extract_zip_with_limits(
    bytes: &[u8],
    dir: &Path,
    max_files: usize,
    max_bytes: u64,
) -> anyhow::Result<()> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).context("not a valid zip archive")?;
    if archive.len() > max_files {
        anyhow::bail!(
            "external UI archive contains {} entries, exceeding limit of {max_files}",
            archive.len()
        );
    }
    let strip = common_top_level(&archive);
    // Extract into a fresh sibling staging dir so a mid-archive failure
    // (corrupt deflate stream or size-cap rejection) never leaves a partial
    // `external-ui` directory on disk to break built-in fallback or suppress
    // retry on subsequent startups.
    let staging = create_staging_dir(dir)?;
    let extract_result = (|| -> anyhow::Result<()> {
        let mut total_bytes: u64 = 0;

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
            let out = staging.join(rel);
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
            }
        }
        Ok(())
    })();

    if let Err(err) = extract_result {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(err);
    }

    if dir.exists() {
        // Caller pre-created `dir` (e.g. unit tests passing a tempdir): move
        // each extracted top-level entry into place, then clean up staging.
        let move_result = (|| -> anyhow::Result<()> {
            for entry in std::fs::read_dir(&staging)? {
                let entry = entry?;
                let dest = dir.join(entry.file_name());
                std::fs::rename(entry.path(), &dest)?;
            }
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(&staging);
        move_result?;
    } else if let Err(err) = std::fs::rename(&staging, dir) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(err)
            .with_context(|| format!("committing external UI directory {}", dir.display()));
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
    if archive
        .file_names()
        .filter_map(Result::ok)
        .all(|n| n == top || n.starts_with(&prefix))
    {
        Some(PathBuf::from(top))
    } else {
        None
    }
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
}
