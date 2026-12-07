//! Resolver-file path canonicalization helpers.
//!
//! `/etc/resolv.conf` is often a symlink whose final target is temporarily
//! absent (most commonly a dangling systemd-resolved link). Crash recovery
//! still needs the directory the kernel would have used for that final
//! object, including symlinks that appear before a `..` component.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug)]
enum PathToken {
    Root,
    CurDir,
    ParentDir,
    /// A trailing separator is a kernel requirement that the preceding
    /// object be a directory. `Path::components()` normalizes that edge
    /// away, so carry it explicitly through symlink expansion.
    RequireDir,
    Normal(OsString),
}

#[cfg(unix)]
fn has_trailing_directory_requirement(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    bytes.len() > 1 && (bytes.last() == Some(&b'/') || bytes.ends_with(b"/."))
}

#[cfg(not(unix))]
fn has_trailing_directory_requirement(path: &Path) -> bool {
    let text = path.as_os_str().to_string_lossy();
    text.len() > 1
        && (text.ends_with('/')
            || text.ends_with('\\')
            || text.ends_with("/.")
            || text.ends_with("\\."))
}

fn path_tokens(path: &Path) -> VecDeque<PathToken> {
    let mut tokens: VecDeque<_> = path
        .components()
        .map(|component| match component {
            Component::RootDir => PathToken::Root,
            Component::CurDir => PathToken::CurDir,
            Component::ParentDir => PathToken::ParentDir,
            Component::Normal(part) => PathToken::Normal(part.to_os_string()),
            // Unix has no path prefixes. This helper is compiled only for
            // Unix callers; keeping the arm exhaustive costs nothing there.
            Component::Prefix(prefix) => PathToken::Normal(prefix.as_os_str().to_os_string()),
        })
        .collect();
    if has_trailing_directory_requirement(path) {
        tokens.push_back(PathToken::RequireDir);
    }
    tokens
}

fn join_parts(rooted: bool, parts: &[OsString]) -> PathBuf {
    let mut out = if rooted {
        PathBuf::from("/")
    } else {
        PathBuf::new()
    };
    for part in parts {
        out.push(part);
    }
    out
}

fn push_parent(rooted: bool, parts: &mut Vec<OsString>) {
    let parent = OsString::from("..");
    if parts.last().is_some_and(|part| part != &parent) {
        parts.pop();
    } else if !rooted {
        parts.push(parent);
    }
}

/// Resolve every symlink in `path` that exists, even when the final target
/// is absent. `..` is applied only after the preceding components have been
/// resolved, matching kernel path traversal for paths such as
/// `link/../resolved/resolv.conf` where `link` is itself a symlink.
///
/// Kernel traversal dies at the first missing intermediate component: for
/// `/run/missing/../resolved/resolv.conf` it never evaluates the `..`, so
/// the reachable `/run/resolved/resolv.conf` is *not* the kernel's target.
/// Once a component proves absent (or a non-directory) with tokens still
/// queued, resolution therefore stops collapsing and the remainder is
/// appended literally — the result stays as unreachable as the input, and
/// operations on it fail loudly instead of rewriting a file the system
/// resolver path can never reach. Only the final component may be absent:
/// that is the dangling-target case this helper exists for.
///
/// Unresolvable or looping links are left in their lexical form after the
/// same 40-expansion bound used by the kernel's symlink traversal. The
/// result is lexical, not a proof that any component exists.
fn resolve_dangling_symlinks(path: &Path) -> PathBuf {
    fn finish(rooted: bool, parts: &[OsString], require_dir: bool) -> PathBuf {
        let mut out = join_parts(rooted, parts);
        if require_dir {
            out.push("");
        }
        out
    }

    let mut queue = path_tokens(path);
    let mut rooted = false;
    let mut parts: Vec<OsString> = Vec::new();
    let mut expansions = 0usize;
    let mut require_dir = false;

    while let Some(token) = queue.pop_front() {
        match token {
            PathToken::Root => {
                require_dir = false;
                rooted = true;
                parts.clear();
            }
            PathToken::CurDir => {}
            PathToken::ParentDir => {
                require_dir = false;
                push_parent(rooted, &mut parts);
            }
            PathToken::RequireDir => require_dir = true,
            PathToken::Normal(name) => {
                require_dir = false;
                let candidate = join_parts(rooted, &parts).join(&name);
                let destination = if expansions < 40 {
                    fs::read_link(&candidate).ok()
                } else {
                    None
                };
                if let Some(destination) = destination {
                    expansions += 1;
                    let mut expanded = path_tokens(&destination);
                    expanded.extend(queue);
                    queue = expanded;
                    continue;
                }
                if !queue.is_empty() {
                    let traversable = fs::symlink_metadata(&candidate)
                        .is_ok_and(|metadata| metadata.file_type().is_dir());
                    if !traversable {
                        // Dead point: the kernel cannot enter this component,
                        // so nothing after it — including `..` — is ever
                        // evaluated. Append the rest literally; even a root
                        // token from a queued absolute symlink expansion must
                        // not reset the prefix, or the output could become a
                        // reachable path the input never resolves to.
                        parts.push(name);
                        for remaining in queue {
                            match remaining {
                                PathToken::Normal(part) => {
                                    require_dir = false;
                                    parts.push(part);
                                }
                                PathToken::ParentDir => {
                                    require_dir = false;
                                    parts.push(OsString::from(".."));
                                }
                                PathToken::RequireDir => require_dir = true,
                                PathToken::CurDir | PathToken::Root => {}
                            }
                        }
                        return finish(rooted, &parts, require_dir);
                    }
                }
                parts.push(name);
            }
        }
    }
    finish(rooted, &parts, require_dir)
}

/// Canonicalize an existing path, with a dangling-final-symlink fallback
/// that still resolves intermediate symlinks in kernel order.
pub fn canonicalize_or_resolve_dangling(path: &Path) -> PathBuf {
    // Some Unix realpath implementations drop a trailing slash carried by
    // an intermediate symlink even though path traversal still answers
    // ENOTDIR. Resolve first only enough to preserve that edge; existing
    // paths otherwise keep the platform canonical form.
    let resolved = resolve_dangling_symlinks(path);
    if has_trailing_directory_requirement(&resolved) {
        return resolved;
    }
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    resolved
}

#[cfg(all(test, unix))]
mod tests {
    use super::canonicalize_or_resolve_dangling;

    #[test]
    fn parent_components_apply_after_intermediate_symlink_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        let net = dir.path().join("state").join("net");
        let resolved_dir = dir.path().join("state").join("resolved");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::create_dir_all(&net).unwrap();
        std::fs::create_dir_all(&resolved_dir).unwrap();
        std::os::unix::fs::symlink(&net, run.join("link")).unwrap();
        let logical = run
            .join("link")
            .join("..")
            .join("resolved")
            .join("resolv.conf");
        let dangling = dir.path().join("resolv.conf");
        std::os::unix::fs::symlink(&logical, &dangling).unwrap();

        assert_eq!(
            canonicalize_or_resolve_dangling(&dangling),
            std::fs::canonicalize(&resolved_dir)
                .unwrap()
                .join("resolv.conf")
        );
    }

    #[test]
    fn trailing_directory_requirement_survives_dangling_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("resolved.conf");
        std::fs::write(&target, b"nameserver 192.0.2.1\n").unwrap();
        let mut destination = target.clone().into_os_string();
        destination.push("/");
        let logical = dir.path().join("resolv.conf");
        std::os::unix::fs::symlink(destination, &logical).unwrap();

        let resolved = canonicalize_or_resolve_dangling(&logical);
        assert_ne!(
            resolved.as_os_str().as_encoded_bytes(),
            target.as_os_str().as_encoded_bytes(),
            "a trailing slash makes the file-as-final-component path ENOTDIR"
        );
        assert!(
            resolved.as_os_str().to_string_lossy().ends_with('/'),
            "the unresolved output must retain the trailing-directory requirement: {resolved:?}"
        );
        assert!(
            std::fs::write(&resolved, b"nameserver 198.18.0.2\n").is_err(),
            "the resolved form must fail like the kernel instead of rewriting the file"
        );
    }

    #[test]
    fn trailing_dot_directory_requirement_survives_dangling_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("resolved.conf");
        std::fs::write(&target, b"nameserver 192.0.2.1\n").unwrap();
        let mut destination = target.clone().into_os_string();
        destination.push("/.");
        let logical = dir.path().join("resolv.conf");
        std::os::unix::fs::symlink(destination, &logical).unwrap();

        let resolved = canonicalize_or_resolve_dangling(&logical);
        assert_ne!(
            resolved.as_os_str().as_encoded_bytes(),
            target.as_os_str().as_encoded_bytes(),
            "a trailing /. makes the file-as-final-component path ENOTDIR"
        );
        assert!(
            resolved.as_os_str().to_string_lossy().ends_with('/'),
            "the unresolved output must retain the trailing-directory requirement: {resolved:?}"
        );
        assert!(
            std::fs::write(&resolved, b"nameserver 198.18.0.2\n").is_err(),
            "the resolved form must fail like the kernel instead of rewriting the file"
        );
    }

    #[test]
    fn missing_intermediate_directory_stays_kernel_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        let resolved_dir = run.join("resolved");
        std::fs::create_dir_all(&resolved_dir).unwrap();
        std::fs::write(resolved_dir.join("resolv.conf"), b"nameserver 192.0.2.1\n").unwrap();
        // `missing` does not exist: the kernel answers ENOENT at that
        // component and never evaluates the `..` after it. Collapsing the
        // parent component lexically would produce the reachable but
        // kernel-unreachable `run/resolved/resolv.conf`.
        let logical = run
            .join("missing")
            .join("..")
            .join("resolved")
            .join("resolv.conf");
        let dangling = dir.path().join("resolv.conf");
        std::os::unix::fs::symlink(&logical, &dangling).unwrap();

        let resolved = canonicalize_or_resolve_dangling(&dangling);
        let falsely_reachable = std::fs::canonicalize(&resolved_dir)
            .unwrap()
            .join("resolv.conf");
        assert_ne!(
            resolved, falsely_reachable,
            "a kernel-unreachable resolver path must not be rewritten as its lexical collapse"
        );
        assert!(
            resolved.to_string_lossy().contains("missing"),
            "the unresolved output must retain the dead component so operations fail like the kernel: {resolved:?}"
        );
    }
}
