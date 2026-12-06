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
    Normal(OsString),
}

fn path_tokens(path: &Path) -> VecDeque<PathToken> {
    path.components()
        .map(|component| match component {
            Component::RootDir => PathToken::Root,
            Component::CurDir => PathToken::CurDir,
            Component::ParentDir => PathToken::ParentDir,
            Component::Normal(part) => PathToken::Normal(part.to_os_string()),
            // Unix has no path prefixes. This helper is compiled only for
            // Unix callers; keeping the arm exhaustive costs nothing there.
            Component::Prefix(prefix) => PathToken::Normal(prefix.as_os_str().to_os_string()),
        })
        .collect()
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
/// Unresolvable or looping links are left in their lexical form after the
/// same 40-expansion bound used by the kernel's symlink traversal. The
/// result is lexical, not a proof that any component exists.
fn resolve_dangling_symlinks(path: &Path) -> PathBuf {
    let mut queue = path_tokens(path);
    let mut rooted = false;
    let mut parts: Vec<OsString> = Vec::new();
    let mut expansions = 0usize;

    while let Some(token) = queue.pop_front() {
        match token {
            PathToken::Root => {
                rooted = true;
                parts.clear();
            }
            PathToken::CurDir => {}
            PathToken::ParentDir => push_parent(rooted, &mut parts),
            PathToken::Normal(name) => {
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
                } else {
                    parts.push(name);
                }
            }
        }
    }
    join_parts(rooted, &parts)
}

/// Canonicalize an existing path, with a dangling-final-symlink fallback
/// that still resolves intermediate symlinks in kernel order.
pub fn canonicalize_or_resolve_dangling(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    resolve_dangling_symlinks(path)
}

#[cfg(test)]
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
}
