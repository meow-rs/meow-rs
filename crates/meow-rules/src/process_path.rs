//! PROCESS-PATH rule — matches on `Metadata.process_path`.
//!
//! Three match modes (checked in order):
//!
//! 1. Payload contains `*`: case-insensitive glob match against the full path.
//! 2. Payload starts with `/` (or `\`): prefix match against the full path
//!    (trailing path separators are trimmed unless the payload is the bare root).
//!    `PROCESS-PATH,/usr/local/bin,PROXY` matches any binary under that dir.
//!    **Divergence from upstream** — upstream (`rules/common/process.go`) uses
//!    exact string equality only.  Class B per ADR-0002: prefix is additive
//!    (exact paths still match as prefix-of-themselves); no previously-working
//!    config breaks.
//! 3. Otherwise: exact match against the filename component only (same as
//!    PROCESS-NAME — useful fallback for mixed configs).
//!
//! If `Metadata.process_path` is empty (process lookup failed or not
//! supported), the rule never matches.  No warn at match time (would spam
//! logs on every packet).
//!
//! upstream: `rules/common/process.go`

use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};

use crate::adapter::{intern_adapter, Adapter};
use smol_str::SmolStr;
use std::path::Path;

pub struct ProcessPathRule {
    payload: SmolStr,
    mode: MatchMode,
    adapter: Adapter,
}

#[derive(Debug)]
enum MatchMode {
    /// Payload contains `*` — glob match via inline expansion.
    Glob(regex::Regex),
    /// Payload starts with `/` or `\` — prefix match.
    Prefix,
    /// Otherwise — exact match on filename component.
    Exact,
}

/// Exact match or path-component prefix match shared by [`ProcessPathRule`]
/// and `meow-tunnel`'s compiled rule IR so both paths stay in lockstep.
///
/// - `/usr/bin` matches `/usr/bin` and `/usr/bin/curl`, not `/usr/bin-extra`.
/// - `/usr/bin/` (explicit trailing separator) matches children such as
///   `/usr/bin/curl`, not a bare file named `/usr/bin`.
/// - `/` matches any absolute path starting with `/` (or `\`).
pub fn prefix_matches(payload: &str, process_path: &str) -> bool {
    let trailing_sep = payload.ends_with(['/', '\\']);
    let trimmed = payload.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return process_path.starts_with('/') || process_path.starts_with('\\');
    }
    if !trailing_sep && process_path == trimmed {
        return true;
    }
    process_path
        .strip_prefix(trimmed)
        .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'))
}

impl ProcessPathRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, String> {
        let mode = if payload.contains('*') {
            // Expand `*` to `[^/\\]*` (matches within a single path component).
            // `?` wildcard is not supported — upstream does not support it either.
            let escaped = regex::escape(payload);
            let pattern = escaped.replace(r"\*", r"[^/\\]*");
            let re = regex::Regex::new(&format!("^(?i){pattern}$"))
                .map_err(|e| format!("invalid PROCESS-PATH glob '{payload}': {e}"))?;
            MatchMode::Glob(re)
        } else if payload.starts_with('/') || payload.starts_with('\\') {
            MatchMode::Prefix
        } else {
            MatchMode::Exact
        };

        Ok(Self {
            payload: payload.into(),
            mode,
            adapter: intern_adapter(adapter),
        })
    }

    fn matches(&self, process_path: &str) -> bool {
        if process_path.is_empty() {
            return false;
        }
        match &self.mode {
            MatchMode::Glob(re) => re.is_match(process_path),
            MatchMode::Prefix => prefix_matches(&self.payload, process_path),
            MatchMode::Exact => {
                // Exact match on the filename component (same as PROCESS-NAME fallback).
                let filename = Path::new(process_path)
                    .file_name()
                    .and_then(|f| f.to_str())
                    .unwrap_or(process_path);
                filename == &*self.payload
            }
        }
    }
}

impl Rule for ProcessPathRule {
    fn rule_type(&self) -> RuleType {
        RuleType::ProcessPath
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        self.matches(&metadata.process_path)
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.payload
    }

    fn should_find_process(&self) -> bool {
        // `find_process` has real implementations only where
        // `PROCESS_LOOKUP_SUPPORTED`; elsewhere demanding it is pure cost
        // (#625). An inbound that supplies `metadata.process_path` needs
        // no lookup either way.
        meow_common::process_lookup::PROCESS_LOOKUP_SUPPORTED
    }

    fn never_matches(&self) -> bool {
        // Where neither a native lookup nor the inbound can fill
        // `metadata.process_path`, it stays empty — and `matches` is
        // `false` on an empty path for every payload (#625).
        !meow_common::process_lookup::process_info_available()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::{Metadata, RuleMatchHelper};

    fn helper() -> RuleMatchHelper {
        RuleMatchHelper
    }

    fn meta_path(path: &str) -> Metadata {
        Metadata {
            process_path: path.into(),
            ..Default::default()
        }
    }

    #[test]
    fn process_path_exact_match_by_filename() {
        let r = ProcessPathRule::new("curl", "DIRECT").unwrap();
        assert!(r.match_metadata(&meta_path("/usr/bin/curl"), &helper()));
        assert!(!r.match_metadata(&meta_path("/usr/bin/wget"), &helper()));
    }

    #[test]
    fn process_path_prefix_match_with_leading_slash() {
        // Divergence from upstream exact-match — Class B per ADR-0002.
        let r = ProcessPathRule::new("/usr/local/bin", "PROXY").unwrap();
        assert!(r.match_metadata(&meta_path("/usr/local/bin/node"), &helper()));
        assert!(r.match_metadata(&meta_path("/usr/local/bin/npm"), &helper()));
        assert!(!r.match_metadata(&meta_path("/usr/bin/curl"), &helper()));

        // Trailing separator trims cleanly without breaking component boundary.
        let r_slash = ProcessPathRule::new("/usr/local/bin/", "PROXY").unwrap();
        assert!(r_slash.match_metadata(&meta_path("/usr/local/bin/node"), &helper()));
        assert!(!r_slash.match_metadata(&meta_path("/usr/local/bin-extra/node"), &helper()));
    }

    #[test]
    fn process_path_exact_full_path() {
        let r = ProcessPathRule::new("/usr/bin/curl", "DIRECT").unwrap();
        assert!(r.match_metadata(&meta_path("/usr/bin/curl"), &helper()));
        // Prefix: /usr/bin/curl is NOT a prefix of /usr/bin/curl-extra
        // (well it technically is, so let's check the expected behavior)
        assert!(!r.match_metadata(&meta_path("/usr/bin/curl-extra"), &helper()));
    }

    #[test]
    fn process_path_empty_process_path_never_matches() {
        let r = ProcessPathRule::new("curl", "DIRECT").unwrap();
        assert!(!r.match_metadata(&meta_path(""), &helper()));
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn process_path_live_and_demands_lookup_supported() {
        let r = ProcessPathRule::new("curl", "DIRECT").unwrap();
        assert!(!r.never_matches());
        assert!(r.should_find_process());
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    #[test]
    fn process_path_dead_and_demands_nothing_unsupported() {
        let r = ProcessPathRule::new("curl", "DIRECT").unwrap();
        assert!(r.never_matches());
        assert!(!r.should_find_process());
    }

    #[test]
    fn process_path_glob_match() {
        let r = ProcessPathRule::new("/usr/bin/node*", "PROXY").unwrap();
        assert!(r.match_metadata(&meta_path("/usr/bin/node"), &helper()));
        assert!(r.match_metadata(&meta_path("/usr/bin/node18"), &helper()));
    }

    #[test]
    fn process_path_trailing_slash_matches_children_only() {
        let dir_rule = ProcessPathRule::new("/usr/local/bin/", "PROXY").unwrap();
        assert!(dir_rule.match_metadata(&meta_path("/usr/local/bin/node"), &helper()));
        assert!(!dir_rule.match_metadata(&meta_path("/usr/local/bin"), &helper()));
        assert!(!dir_rule.match_metadata(&meta_path("/usr/local/bin-extra/node"), &helper()));

        let root_rule = ProcessPathRule::new("/", "PROXY").unwrap();
        assert!(root_rule.match_metadata(&meta_path("/usr/local/bin/node"), &helper()));
        assert!(!root_rule.match_metadata(&meta_path("relative/node"), &helper()));
    }
}
