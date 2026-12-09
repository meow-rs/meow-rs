//! `GEOSITE,<category>,<target>[,no-resolve]` rule — matches `Metadata.rule_host`
//! against a named category in the shared `GeositeDB`.
//!
//! upstream: `rules/geosite.go::Match`
//!
//! The `no-resolve` option is accepted for config compatibility but is a
//! no-op: GEOSITE matches on the domain only, and upstream never calls
//! `helper.ResolveIP` — so this rule never demands resolution (#625).

use std::sync::Arc;

use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};

use crate::adapter::{intern_adapter, Adapter};
use smol_str::SmolStr;

use crate::geosite::GeositeDB;

pub struct GeoSiteRule {
    /// Lower-cased category name, including any `@attribute` suffix.
    category: SmolStr,
    /// Pre-resolved canonical bucket keys in `db` (computed once at build time
    /// so `@attr` matching does zero per-connection allocation).
    resolved_keys: Option<Vec<String>>,
    /// Raw payload preserved for diagnostics / API introspection.
    payload_raw: SmolStr,
    adapter: Adapter,
    /// Shared DB loaded once at startup. `None` when the DB file was not
    /// found at startup; matching always returns false.
    db: Option<Arc<GeositeDB>>,
}

impl GeoSiteRule {
    /// Construct a rule. `payload` may contain an `@suffix` (e.g.
    /// `"microsoft@cn"`); the suffix is pre-resolved against `db` so matching
    /// uses [`GeositeDB::lookup_resolved`] without per-call allocation.
    pub fn new(payload: &str, adapter: &str, db: Option<Arc<GeositeDB>>) -> Self {
        let category: SmolStr = payload.trim().to_ascii_lowercase().into();
        let resolved_keys = if category.is_empty() {
            None
        } else {
            db.as_ref().and_then(|d| d.resolve_keys(&category))
        };
        Self {
            category,
            resolved_keys,
            payload_raw: payload.into(),
            adapter: intern_adapter(adapter),
            db,
        }
    }

    pub fn category(&self) -> &str {
        &self.category
    }

    pub fn db(&self) -> Option<&Arc<GeositeDB>> {
        self.db.as_ref()
    }
}

impl Rule for GeoSiteRule {
    fn rule_type(&self) -> RuleType {
        RuleType::GeoSite
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        self.match_domain(metadata.rule_host()) == Some(true)
    }

    fn match_domain(&self, domain: &str) -> Option<bool> {
        let (Some(db), Some(keys)) = (self.db.as_ref(), self.resolved_keys.as_ref()) else {
            return Some(false);
        };
        let host = domain.trim_end_matches('.');
        if host.is_empty() {
            return Some(false);
        }
        Some(keys.iter().all(|key| db.lookup_resolved(key, host)))
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.payload_raw
    }

    /// The category's domain count in the loaded DB — mihomo's
    /// `GetRecodeSize`. `-1` when no DB loaded or the category is absent
    /// from it (an `@attr` combination has no single stored count).
    fn size(&self) -> i64 {
        self.db
            .as_ref()
            .and_then(|db| db.domain_count(&self.category))
            .map_or(-1, |n| n as i64)
    }

    fn should_resolve_ip(&self) -> bool {
        // Upstream GEOSITE never calls `helper.ResolveIP` — it matches the
        // domain only, so demanding a local resolution per connection would
        // be pure cost (and a DNS-leak surface for proxy-bound names).
        false
    }

    fn never_matches(&self) -> bool {
        // The DB is loaded once at startup and never mutated afterwards, so
        // a missing DB, empty category name, or category absent from the DB
        // is a permanent no-match.
        self.resolved_keys.is_none()
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geosite::GeositeDB;

    fn helper() -> RuleMatchHelper {
        RuleMatchHelper
    }

    fn meta_host(host: &str) -> Metadata {
        Metadata {
            host: host.into(),
            ..Default::default()
        }
    }

    fn db_with(categories: &[(&str, &[&str])]) -> Arc<GeositeDB> {
        let mut db = GeositeDB::empty();
        for (cat, domains) in categories {
            for d in *domains {
                db.insert(cat, d);
            }
        }
        Arc::new(db)
    }

    /// A1 — known category + known domain matches.
    /// upstream: rules/geosite.go::Match
    #[test]
    fn matches_known_category_domain() {
        let db = db_with(&[("test", &["example.com"])]);
        let r = GeoSiteRule::new("test", "DIRECT", Some(db));
        assert!(r.match_metadata(&meta_host("example.com"), &helper()));
    }

    /// A2 — domain not in category → no match.
    #[test]
    fn no_match_domain_not_in_category() {
        let db = db_with(&[("test", &["example.com"])]);
        let r = GeoSiteRule::new("test", "DIRECT", Some(db));
        assert!(!r.match_metadata(&meta_host("other.com"), &helper()));
    }

    /// A3 — unknown category → no match (no error).
    #[test]
    fn no_match_unknown_category() {
        let db = db_with(&[("cn", &["baidu.com"])]);
        let r = GeoSiteRule::new("zz", "DIRECT", Some(db));
        assert!(!r.match_metadata(&meta_host("cn-domain.cn"), &helper()));
    }

    /// A4 — absent DB → always no-match.
    #[test]
    fn absent_db_always_no_match() {
        let r = GeoSiteRule::new("cn", "DIRECT", None);
        assert!(!r.match_metadata(&meta_host("example.com"), &helper()));
    }

    /// A5 — case-insensitive category match.
    /// upstream: rules/geosite.go::Match
    #[test]
    fn category_case_insensitive() {
        let db = db_with(&[("cn", &["baidu.com"])]);
        let r = GeoSiteRule::new("CN", "DIRECT", Some(db));
        assert!(r.match_metadata(&meta_host("baidu.com"), &helper()));
    }

    /// A6 — mixed case category.
    #[test]
    fn category_case_insensitive_mixed() {
        let db = db_with(&[("geolocation-!cn", &["google.com"])]);
        let r = GeoSiteRule::new("GeOlOcAtIoN-!CN", "REJECT", Some(db));
        assert!(r.match_metadata(&meta_host("google.com"), &helper()));
    }

    /// Empty host → no match.
    #[test]
    fn empty_host_no_match() {
        let db = db_with(&[("cn", &["baidu.com"])]);
        let r = GeoSiteRule::new("cn", "DIRECT", Some(db));
        assert!(!r.match_metadata(&meta_host(""), &helper()));
    }

    /// rule_type is GeoSite.
    #[test]
    fn rule_type_is_geosite() {
        let r = GeoSiteRule::new("cn", "DIRECT", None);
        assert_eq!(r.rule_type(), RuleType::GeoSite);
    }

    /// GEOSITE never demands resolution — upstream parity (the domain-only
    /// matcher cannot use a resolved IP anyway). Regression for #625.
    #[test]
    fn should_resolve_ip_always_false() {
        let db = db_with(&[("cn", &["cn.example"])]);
        assert!(!GeoSiteRule::new("cn", "DIRECT", Some(db)).should_resolve_ip());
    }

    /// A category absent from a *loaded* DB can never fire — third arm of
    /// `never_matches` (db present, `resolve_keys` → None).
    #[test]
    fn absent_category_never_matches() {
        let db = db_with(&[("cn", &["baidu.com"])]);
        let r = GeoSiteRule::new("zz", "DIRECT", Some(Arc::clone(&db)));
        assert!(r.never_matches());
        assert!(!r.match_metadata(&meta_host("baidu.com"), &helper()));
        // Sanity counter-case: a present category stays live.
        let live = GeoSiteRule::new("cn", "DIRECT", Some(db));
        assert!(!live.never_matches());
    }

    /// @suffix is preserved for matching and payload output.
    #[test]
    fn at_suffix_preserved_for_matching() {
        let db = db_with(&[
            ("microsoft", &["global.example"]),
            ("microsoft@cn", &["cn.example"]),
        ]);
        let r = GeoSiteRule::new("microsoft@cn", "DIRECT", Some(db));
        assert_eq!(r.category(), "microsoft@cn");
        assert_eq!(r.payload(), "microsoft@cn");
        assert!(r.match_metadata(&meta_host("cn.example"), &helper()));
        assert!(!r.match_metadata(&meta_host("global.example"), &helper()));
    }

    /// Uses sniff_host when set, same as other domain rules.
    #[test]
    fn uses_sniff_host() {
        let db = db_with(&[("cn", &["baidu.com"])]);
        let r = GeoSiteRule::new("cn", "DIRECT", Some(db));
        let mut m = meta_host("fake.com");
        m.sniff_host = "baidu.com".into();
        assert!(r.match_metadata(&m, &helper()));
    }
}
