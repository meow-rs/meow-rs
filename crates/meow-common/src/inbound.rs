//! The routing policy a named `listeners:` entry declares — carried onto
//! each flow's [`Metadata`] before routing, exactly where upstream's
//! `BaseOption.Additions` (`WithSpecialProxy`/`WithSpecialRules`) stamp
//! it.
//!
//! The override holds *names*, never adapters: the tunnel resolves them
//! per flow against the live route table, so a group reference keeps
//! resolving the group's current members across config reloads (a
//! startup-cached `Arc<dyn Proxy>` would freeze them).

use crate::metadata::Metadata;
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;
use std::sync::Arc;

/// `listeners[].proxy` + `listeners[].rule` — a named inbound's
/// forced-route override, immutable after config build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundRouteOverride {
    /// Forced proxy/group name — lands on `metadata.special_route` and
    /// resolves before all mode dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<SmolStr>,
    /// `sub-rules:` block name — lands on `metadata.special_route` and
    /// replaces the top-level rule list for this flow's scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<SmolStr>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disallow_private: bool,
}

impl InboundRouteOverride {
    /// Normalize raw `proxy`/`rule` values — empty strings mean unset,
    /// and an entry carrying neither yields `None` (no override).
    pub fn new(proxy: Option<&str>, rule: Option<&str>) -> Option<Self> {
        Self::with_policy(proxy, rule, false)
    }

    pub fn with_policy(
        proxy: Option<&str>,
        rule: Option<&str>,
        disallow_private: bool,
    ) -> Option<Self> {
        let o = Self {
            proxy: proxy.filter(|s| !s.is_empty()).map(SmolStr::from),
            rule: rule.filter(|s| !s.is_empty()).map(SmolStr::from),
            disallow_private,
        };
        (o.proxy.is_some() || o.rule.is_some() || o.disallow_private).then_some(o)
    }

    /// Stamp the override onto `metadata` — run at the same sites
    /// upstream's `Additions` execute: inbound flow construction, before
    /// routing, eager destination resolution, or any rule scan. Each set
    /// half overwrites what the flow carries and a `None` half leaves it,
    /// exactly as upstream's per-field `SpecialProxy`/`SpecialRules`
    /// assignments do; a route shared with other clones is copied first
    /// (`Arc::make_mut`), never mutated out from under them.
    pub fn apply(&self, metadata: &mut Metadata) {
        if self.disallow_private {
            metadata.disallow_private = true;
        }
        if self.proxy.is_none() && self.rule.is_none() {
            return;
        }
        match &mut metadata.special_route {
            slot @ None => {
                *slot = Some(Arc::new(Self {
                    proxy: self.proxy.clone(),
                    rule: self.rule.clone(),
                    disallow_private: false,
                }));
            }
            Some(route) => {
                let route = Arc::make_mut(route);
                if let Some(p) = &self.proxy {
                    route.proxy = Some(p.clone());
                }
                if let Some(r) = &self.rule {
                    route.rule = Some(r.clone());
                }
            }
        }
    }

    pub fn apply_owned_arc(ov: Option<Arc<Self>>, metadata: &mut Metadata) {
        let Some(ov) = ov else {
            return;
        };
        if ov.disallow_private {
            metadata.disallow_private = true;
        }
        if ov.proxy.is_some() || ov.rule.is_some() {
            metadata.special_route = Some(ov);
        }
    }
}
