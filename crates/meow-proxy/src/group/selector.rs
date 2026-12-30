use super::selector_store::SelectorWriter;
use async_trait::async_trait;
use meow_common::{
    AdapterType, DelayHistory, GroupDisplay, MeowError, Metadata, ProviderSlot, Proxy,
    ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, ProxySelection, Result,
};
use parking_lot::RwLock;
use smol_str::SmolStr;
use std::sync::Arc;

pub struct SelectorGroup {
    name: SmolStr,
    static_proxies: Vec<Arc<dyn Proxy>>,
    provider_slots: Vec<ProviderSlot>,
    provider_usage: Vec<Arc<super::ProviderUsage>>,
    /// Name of the currently selected proxy; `None` means fall back to the
    /// persisted store choice, then `default_selected`, then the first member.
    selected: RwLock<Option<SmolStr>>,
    /// Optional default pick used when neither an in-memory selection nor a
    /// valid persisted store entry is present (e.g. auto-created `GLOBAL`
    /// defaults to the final `MATCH` target without disturbing YAML
    /// declaration order in `all`).
    default_selected: Option<SmolStr>,
    /// Optional write-through persistence; primed at construction.
    store: Option<SelectorWriter>,
    health: ProxyHealth,
    display: GroupDisplay,
}

impl SelectorGroup {
    pub fn new(name: &str, proxies: Vec<Arc<dyn Proxy>>) -> Self {
        Self {
            name: SmolStr::from(name),
            static_proxies: proxies,
            provider_slots: Vec::new(),
            provider_usage: Vec::new(),
            selected: RwLock::new(None),
            default_selected: None,
            store: None,
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
        }
    }

    pub fn new_with_providers(
        name: &str,
        proxies: Vec<Arc<dyn Proxy>>,
        slots: Vec<ProviderSlot>,
    ) -> Self {
        Self {
            name: SmolStr::from(name),
            static_proxies: proxies,
            provider_slots: slots,
            provider_usage: Vec::new(),
            selected: RwLock::new(None),
            default_selected: None,
            store: None,
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
        }
    }

    /// Set an initial default member independent of index 0 in `members()`.
    /// Used when no runtime pick or live persisted choice applies (and as the
    /// fallback if a persisted choice no longer exists).
    #[must_use]
    pub fn with_default_selected(mut self, name: impl Into<SmolStr>) -> Self {
        self.default_selected = Some(name.into());
        self
    }

    /// Attach the epoch-fenced persistence writer. The saved choice is
    /// not copied out here: `selected_proxy` asks the store lazily, so
    /// the group serves the exact map the backing's `commit` adopts —
    /// adoption re-reads the file, and a build-time snapshot could name
    /// whatever it read before the file changed (issue #974 review).
    /// `select()` writes still flush through while the writer's
    /// generation owns the persistence epoch.
    #[must_use]
    pub fn with_store(mut self, store: SelectorWriter) -> Self {
        self.store = Some(store);
        self
    }

    /// Attach the group's `hidden:` / `icon:` keys, which `GET /proxies`
    /// reports on the group.
    #[must_use]
    pub fn with_display(mut self, display: GroupDisplay) -> Self {
        self.display = display;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_provider_usage(mut self, providers: Vec<Arc<super::ProviderUsage>>) -> Self {
        self.provider_usage = providers;
        self
    }

    fn contains_name(&self, name: &str) -> bool {
        if self.static_proxies.iter().any(|p| p.name() == name) {
            return true;
        }
        for slot in &self.provider_slots {
            let guard = slot.read();
            if guard.iter().any(|p| p.name() == name) {
                return true;
            }
        }
        false
    }

    /// Select the proxy with the given name. Returns `true` if found.
    /// Selection survives provider refreshes because it is stored by name.
    pub fn select(&self, name: &str) -> bool {
        if self.contains_name(name) {
            *self.selected.write() = Some(SmolStr::from(name));
            if let Some(store) = &self.store {
                store.set(&self.name, name);
            }
            true
        } else {
            false
        }
    }

    /// The name this group would dial: a `select()`/`force_set` pick in
    /// the lock first, else the store's saved choice — read lazily so it
    /// always reflects the map the persistence backing serves.
    fn effective_selection(&self) -> Option<SmolStr> {
        self.selected.read().clone().or_else(|| {
            self.store
                .as_ref()
                .and_then(|store| store.get(&self.name))
                .map(SmolStr::from)
        })
    }

    fn find_member(&self, name: &str) -> Option<Arc<dyn Proxy>> {
        for p in &self.static_proxies {
            if p.name() == name {
                return Some(Arc::clone(p));
            }
        }
        for slot in &self.provider_slots {
            let guard = slot.read();
            for p in guard.iter() {
                if p.name() == name {
                    return Some(Arc::clone(p));
                }
            }
        }
        None
    }

    fn first_member(&self) -> Option<Arc<dyn Proxy>> {
        if let Some(p) = self.static_proxies.first() {
            return Some(Arc::clone(p));
        }
        for slot in &self.provider_slots {
            let guard = slot.read();
            if let Some(p) = guard.first() {
                return Some(Arc::clone(p));
            }
        }
        None
    }

    /// Resolve the active member to an `Arc<dyn Proxy>` without allocating a
    /// unified `Vec`. Precedence: runtime `select()` / `force_set` pick (else
    /// persisted store choice), then `default_selected` (if present — including
    /// when a saved choice is stale), then the first member.
    pub fn selected_proxy(&self) -> Option<Arc<dyn Proxy>> {
        if let Some(name) = self.effective_selection() {
            if let Some(proxy) = self.find_member(&name) {
                return Some(proxy);
            }
        }
        if let Some(name) = &self.default_selected {
            if let Some(proxy) = self.find_member(name) {
                return Some(proxy);
            }
        }
        self.first_member()
    }

    pub fn proxy_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .static_proxies
            .iter()
            .map(|p| p.name().to_string())
            .collect();
        for slot in &self.provider_slots {
            let guard = slot.read();
            for p in guard.iter() {
                out.push(p.name().to_string());
            }
        }
        out
    }

    /// Static members followed by every provider-slot member, in
    /// `proxy_names` order.
    fn member_proxy_list(&self) -> Vec<Arc<dyn Proxy>> {
        let mut out: Vec<Arc<dyn Proxy>> = self.static_proxies.iter().map(Arc::clone).collect();
        for slot in &self.provider_slots {
            let guard = slot.read();
            for p in guard.iter() {
                out.push(Arc::clone(p));
            }
        }
        out
    }
}

#[async_trait]
impl ProxyAdapter for SelectorGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Selector
    }

    fn addr(&self) -> &str {
        ""
    }

    fn support_udp(&self) -> bool {
        self.selected_proxy().is_some_and(|p| p.support_udp())
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        super::touch_providers(&self.provider_usage, metadata);
        let proxy = self
            .selected_proxy()
            .ok_or_else(|| MeowError::Proxy("no proxy selected".into()))?;
        // Report the member the dial goes through *now* — a later
        // re-selection must not rename the flow that already committed
        // (issue #974 review).
        super::note_dial_pick(&self.name, &proxy);
        proxy.dial_tcp(metadata).await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        super::touch_providers(&self.provider_usage, metadata);
        let lease_key = self as *const Self as usize;
        let proxy = super::udp_pick_with_lease(lease_key, || self.selected_proxy())
            .ok_or_else(|| MeowError::Proxy("no proxy selected".into()))?;
        super::note_dial_pick(&self.name, &proxy);
        proxy.dial_udp(metadata).await
    }

    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        if touch {
            super::touch_providers(&self.provider_usage, metadata);
        }
        if metadata.network == meow_common::Network::Udp && touch {
            let lease_key = self as *const Self as usize;
            return super::udp_pick_with_lease(lease_key, || self.selected_proxy());
        }
        self.selected_proxy()
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for SelectorGroup {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn alive(&self) -> bool {
        // The delegated half keeps a member dead-mark visible; the own
        // `health` half is what `record_dial_failure` escalation and probe
        // sweeps write — without it the write is unreadable and a dead
        // selector member wedges its parent group forever (issue #681).
        self.health.alive() && self.selected_proxy().is_some_and(|p| p.alive())
    }

    fn alive_for_url(&self, url: &str) -> bool {
        self.health.alive() && self.selected_proxy().is_some_and(|p| p.alive_for_url(url))
    }

    /// Forward to the same member `support_udp` consults — the selected
    /// pick a UDP flow would dial. `false` when nothing is selected:
    /// `Missing` (the slide) is the safe failure side (issue #969).
    fn is_dialer_proxy_non_transparent(&self) -> bool {
        self.selected_proxy()
            .is_some_and(|p| p.is_dialer_proxy_non_transparent())
    }

    fn last_delay(&self) -> u16 {
        self.selected_proxy().map_or(0, |p| p.last_delay())
    }

    fn last_delay_for_url(&self, url: &str) -> u16 {
        self.selected_proxy()
            .map_or(0, |p| p.last_delay_for_url(url))
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.selected_proxy()
            .map(|p| p.delay_history())
            .unwrap_or_default()
    }

    fn members(&self) -> Option<Vec<String>> {
        Some(self.proxy_names())
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        Some(self.member_proxy_list())
    }

    fn current(&self) -> Option<String> {
        self.selected_proxy().map(|p| p.name().into())
    }

    fn selection(&self) -> Option<&dyn ProxySelection> {
        Some(self)
    }

    fn group_display(&self) -> Option<&GroupDisplay> {
        Some(&self.display)
    }
}

#[async_trait]
impl ProxySelection for SelectorGroup {
    async fn set(&self, name: &str) -> Result<()> {
        if self.select(name) {
            Ok(())
        } else {
            Err(MeowError::Proxy("proxy not exist".into()))
        }
    }

    fn force_set(&self, name: Option<&str>) {
        // SelectorGroup is a manual-pick group with no automatic fallback.
        // Clearing (None) is intentionally a no-op — a selector without a
        // selection has no sensible routing target. Automatic groups (UrlTest,
        // Fallback) handle None by reverting to auto mode.
        if let Some(name) = name {
            *self.selected.write() = Some(SmolStr::from(name));
            if let Some(store) = &self.store {
                store.set(&self.name, name);
            }
        }
    }

    fn fixed(&self) -> Option<String> {
        None
    }

    fn can_unfix(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::test_support::MockProxy;
    use meow_common::Metadata;

    /// `member_proxies()` must cover provider-slot members (issue #543
    /// item 1) and list them in `proxy_names()` order.
    #[test]
    fn member_proxies_include_provider_slots_in_proxy_names_order() {
        let slot: ProviderSlot = Arc::new(RwLock::new(vec![
            MockProxy::new("p1") as Arc<dyn Proxy>,
            MockProxy::new("p2") as Arc<dyn Proxy>,
        ]));
        let g = SelectorGroup::new_with_providers(
            "sel",
            vec![MockProxy::new("a"), MockProxy::new("b")],
            vec![slot],
        );
        let names: Vec<String> = g
            .member_proxies()
            .expect("groups expose members")
            .iter()
            .map(|p| p.name().to_string())
            .collect();
        assert_eq!(names, g.proxy_names());
        assert_eq!(names, vec!["a", "b", "p1", "p2"]);
    }

    #[test]
    fn unselected_falls_back_to_first_static() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        let g = SelectorGroup::new("sel", vec![a, b]);
        assert_eq!(g.selected_proxy().unwrap().name(), "a");
        assert_eq!(g.proxy_names(), vec!["a", "b"]);
    }

    #[test]
    fn select_changes_target_and_returns_true_only_when_present() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        let g = SelectorGroup::new("sel", vec![a, b]);
        assert!(g.select("b"));
        assert_eq!(g.selected_proxy().unwrap().name(), "b");
        assert!(!g.select("nope"));
        // Unknown name must not clobber the previous choice.
        assert_eq!(g.selected_proxy().unwrap().name(), "b");
    }

    /// `unwrap_proxy` must surface the *selected* member, not the first —
    /// a peek that returned `static_proxies[0]` would misclassify a
    /// selector pinned to PASS as a live target (issue #533).
    #[test]
    fn unwrap_peek_returns_the_selected_member() {
        let g = SelectorGroup::new("sel", vec![MockProxy::new("a"), MockProxy::new("b")]);
        let meta = Metadata::default();
        assert_eq!(g.unwrap_proxy(&meta, false).unwrap().name(), "a");
        assert!(g.select("b"));
        assert_eq!(
            g.unwrap_proxy(&meta, false).unwrap().name(),
            "b",
            "peek must reflect the selection, not the first member"
        );
        assert_eq!(g.unwrap_proxy(&meta, true).unwrap().name(), "b");
    }

    #[test]
    fn selection_falls_back_when_named_proxy_disappears() {
        // Simulates a provider refresh that removed the previously-selected
        // node. Manually poke the selection to a missing name (the public
        // `select` would reject it; this mirrors the post-refresh state).
        let a = MockProxy::new("a");
        let g = SelectorGroup::new("sel", vec![a]);
        *g.selected.write() = Some("ghost".into());
        assert_eq!(g.selected_proxy().unwrap().name(), "a");
    }

    #[test]
    fn store_primes_initial_selection_and_persists_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sel.json");
        let store = crate::group::selector_store::SelectorStore::open(path.clone());
        store.set("sel", "b");

        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        let g = SelectorGroup::new("sel", vec![a, b]).with_store(
            crate::group::selector_store::SelectorWriter::standalone(Arc::clone(&store)),
        );
        assert_eq!(
            g.selected_proxy().unwrap().name(),
            "b",
            "primed selection should load from store"
        );

        assert!(g.select("a"));
        drop(store);
        let store2 = crate::group::selector_store::SelectorStore::open(path);
        assert_eq!(store2.get("sel").as_deref(), Some("a"));
    }

    #[test]
    fn support_udp_reflects_selected_target() {
        let tcp = MockProxy::new("tcp-only");
        let udp = MockProxy::new_udp("udp-able");
        let g = SelectorGroup::new("sel", vec![tcp, udp]);
        assert!(!g.support_udp(), "default selection is tcp-only");
        assert!(g.select("udp-able"));
        assert!(g.support_udp(), "switching selection updates udp support");
    }

    /// A `dialer-proxy`-chained member that cannot carry UDP, in the
    /// production shape: the relay-based `DialerProxyAdapter` over a
    /// non-transparent inner. The front name never resolves — the
    /// verdicts here are construction-time, registry-free.
    fn chained_udp_incapable(name: &str) -> Arc<dyn Proxy> {
        Arc::new(crate::DialerProxyAdapter::new(
            MockProxy::new_udp_unsupported(name, AdapterType::Snell),
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ))
    }

    /// Issue #969: a selector whose *pick* is a chained UDP-incapable
    /// member must answer the pair the match probe reads —
    /// `support_udp() == false` and `is_dialer_proxy_non_transparent()
    /// == true` — so the scan stops on the matched rule instead of
    /// sliding to a later target. The verdict follows the selected
    /// member exactly like `support_udp` does.
    #[test]
    fn selector_pick_chained_udp_incapable_fails_closed() {
        let chained = chained_udp_incapable("chained");
        let g = SelectorGroup::new("sel", vec![MockProxy::new_udp("udp-ok"), chained]);

        // Default pick is the first member: UDP-capable and unchained.
        assert!(g.support_udp());
        assert!(!g.is_dialer_proxy_non_transparent());

        assert!(g.select("chained"));
        assert!(
            !g.support_udp(),
            "the chained pick cannot carry UDP — it advertises the pick's own capability"
        );
        assert!(
            g.is_dialer_proxy_non_transparent(),
            "the fail-closed verdict must follow the selected member, \
             not the member set"
        );
    }

    /// Issue #681: `record_dial_failure` escalation and probe sweeps write
    /// `health().set_alive` / `record_delay` — a pure delegation made the
    /// group member's own dead-mark unreadable, wedging any parent group
    /// that picked it.
    #[test]
    fn own_health_bit_makes_dead_marks_observable() {
        let leaf = MockProxy::new("leaf");
        let g = SelectorGroup::new("sel", vec![leaf]);
        assert!(g.alive() && g.alive_for_url("https://x"));

        g.health().set_alive(false);
        assert!(!g.alive(), "escalation mark must stop selection");
        assert!(!g.alive_for_url("https://x"));

        // The delegated half is preserved: a leaf dead-marked by its own
        // tracker/sweep still propagates through the selector.
        g.health().set_alive(true);
        assert!(g.alive());
        g.selected_proxy().unwrap().health().set_alive(false);
        assert!(!g.alive(), "dead selected member still reports dead");
    }

    /// Probe sweeps revive via `record_delay`, not `set_alive(true)` — the
    /// write must clear the same bit escalation sets.
    #[test]
    fn record_delay_revives_a_dead_marked_selector() {
        let g = SelectorGroup::new("sel", vec![MockProxy::new("leaf")]);
        g.health().set_alive(false);
        assert!(!g.alive());
        g.health().record_delay(42);
        assert!(g.alive(), "a successful probe must clear the dead-mark");
        g.health().record_delay(0);
        assert!(!g.alive(), "a failed probe dead-marks the same way");
    }

    #[tokio::test]
    async fn dial_tcp_routes_to_selected_member() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        let a_ref = Arc::clone(&a);
        let b_ref = Arc::clone(&b);
        let g = SelectorGroup::new("sel", vec![a, b]);
        assert!(g.select("b"));
        let _ = g.dial_tcp(&Metadata::default()).await; // mock returns Err
        assert_eq!(a_ref.dials(), 0);
        assert_eq!(b_ref.dials(), 1);
    }

    #[test]
    fn default_selected_picks_non_first_member_without_reordering_and_handles_stale_store() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            crate::group::selector_store::SelectorStore::open(dir.path().join("selected.json"));
        let writer = crate::group::selector_store::SelectorWriter::standalone(Arc::clone(&store));

        let make_group = || {
            SelectorGroup::new(
                "GLOBAL",
                vec![
                    MockProxy::new("DIRECT"),
                    MockProxy::new("Zebra"),
                    MockProxy::new("Alpha"),
                    MockProxy::new("Middle"),
                ],
            )
            .with_default_selected("Middle")
            .with_store(writer.clone())
        };

        // No persisted pick: default_selected wins while members stay in order.
        let g = make_group();
        assert_eq!(g.proxy_names(), vec!["DIRECT", "Zebra", "Alpha", "Middle"]);
        assert_eq!(g.current().as_deref(), Some("Middle"));

        // Valid persisted pick overrides default_selected.
        assert!(g.select("Alpha"));
        assert_eq!(g.current().as_deref(), Some("Alpha"));
        let reloaded = make_group();
        assert_eq!(reloaded.current().as_deref(), Some("Alpha"));

        // Stale persisted pick (member removed in a later config) falls back
        // to default_selected rather than leaking to index 0 (DIRECT).
        store.set("GLOBAL", "RemovedGroup");
        let stale_reloaded = make_group();
        assert_eq!(stale_reloaded.current().as_deref(), Some("Middle"));
    }
}
