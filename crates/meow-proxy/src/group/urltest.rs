use super::selector_store::SelectorWriter;
use super::{DialFailureTracker, UsageTracker};
use async_trait::async_trait;
use meow_common::{
    AdapterType, ChainHealth, ChainTarget, DelayHistory, GroupDisplay, MeowError, Metadata,
    ProviderSlot, Proxy, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, ProxySelection,
    Result,
};
use parking_lot::RwLock;
use smol_str::SmolStr;
use std::sync::Arc;

/// Whether a probed challenger strictly beats `incumbent` by more than
/// `tolerance`. An unprobed member (`0` ms) never beats another member;
/// any probed member beats an unprobed incumbent.
fn beats_by_tolerance(challenger_delay: u16, incumbent_delay: u16, tolerance: u16) -> bool {
    challenger_delay > 0
        && (incumbent_delay == 0 || challenger_delay.saturating_add(tolerance) < incumbent_delay)
}

pub struct UrlTestGroup {
    name: SmolStr,
    static_proxies: Vec<Arc<dyn Proxy>>,
    provider_slots: Vec<ProviderSlot>,
    tolerance: u16,
    /// User-fixed member — tri-state: `Some(name)` an explicit pin,
    /// `Some("")` an explicit unfix that suppresses any persisted pin,
    /// `None` "never set", for which the store's saved pin applies
    /// lazily. Independent from `fastest`, which remains the automatic
    /// URL-test incumbent.
    fixed: RwLock<Option<SmolStr>>,
    store: Option<SelectorWriter>,
    test_url: String,
    chain_url: Option<String>,
    expected_status: String,
    /// Name of the currently selected proxy; `None` means "not yet picked,
    /// use the first available".  Updated by `pick_for_dial` whenever it
    /// promotes a new best.
    fastest: RwLock<Option<SmolStr>>,
    health: ProxyHealth,
    display: GroupDisplay,
    usage: UsageTracker,
    dial_failures: Arc<DialFailureTracker>,
    chain_health: Arc<ChainHealth>,
}

impl UrlTestGroup {
    pub fn new(name: &str, proxies: Vec<Arc<dyn Proxy>>, tolerance: u16) -> Self {
        Self {
            name: SmolStr::from(name),
            static_proxies: proxies,
            provider_slots: Vec::new(),
            tolerance,
            fixed: RwLock::new(None),
            store: None,
            test_url: "https://www.gstatic.com/generate_204".to_string(),
            chain_url: None,
            expected_status: String::new(),
            fastest: RwLock::new(None),
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
            usage: UsageTracker::new(),
            dial_failures: DialFailureTracker::new(),
            chain_health: Arc::new(ChainHealth::tracking_carriers()),
        }
    }

    pub fn new_with_providers(
        name: &str,
        proxies: Vec<Arc<dyn Proxy>>,
        tolerance: u16,
        slots: Vec<ProviderSlot>,
    ) -> Self {
        Self {
            name: SmolStr::from(name),
            static_proxies: proxies,
            provider_slots: slots,
            tolerance,
            fixed: RwLock::new(None),
            store: None,
            test_url: "https://www.gstatic.com/generate_204".to_string(),
            chain_url: None,
            expected_status: String::new(),
            fastest: RwLock::new(None),
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
            usage: UsageTracker::new(),
            dial_failures: DialFailureTracker::new(),
            chain_health: Arc::new(ChainHealth::tracking_carriers()),
        }
    }

    /// Attach the health-check keys and the epoch-fenced persistence
    /// writer. The saved pin is not copied out here: `effective_fixed`
    /// asks the store lazily, so the group follows the map the backing's
    /// `commit` adopts — a build-time snapshot could name whatever the
    /// file held before adoption refreshed it (issue #974 review).
    #[must_use]
    pub fn with_runtime_options(
        mut self,
        test_url: String,
        expected_status: String,
        store: Option<SelectorWriter>,
    ) -> Self {
        self.test_url = test_url;
        self.expected_status = expected_status;
        self.store = store;
        self
    }

    #[must_use]
    pub fn with_chain_url(mut self, chain_url: Option<String>) -> Self {
        self.chain_url = chain_url;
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
        self.usage.providers = providers;
        self
    }

    fn contains_name(&self, name: &str) -> bool {
        self.static_proxies.iter().any(|p| p.name() == name)
            || self.provider_slots.iter().any(|slot| {
                let guard = slot.read();
                guard.iter().any(|p| p.name() == name)
            })
    }

    /// The pin in force: an explicit `force_set` pick or unfix sentinel,
    /// else the persisted pin — read lazily so a group always sees the
    /// map the backing serves (including a store pin written between the
    /// build's open and its commit).
    fn effective_fixed(&self) -> Option<SmolStr> {
        match self.fixed.read().clone() {
            Some(name) if !name.is_empty() => Some(name),
            // `Some("")`: an explicit unfix — suppresses the stored pin
            // for this generation without rewriting the file.
            Some(_) => None,
            None => self
                .store
                .as_ref()
                .and_then(|store| store.get(&self.name))
                .filter(|v| !v.is_empty())
                .map(SmolStr::from),
        }
    }

    fn any_member(&self, pred: impl Fn(&Arc<dyn Proxy>) -> bool) -> bool {
        if self.static_proxies.iter().any(&pred) {
            return true;
        }
        self.provider_slots
            .iter()
            .any(|slot| slot.read().iter().any(&pred))
    }

    fn fixed_proxy_if_alive(&self) -> Option<Arc<dyn Proxy>> {
        let name = self.effective_fixed()?;
        for p in &self.static_proxies {
            if p.name() == name && p.alive_for_url(&self.test_url) {
                return Some(Arc::clone(p));
            }
        }
        for slot in &self.provider_slots {
            let guard = slot.read();
            for p in guard.iter() {
                if p.name() == name && p.alive_for_url(&self.test_url) {
                    return Some(Arc::clone(p));
                }
            }
        }
        None
    }

    /// Single-pass dial-path selector: walks `static_proxies` + provider
    /// slots once without allocating a unified Vec, updates `self.fastest`
    /// if a strictly-better-by-tolerance alternative exists (or if the
    /// current pick has died), and returns the chosen proxy.
    ///
    /// Previously this was three separate full scans per dial:
    /// `update_fastest` cloned the Vec once, scanned to find best, then
    /// scanned again to read the current proxy's delay/aliveness; then
    /// `fastest_proxy` cloned the Vec a second time to look up by name.
    fn pick_for_dial(&self) -> Option<Arc<dyn Proxy>> {
        if let Some(proxy) = self.fixed_proxy_if_alive() {
            return Some(proxy);
        }
        let current_name: Option<SmolStr> = self.fastest.read().clone();

        let mut best_proxy: Option<Arc<dyn Proxy>> = None;
        let mut best_delay: u16 = u16::MAX;
        let mut current_proxy: Option<Arc<dyn Proxy>> = None;
        let mut current_delay: u16 = 0;
        let mut current_alive = false;
        let mut first_any: Option<Arc<dyn Proxy>> = None;

        // Inline visit logic to avoid an `FnMut` closure that would conflict
        // with the multiple mutable borrows below.
        macro_rules! visit {
            ($p:expr) => {{
                let p: &Arc<dyn Proxy> = $p;
                if first_any.is_none() {
                    first_any = Some(Arc::clone(p));
                }
                if p.alive() {
                    let d = p.last_delay();
                    if let Some(ref n) = current_name {
                        if p.name() == n.as_str() {
                            current_alive = true;
                            current_delay = d;
                            current_proxy = Some(Arc::clone(p));
                        }
                    }
                    if d > 0 && d < best_delay {
                        best_delay = d;
                        best_proxy = Some(Arc::clone(p));
                    }
                }
            }};
        }

        for p in &self.static_proxies {
            visit!(p);
        }
        for slot in &self.provider_slots {
            let guard = slot.read();
            for p in guard.iter() {
                visit!(p);
            }
        }

        if let Some(bp) = best_proxy.as_ref() {
            if !current_alive || beats_by_tolerance(best_delay, current_delay, self.tolerance) {
                *self.fastest.write() = Some(SmolStr::from(bp.name()));
                return Some(Arc::clone(bp));
            }
        } else if !current_alive {
            let fb = first_any.clone();
            *self.fastest.write() = fb.as_ref().map(|p| SmolStr::from(p.name()));
            return fb;
        }
        current_proxy.or(best_proxy).or(first_any)
    }

    /// Single-pass scan for the fastest alive member not blocked for a front
    /// hop's target, falling back to the first alive unblocked member when
    /// none have been probed yet. No `Vec` allocation or sort.
    fn fastest_unblocked(&self, is_blocked: &dyn Fn(&str) -> bool) -> Option<Arc<dyn Proxy>> {
        let mut best_probed: Option<(u16, Arc<dyn Proxy>)> = None;
        let mut first_alive: Option<Arc<dyn Proxy>> = None;

        macro_rules! visit {
            ($p:expr) => {{
                let p: &Arc<dyn Proxy> = $p;
                if p.alive() && !is_blocked(p.name()) {
                    if first_alive.is_none() {
                        first_alive = Some(Arc::clone(p));
                    }
                    let d = p.last_delay();
                    if d > 0 && best_probed.as_ref().is_none_or(|(best_d, _)| d < *best_d) {
                        best_probed = Some((d, Arc::clone(p)));
                    }
                }
            }};
        }

        for p in &self.static_proxies {
            visit!(p);
        }
        for slot in &self.provider_slots {
            let guard = slot.read();
            for p in guard.iter() {
                visit!(p);
            }
        }

        best_probed.map(|(_, p)| p).or(first_alive)
    }

    /// [`Self::pick_for_dial`], or for a `dialer-proxy` front hop the
    /// target's carrier while it is alive, not blocked, and no other alive
    /// unblocked member beats it by more than `self.tolerance`; otherwise
    /// the fastest alive unblocked member (falling back to `pick` when every
    /// alive member is blocked). The incumbent `fastest` stays as it is: the
    /// override holds for that target only.
    fn pick_for(
        &self,
        metadata: &Metadata,
        dial: bool,
    ) -> Option<(Arc<dyn Proxy>, Option<ChainTarget>)> {
        let pick = self.pick_for_dial()?;
        let Some(target) = super::front_hop_target(&self.chain_health, metadata, dial) else {
            return Some((pick, None));
        };
        let carrier = self.carrier_for(&target);
        let chosen = self.chain_health.with_blocked_check(&target, |is_blocked| {
            let pick_blocked = is_blocked(pick.name());
            let carrier = carrier.filter(|c| c.alive() && !is_blocked(c.name()));

            if let Some(carrier) = carrier {
                // Steady state: carrier is already the group's own pick, which
                // `pick_for_dial` just checked against `self.tolerance`. Return
                // `carrier` so we hand back the freshly verified live `Arc`.
                if carrier.name() == pick.name() {
                    return carrier;
                }
                let carrier_delay = carrier.last_delay();
                // Converge straight back to `pick` when it is usable and beats
                // `carrier` beyond `self.tolerance` — avoids a member scan and
                // keeps front hops aligned with the group's `now`.
                if !pick_blocked
                    && pick.alive()
                    && beats_by_tolerance(pick.last_delay(), carrier_delay, self.tolerance)
                {
                    return pick;
                }
                // Check whether any alive unblocked member beats `carrier`
                // beyond `self.tolerance` (covers both a blocked `pick` and a
                // transitive gap where `best` stayed within tolerance of `pick`
                // yet beats an older, slower `carrier`).
                if let Some(best) = self
                    .fastest_unblocked(is_blocked)
                    .filter(|b| beats_by_tolerance(b.last_delay(), carrier_delay, self.tolerance))
                {
                    if dial && pick_blocked {
                        super::note_front_hop_reroute(&self.name, &target, &pick, &best);
                    }
                    return best;
                }
                if dial {
                    meow_common::conn_note!(
                        Dial,
                        "{}: keeping dialer-proxy chains to {target} on {}",
                        self.name,
                        carrier.name()
                    );
                }
                return carrier;
            }

            if !pick_blocked {
                return pick;
            }
            let Some(alternative) = self.fastest_unblocked(is_blocked) else {
                return pick;
            };
            if dial {
                super::note_front_hop_reroute(&self.name, &target, &pick, &alternative);
            }
            alternative
        });
        Some((chosen, Some(target)))
    }

    /// The member carrying the chains to `target`, unless a member the user
    /// fixed is in force.
    fn carrier_for(&self, target: &ChainTarget) -> Option<Arc<dyn Proxy>> {
        if self.fixed_proxy_if_alive().is_some() {
            return None;
        }
        let name = self.chain_health.carrier(target)?;
        if let Some(p) = self.static_proxies.iter().find(|p| p.name() == name) {
            return Some(Arc::clone(p));
        }
        self.provider_slots.iter().find_map(|slot| {
            let guard = slot.read();
            guard.iter().find(|p| p.name() == name).map(Arc::clone)
        })
    }

    /// Read-only lookup of whatever `fastest` currently points at — used by
    /// the REST/info methods below.  No Vec allocation; falls back to the
    /// first proxy if `fastest` is unset or names something no longer present.
    fn fastest_proxy(&self) -> Option<Arc<dyn Proxy>> {
        if let Some(proxy) = self.fixed_proxy_if_alive() {
            return Some(proxy);
        }
        let name = self.fastest.read().clone();
        let mut first_any: Option<Arc<dyn Proxy>> = None;
        if let Some(n) = name {
            for p in &self.static_proxies {
                if first_any.is_none() {
                    first_any = Some(Arc::clone(p));
                }
                if p.name() == n {
                    return Some(Arc::clone(p));
                }
            }
            for slot in &self.provider_slots {
                let guard = slot.read();
                for p in guard.iter() {
                    if first_any.is_none() {
                        first_any = Some(Arc::clone(p));
                    }
                    if p.name() == n {
                        return Some(Arc::clone(p));
                    }
                }
            }
            return first_any;
        }
        // No selection yet: return first proxy if any.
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

    fn member_names(&self) -> Vec<String> {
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
    /// `member_names` order.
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
impl ProxyAdapter for UrlTestGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::UrlTest
    }

    fn addr(&self) -> &str {
        ""
    }

    fn support_udp(&self) -> bool {
        // Answer for the member `dial_udp` would actually pick — not the
        // stale `fastest` cache: `pick_for_dial` recomputes the selection
        // (including tolerance hysteresis) so a UDP query neither under-
        // advertises before the first TCP dial nor over-advertises when
        // `fastest` names a member that has since gone dead.
        self.pick_for_dial().is_some_and(|p| p.support_udp())
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.usage
            .touch_user_traffic(metadata, self.dial_failures.probe_wake());
        let (proxy, front_hop) = self
            .pick_for(metadata, true)
            .ok_or_else(|| MeowError::Proxy("no proxy available".into()))?;
        if front_hop.is_none() && !metadata.is_internal() {
            self.dial_failures.select(&proxy);
        }
        super::dial_group_member_tcp(
            &self.name,
            &self.dial_failures,
            &self.chain_health,
            (&self.static_proxies, &self.provider_slots),
            &proxy,
            front_hop,
            metadata,
        )
        .await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        self.usage
            .touch_user_traffic(metadata, self.dial_failures.probe_wake());
        let lease_key = self as *const Self as usize;
        let proxy = super::udp_pick_with_lease(lease_key, || self.pick_for_dial())
            .ok_or_else(|| MeowError::Proxy("no proxy available".into()))?;
        let attempt = super::DialAttempt::new(&self.name, &self.dial_failures, &proxy);
        attempt.run(proxy.dial_udp(metadata), |_| None).await
    }

    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        if touch {
            self.usage
                .touch_user_traffic(metadata, self.dial_failures.probe_wake());
        }
        // upstream `Unwrap` → `fast(touch)`: `touch` gates only usage
        // recording — the recompute and the `fastest` update happen on
        // peeks too, so the probe can never disagree with the next dial.
        if metadata.network == meow_common::Network::Udp && touch {
            let lease_key = self as *const Self as usize;
            return super::udp_pick_with_lease(lease_key, || {
                self.pick_for(metadata, false).map(|(pick, _)| pick)
            });
        }
        self.pick_for(metadata, false).map(|(pick, _)| pick)
    }

    fn reset_sessions(&self) {
        self.dial_failures.invalidate();
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for UrlTestGroup {
    fn alive(&self) -> bool {
        self.health.alive() && self.any_member(|p| p.alive())
    }

    fn alive_for_url(&self, url: &str) -> bool {
        self.health.alive() && self.any_member(|p| p.alive_for_url(url))
    }

    /// Forward to the same member `support_udp` consults — the
    /// `pick_for_dial` recompute a UDP dial would make (not the stale
    /// `fastest` cache), so the verdict tracks the member the flow would
    /// actually reach. `false` on no pick: the slide is the safe failure
    /// side (issue #969).
    fn is_dialer_proxy_non_transparent(&self) -> bool {
        self.pick_for_dial()
            .is_some_and(|p| p.is_dialer_proxy_non_transparent())
    }

    fn last_delay(&self) -> u16 {
        self.fastest_proxy().map_or(0, |p| p.last_delay())
    }

    fn last_delay_for_url(&self, url: &str) -> u16 {
        self.fastest_proxy()
            .map_or(0, |p| p.last_delay_for_url(url))
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.fastest_proxy()
            .map(|p| p.delay_history())
            .unwrap_or_default()
    }

    fn members(&self) -> Option<Vec<String>> {
        Some(self.member_names())
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        Some(self.member_proxy_list())
    }

    fn current(&self) -> Option<String> {
        self.fastest_proxy().map(|p| p.name().into())
    }

    fn selection(&self) -> Option<&dyn ProxySelection> {
        Some(self)
    }

    fn test_url(&self) -> Option<&str> {
        Some(&self.test_url)
    }

    fn chain_url(&self) -> Option<&str> {
        self.chain_url.as_deref()
    }

    fn expected_status(&self) -> Option<&str> {
        Some(&self.expected_status)
    }

    fn group_display(&self) -> Option<&GroupDisplay> {
        Some(&self.display)
    }

    fn used_within(&self, interval: std::time::Duration) -> bool {
        self.usage.used_within(interval)
    }

    fn usage_generation(&self) -> u64 {
        self.usage.generation()
    }

    fn chain_health(&self) -> Option<&Arc<ChainHealth>> {
        Some(&self.chain_health)
    }

    fn set_soft_probe(&self, probe: std::sync::Weak<meow_common::adapter::SoftProbe>) {
        let mut selection = self.dial_failures.selection.write();
        if selection.soft.replace(probe).is_some() {
            selection.epoch += 1;
        }
    }

    fn automatic_member(&self) -> Option<Arc<dyn Proxy>> {
        if self.effective_fixed().is_some() {
            return None;
        }
        self.fastest_proxy().filter(|p| p.alive())
    }

    fn probe_wake(&self) -> Option<&Arc<tokio::sync::Notify>> {
        Some(self.dial_failures.probe_wake())
    }

    fn set_lazy_wake(&self, armed: bool) {
        self.usage.set_wake(armed);
    }
}

#[async_trait]
impl ProxySelection for UrlTestGroup {
    async fn set(&self, name: &str) -> Result<()> {
        if !self.contains_name(name) {
            return Err(MeowError::Proxy("proxy not exist".into()));
        }
        self.force_set(Some(name));
        Ok(())
    }

    fn force_set(&self, name: Option<&str>) {
        // An unfix writes the empty sentinel so the stored pin stays
        // suppressed for this generation even if the store write is
        // fenced out; `""` on disk is the same cleared pin upstream
        // persists.
        let changed = self.effective_fixed().as_deref() != name.filter(|n| !n.is_empty());
        *self.fixed.write() = Some(name.map_or_else(SmolStr::default, SmolStr::from));
        if changed {
            self.dial_failures.invalidate();
        }
        if let Some(store) = &self.store {
            store.set(&self.name, name.unwrap_or(""));
        }
    }

    fn fixed(&self) -> Option<String> {
        Some(
            self.effective_fixed()
                .map_or_else(String::new, |n| n.to_string()),
        )
    }

    fn can_unfix(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::test_support::MockProxy;
    use meow_common::Metadata;

    /// `member_proxies()` must cover provider-slot members (issue #543
    /// item 1) and list them in `member_names()` order.
    #[test]
    fn member_proxies_include_provider_slots_in_member_names_order() {
        let slot: ProviderSlot = Arc::new(RwLock::new(vec![
            MockProxy::new("p1") as Arc<dyn Proxy>,
            MockProxy::new("p2") as Arc<dyn Proxy>,
        ]));
        let g = UrlTestGroup::new_with_providers(
            "auto",
            vec![MockProxy::new("a"), MockProxy::new("b")],
            150,
            vec![slot],
        );
        let names: Vec<String> = g
            .member_proxies()
            .expect("groups expose members")
            .iter()
            .map(|p| p.name().to_string())
            .collect();
        assert_eq!(names, g.member_names());
        assert_eq!(names, vec!["a", "b", "p1", "p2"]);
    }

    /// `unwrap_proxy(meta, touch)` — upstream `Unwrap`: the peek must not
    /// record usage (lazy groups stay asleep on match probes) but must
    /// still return the same member the next dial would pick.
    #[test]
    fn unwrap_peek_returns_pick_without_touching_usage() {
        let g = UrlTestGroup::new("auto", vec![MockProxy::new("a"), MockProxy::new("b")], 150);
        let meta = Metadata::default();
        let peeked = g.unwrap_proxy(&meta, false).expect("peek yields a member");
        assert_eq!(
            peeked.name(),
            g.pick_for_dial().unwrap().name(),
            "peek must agree with the next pick"
        );
        assert_eq!(g.usage_generation(), 0, "touch=false must not record usage");
        let _ = g.unwrap_proxy(&meta, true);
        assert_eq!(g.usage_generation(), 1, "touch=true records the use");
    }

    fn pick(g: &UrlTestGroup) -> String {
        g.pick_for_dial().unwrap().name().to_string()
    }

    #[test]
    fn first_pick_chooses_lowest_delay_among_alive() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        let c = MockProxy::new("c");
        a.set_delay(120);
        b.set_delay(30);
        c.set_delay(60);
        let g = UrlTestGroup::new("ut", vec![a, b, c], 0);
        assert_eq!(pick(&g), "b");
    }

    #[test]
    fn tolerance_keeps_current_pick_until_strictly_better() {
        // tolerance = 50: once an incumbent exists, a challenger must beat
        // it by MORE than 50 ms before the selection flips.
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(100);
        b.set_delay(80);
        let a_ref = Arc::clone(&a);
        let g = UrlTestGroup::new("ut", vec![a, b], 50);
        // First pick has no incumbent → goes to the lowest-delay member.
        assert_eq!(pick(&g), "b");

        // a comes in just inside the tolerance band — must stick with b.
        a_ref.set_delay(40);
        assert_eq!(pick(&g), "b", "tolerance prevents flapping");

        // a improves enough to clear the band → must promote.
        a_ref.set_delay(20);
        assert_eq!(pick(&g), "a");
    }

    #[test]
    fn dead_current_forces_repick_even_inside_tolerance() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(50);
        b.set_delay(80);
        let a_ref = Arc::clone(&a);
        let g = UrlTestGroup::new("ut", vec![a, b], 100);
        assert_eq!(pick(&g), "a");
        a_ref.set_alive(false);
        assert_eq!(pick(&g), "b", "current died -> must promote next best");
    }

    #[test]
    fn no_alive_members_returns_first_proxy_as_fallback() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_alive(false);
        b.set_alive(false);
        let g = UrlTestGroup::new("ut", vec![a, b], 0);
        assert_eq!(
            g.pick_for_dial().unwrap().name(),
            "a",
            "graceful degradation: surface a real network error from a, \
             not a 'no proxy' config error"
        );
    }

    #[test]
    fn zero_delay_is_treated_as_unknown_not_best() {
        // last_delay == 0 means "never probed / dead"; the picker must NOT
        // consider it the lowest delay.
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        // a has no recorded delay (last_delay=0), b has 100.
        b.set_delay(100);
        let g = UrlTestGroup::new("ut", vec![a, b], 0);
        assert_eq!(pick(&g), "b", "0-delay proxy must not win");
    }

    #[tokio::test]
    async fn dial_tcp_routes_through_pick() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(100);
        b.set_delay(20);
        let a_ref = Arc::clone(&a);
        let b_ref = Arc::clone(&b);
        let g = UrlTestGroup::new("ut", vec![a, b], 0);
        assert_eq!(g.usage_generation(), 0, "unused group has no use");
        let _ = g.dial_tcp(&Metadata::default()).await;
        assert_eq!(g.usage_generation(), 1, "dial records group use");
        assert_eq!(a_ref.dials(), 0);
        assert_eq!(b_ref.dials(), 1);
    }

    #[tokio::test]
    async fn internal_dial_does_not_count_as_use() {
        // Housekeeping traffic (provider fetches, probes chained through
        // `dialer-proxy`) must not bump the usage generation — otherwise a
        // `lazy` group is probed every interval forever, degrading lazy to
        // eager.
        let a = MockProxy::new("a");
        a.set_delay(20);
        let g = UrlTestGroup::new("ut", vec![a], 0);

        let meta = Metadata {
            conn_type: meow_common::ConnType::Inner,
            internal: true,
            ..Metadata::default()
        };
        let _ = g.dial_tcp(&meta).await;
        assert_eq!(
            g.usage_generation(),
            0,
            "internal dial must not record group use"
        );

        // The legacy `ConnType::Tunnel` probe marker is still skipped.
        let meta = Metadata {
            conn_type: meow_common::ConnType::Tunnel,
            ..Metadata::default()
        };
        let _ = g.dial_tcp(&meta).await;
        assert_eq!(
            g.usage_generation(),
            0,
            "tunnel-typed probe dial must not record group use"
        );

        // Real user traffic still counts.
        let _ = g.dial_tcp(&Metadata::default()).await;
        assert_eq!(g.usage_generation(), 1, "user dial records group use");
    }

    #[tokio::test]
    async fn user_pin_overrides_fastest_and_can_be_cleared() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(100);
        b.set_delay(10);
        let g = UrlTestGroup::new("ut", vec![a, b], 0);

        ProxySelection::set(&g, "a").await.unwrap();
        assert_eq!(pick(&g), "a");
        assert_eq!(ProxySelection::fixed(&g).as_deref(), Some("a"));

        ProxySelection::force_set(&g, None);
        assert_eq!(pick(&g), "b");
        assert_eq!(ProxySelection::fixed(&g).as_deref(), Some(""));
    }

    #[tokio::test]
    async fn dead_url_test_pin_falls_back_without_forgetting_pin() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_alive(false);
        b.set_delay(20);
        let g = UrlTestGroup::new("ut", vec![a, b], 0);

        ProxySelection::set(&g, "a").await.unwrap();
        assert_eq!(pick(&g), "b");
        assert_eq!(ProxySelection::fixed(&g).as_deref(), Some("a"));
    }

    #[tokio::test]
    async fn repeated_dial_failures_mark_member_dead() {
        // mihomo GroupBase.onDialFailed escalation, applied to the fastest
        // member: five failures within the window mark it dead so routing
        // moves to the next candidate until a probe revives it.
        let a = MockProxy::new_failing("a", AdapterType::Shadowsocks, "dial timed out");
        let b = MockProxy::new_failing("b", AdapterType::Shadowsocks, "dial timed out");
        a.set_delay(10);
        b.set_delay(20);
        let a_ref = Arc::clone(&a);
        let b_ref = Arc::clone(&b);
        let g = UrlTestGroup::new("ut", vec![a, b], 0);

        for i in 1..5 {
            let _ = g.dial_tcp(&Metadata::default()).await;
            assert!(
                a_ref.alive(),
                "failure {i} is below the escalation threshold"
            );
        }
        let _ = g.dial_tcp(&Metadata::default()).await;
        // The first pick (a) has now failed five times in a row and is dead;
        // the next dial must be routed to b.
        assert!(
            !a_ref.alive(),
            "the repeatedly failing member is marked dead"
        );
        let _ = g.dial_tcp(&Metadata::default()).await;
        assert_eq!(a_ref.dials(), 5, "the dead member no longer receives dials");
        assert_eq!(b_ref.dials(), 1, "routing moved past the dead member");
    }

    #[tokio::test]
    async fn connection_refused_marks_member_dead_immediately() {
        let a = MockProxy::new_failing("a", AdapterType::Shadowsocks, "connection refused");
        a.set_delay(10);
        let a_ref = Arc::clone(&a);
        let b = MockProxy::new("b");
        b.set_delay(20);
        let g = UrlTestGroup::new("ut", vec![a, b], 0);

        let _ = g.dial_tcp(&Metadata::default()).await;
        assert!(!a_ref.alive(), "refused escalates on the first failure");
        assert_eq!(pick(&g), "b", "the refused member is no longer selected");
    }
    /// Issue #681 wedge repro at the pick level: `url-test: [selector,
    /// spare]` where the selector's pick always fails. The dead-mark must
    /// evict the selector from `pick_for_dial`'s alive-member scan.
    #[tokio::test]
    async fn dead_marked_selector_member_is_skipped() {
        let leaf = MockProxy::new("leaf"); // dial always errors
        leaf.set_delay(50); // make sel the incumbent fastest
        let sel: Arc<dyn Proxy> = Arc::new(crate::group::selector::SelectorGroup::new(
            "sel",
            vec![leaf],
        ));
        let spare = MockProxy::new("spare");
        spare.set_delay(100);
        let spare_ref = Arc::clone(&spare);
        let g = UrlTestGroup::new("ut", vec![sel, spare], 0);

        for _ in 0..5 {
            let _ = g.dial_tcp(&Metadata::default()).await;
        }
        assert_eq!(spare_ref.dials(), 0, "fastest member serves all dials");
        let _ = g.dial_tcp(&Metadata::default()).await;
        assert_eq!(
            spare_ref.dials(),
            1,
            "dead-marked selector member must be skipped"
        );
    }

    /// Issue #681: escalation/probe writes land on the group's own health
    /// bit — it must be observable next to the delegated fastest member.
    #[test]
    fn own_health_bit_makes_dead_marks_observable() {
        let g = UrlTestGroup::new("ut", vec![MockProxy::new("a")], 0);
        assert!(g.alive());
        g.health().set_alive(false);
        assert!(!g.alive() && !g.alive_for_url("https://x"));
        g.health().record_delay(50);
        assert!(g.alive());
    }

    /// Issue #969: when `pick_for_dial` lands on a `dialer-proxy`-chained,
    /// UDP-incapable member the group must answer the pair the match probe
    /// reads — `support_udp() == false` and
    /// `is_dialer_proxy_non_transparent() == true` — so the scan stops on
    /// the matched rule instead of sliding to a later target. The verdict
    /// comes from the same `pick_for_dial` recompute `support_udp` makes,
    /// not the stale `fastest` cache or a member-set scan.
    #[test]
    fn urltest_pick_chained_udp_incapable_fails_closed() {
        // The chained member is the *faster* pick: delay ordering, not
        // member order, decides which verdict the group reports.
        let chained_inner = MockProxy::new_udp_unsupported("chained", AdapterType::Snell);
        chained_inner.set_delay(10);
        let chained: Arc<dyn Proxy> = Arc::new(crate::DialerProxyAdapter::new(
            chained_inner,
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));
        let udp_ok = MockProxy::new_udp("udp-ok");
        udp_ok.set_delay(50);
        let g = UrlTestGroup::new("ut", vec![udp_ok, chained], 0);

        assert_eq!(g.pick_for_dial().unwrap().name(), "chained");
        assert!(
            !g.support_udp(),
            "the fastest pick cannot carry UDP — the group advertises its pick, not its member set"
        );
        assert!(
            g.is_dialer_proxy_non_transparent(),
            "the fail-closed verdict must follow the same pick support_udp consults"
        );
    }

    /// The persisted pin is consulted lazily, like `SelectorGroup`'s: a
    /// store write that lands after the group is built — the window
    /// between a candidate's open and the backing's adoption — is the
    /// pin the group serves.
    #[test]
    fn persisted_pin_applies_lazily() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::group::selector_store::SelectorStore::open(dir.path().join("s.json"));
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(10); // fastest-by-delay would be a without the pin
        b.set_delay(20);
        let g = UrlTestGroup::new("ut", vec![a, b], 0).with_runtime_options(
            "https://www.gstatic.com/generate_204".to_string(),
            String::new(),
            Some(crate::group::selector_store::SelectorWriter::standalone(
                Arc::clone(&store),
            )),
        );

        store.set("ut", "b");
        assert_eq!(pick(&g), "b", "a post-build store pin must be honored");
        assert_eq!(ProxySelection::fixed(&g).as_deref(), Some("b"));

        store.set("ut", "a");
        assert_eq!(pick(&g), "a", "the group follows the live map");
    }

    /// An explicit unfix writes `""` to the store AND suppresses the pin
    /// in memory, so a pin that lingers (or reappears) in the map cannot
    /// resurrect against this generation.
    #[test]
    fn unfix_suppresses_the_persisted_pin() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::group::selector_store::SelectorStore::open(dir.path().join("s.json"));
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(10);
        b.set_delay(20);
        let g = UrlTestGroup::new("ut", vec![a, b], 0).with_runtime_options(
            "https://www.gstatic.com/generate_204".to_string(),
            String::new(),
            Some(crate::group::selector_store::SelectorWriter::standalone(
                Arc::clone(&store),
            )),
        );

        store.set("ut", "b");
        assert_eq!(pick(&g), "b");
        ProxySelection::force_set(&g, None);
        assert_eq!(pick(&g), "a", "unfix must return to the fastest pick");
        assert_eq!(ProxySelection::fixed(&g).as_deref(), Some(""));
        assert_eq!(
            store.get("ut").as_deref(),
            Some(""),
            "the cleared pin is what upstream persists"
        );
    }

    #[test]
    fn unprobed_current_member_switches_to_probed_member() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        // Both start alive with 0ms (unprobed); initial pick caches `a`.
        let g = UrlTestGroup::new(
            "ut",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            50,
        );
        assert_eq!(pick(&g), "a");
        // Now `b` is probed at 80ms while `a` remains unprobed (0ms).
        // Unprobed `a` must be treated as unknown (`u16::MAX`), not 0ms.
        b.set_delay(80);
        assert_eq!(pick(&g), "b");
    }

    #[test]
    fn alive_checks_all_members_when_cached_fastest_dies() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(10);
        b.set_delay(50);
        let g = UrlTestGroup::new(
            "ut",
            vec![
                Arc::clone(&a) as Arc<dyn Proxy>,
                Arc::clone(&b) as Arc<dyn Proxy>,
            ],
            0,
        );
        assert_eq!(pick(&g), "a");
        assert!(g.alive());

        // Cached fastest `a` dies, but `b` is still alive: group must report alive.
        a.set_alive(false);
        assert!(g.alive());
        assert!(g.alive_for_url("https://www.gstatic.com/generate_204"));

        // Once all members die, group reports dead.
        b.set_alive(false);
        assert!(!g.alive());
    }

    #[test]
    fn beats_by_tolerance_handles_unprobed_and_saturation() {
        assert!(!beats_by_tolerance(0, 0, 80));
        assert!(!beats_by_tolerance(0, 500, 80));
        assert!(beats_by_tolerance(335, 0, 80));
        assert!(
            beats_by_tolerance(u16::MAX - 10, 0, 150),
            "probed challenger must still beat unprobed incumbent even when delay+tolerance saturates"
        );
        assert!(!beats_by_tolerance(657, 737, 80));
        assert!(beats_by_tolerance(656, 737, 80));
        assert!(beats_by_tolerance(335, 737, 80));
        assert!(!beats_by_tolerance(20, 20, 0));
        assert!(beats_by_tolerance(19, 20, 0));
    }
}
