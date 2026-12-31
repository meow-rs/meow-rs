use super::{CountingSwitchableProbeMock as Node, ProbeMode::*, *};
use meow_proxy::group::{
    fallback::FallbackGroup,
    load_balance::{LbStrategy, LoadBalanceGroup},
    selector::SelectorGroup,
};
use meow_proxy::UrlTestGroup;
use tokio::time::{sleep, Instant};

fn spec(name: &str, lazy: bool) -> HealthCheckSpec {
    HealthCheckSpec {
        group_name: name.into(),
        url: "http://probe.example/204".into(),
        chain_url: None,
        interval_secs: 300,
        lazy,
    }
}

fn start(groups: Vec<Arc<dyn Proxy>>, specs: &[HealthCheckSpec]) -> Tunnel {
    let t = stub_tunnel();
    t.update_proxies(
        groups.into_iter().map(|g| (g.name().into(), g)).collect(),
        Default::default(),
    );
    t.reconcile_health_checks(specs);
    t
}

fn change(t: &Tunnel) {
    t.flush_for_outbound_interface_change(crate::TrackedTcp::Cancel, []);
}

async fn dial(group: &dyn Proxy) -> bool {
    meow_common::with_dial_timeout(group.name(), group.dial_tcp(&Metadata::default()))
        .await
        .is_ok()
}

async fn settle() {
    sleep(Duration::from_millis(20)).await;
}

async fn active(lazy: bool) -> (Tunnel, Arc<UrlTestGroup>, Arc<Node>, Arc<Node>) {
    let a = Node::named("a", Healthy);
    let b = Node::named("b", Healthy);
    let group = Arc::new(UrlTestGroup::new(
        "auto",
        vec![Arc::clone(&a) as _, Arc::clone(&b) as _],
        50,
    ));
    let t = start(vec![Arc::clone(&group) as _], &[spec("auto", lazy)]);
    assert!(dial(&*group).await);
    settle().await;
    assert_eq!((a.dials(), b.dials()), (2, 1));
    (t, group, a, b)
}

async fn serial(lazy: bool, age: u64, signal: bool) -> Duration {
    let (t, group, a, b) = active(lazy).await;
    sleep(Duration::from_secs(age)).await;
    a.set_mode(Timeout);
    let start = Instant::now();
    if signal {
        change(&t);
    }
    for n in 0..55 {
        tokio::time::sleep_until(start + Duration::from_millis(n * 6070)).await;
        if dial(&*group).await {
            assert_eq!(group.current().as_deref(), Some("b"));
            assert!(!a.alive());
            assert_eq!(b.dials(), 3, "one fresh sweep and one user dial");
            eprintln!(
                "lazy={lazy} age={age}s signal={signal} failures={n} first B at {:?}",
                start.elapsed()
            );
            return start.elapsed();
        }
    }
    panic!("never reached b")
}

#[tokio::test(start_paused = true)]
async fn serial_timeouts_after_change() {
    let mut worst = Duration::ZERO;
    for lazy in [true, false] {
        for age in [1, 166] {
            worst = worst.max(serial(lazy, age, true).await);
        }
    }
    assert!(worst < Duration::from_secs(7));
}

#[tokio::test(start_paused = true)]
async fn without_a_change_serial_timeouts_request_a_sweep() {
    assert!(serial(true, 166, false).await < Duration::from_secs(19));
}

#[tokio::test(start_paused = true)]
async fn idle_groups_only_probe_on_use() {
    for lazy in [false, true] {
        let (t, group, a, b) = active(lazy).await;
        sleep(Duration::from_secs(301)).await;
        let before = (a.dials(), b.dials());
        change(&t);
        settle().await;
        assert_eq!((a.dials(), b.dials()), before);
        group
            .dial_tcp(&Metadata {
                internal: true,
                ..Default::default()
            })
            .await
            .unwrap();
        settle().await;
        assert_eq!(b.dials(), before.1);
        assert!(dial(&*group).await);
        settle().await;
        assert_eq!(b.dials(), before.1 + 1, "lazy={lazy}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_unused_eager_group_keeps_its_schedule_after_a_change() {
    let (t, group, a, b) = active(false).await;
    sleep(Duration::from_secs(301)).await;
    let before = b.dials();
    change(&t);
    sleep(Duration::from_secs(10)).await;
    assert_eq!(b.dials(), before, "no burst without traffic");
    a.set_mode(Refused);
    sleep(Duration::from_secs(300)).await;
    assert_eq!(b.dials(), before + 1);
    assert!(!a.alive());
    sleep(Duration::from_secs(300)).await;
    assert_eq!(b.dials(), before + 2);
    assert!(dial(&*group).await);
    assert_eq!(group.current().as_deref(), Some("b"));
}

#[tokio::test(start_paused = true)]
async fn no_network_suspends_even_scheduled_checks() {
    let (t, group, a, b) = active(false).await;
    t.set_outbound_network_available(false);
    a.set_mode(Refused);
    b.set_mode(Refused);
    sleep(Duration::from_secs(310)).await;
    assert_eq!((a.dials(), b.dials()), (2, 1));
    b.set_mode(Healthy);
    assert!(!dial(&*group).await);
    settle().await;
    assert_eq!(b.dials(), 1);
    t.set_outbound_network_available(true);
    settle().await;
    assert_eq!(b.dials(), 2);
    assert!(dial(&*group).await);
}

#[tokio::test(start_paused = true)]
async fn change_during_a_slow_interval_sweep() {
    let (t, group, a, b) = active(false).await;
    a.set_mode(Timeout);
    sleep(Duration::from_secs(301)).await;
    assert_eq!(a.dials(), 3);
    a.set_mode(Healthy);
    assert!(dial(&*group).await);
    change(&t);
    sleep(Duration::from_secs(6)).await;
    assert!(a.alive());
    assert_eq!(b.dials(), 3);
}

#[tokio::test(start_paused = true)]
async fn flaps_coalesce_and_the_last_network_wins() {
    let (t, group, a, b) = active(true).await;
    for i in 0..10 {
        a.set_mode(if i % 2 == 0 { Healthy } else { Refused });
        change(&t);
        sleep(Duration::from_millis(100)).await;
    }
    sleep(Duration::from_secs(2)).await;
    assert_eq!(b.dials(), 3, "initial, leading and trailing");
    assert!(dial(&*group).await);
    assert_eq!(group.current().as_deref(), Some("b"));
}

#[tokio::test(start_paused = true)]
async fn failed_first_sweep_retries_even_if_lazy() {
    let (t, group, a, b) = active(true).await;
    a.set_mode(Refused);
    b.set_mode(Refused);
    change(&t);
    settle().await;
    assert!(!group.alive());
    b.set_mode(Healthy);
    sleep(Duration::from_secs(11)).await;
    assert_eq!(b.dials(), 3);
    assert!(dial(&*group).await);
    assert_eq!(group.current().as_deref(), Some("b"));
}

async fn recover_idle_parent(lazy: bool) {
    let node = Node::named("node", Refused);
    let child = Arc::new(FallbackGroup::new("child", vec![Arc::clone(&node) as _]));
    let parent = Arc::new(FallbackGroup::new("parent", vec![Arc::clone(&child) as _]));
    let t = start(
        vec![Arc::clone(&parent) as _, Arc::clone(&child) as _],
        &[
            HealthCheckSpec {
                interval_secs: 30,
                ..spec("parent", lazy)
            },
            spec("child", true),
        ],
    );
    if lazy {
        assert!(!dial(&*parent).await);
    } else {
        assert!(!dial(&*child).await);
    }
    settle().await;
    assert!(!node.alive() && !child.health().alive());
    t.set_outbound_network_available(false);
    sleep(Duration::from_secs(35)).await;
    assert!(!parent.used_within(Duration::from_secs(30)));
    node.set_mode(Healthy);
    t.set_outbound_network_available(true);
    settle().await;
    assert!(node.alive());
    assert!(
        child.health().alive(),
        "parent must recheck the recovered child"
    );
}

#[tokio::test(start_paused = true)]
async fn recovery_reaches_an_unused_eager_parent() {
    recover_idle_parent(false).await;
}

#[tokio::test(start_paused = true)]
async fn recovery_reaches_a_lazy_all_dead_parent_after_a_long_gap() {
    recover_idle_parent(true).await;
}

#[tokio::test(start_paused = true)]
async fn unsuccessful_change_sweeps_do_not_refresh_parents() {
    let node = Node::named("node", Healthy);
    let slot: meow_common::ProviderSlot =
        Arc::new(parking_lot::RwLock::new(vec![Arc::clone(&node) as _]));
    let child = Arc::new(FallbackGroup::new_with_providers(
        "child",
        vec![],
        vec![Arc::clone(&slot)],
    ));
    let parent = Arc::new(FallbackGroup::new("parent", vec![Arc::clone(&child) as _]));
    let t = start(
        vec![Arc::clone(&parent) as _, child as _],
        &[spec("child", true)],
    );
    assert!(dial(&*parent).await);
    settle().await;
    // Observe the notification directly, independent of task polling order.
    let wake = Arc::new(ParentWake {
        interval: Duration::from_secs(300),
        ..Default::default()
    });
    t.inner()
        .health_checks
        .lock()
        .wakes
        .lock()
        .push(("parent".into(), Arc::clone(&wake)));
    node.set_mode(Refused);
    change(&t);
    settle().await;
    assert!(!node.alive());
    let dead = wake
        .refreshed
        .swap(false, std::sync::atomic::Ordering::Acquire);
    slot.write().clear();
    change(&t);
    sleep(Duration::from_secs(2)).await;
    let empty = wake.refreshed.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!((dead, empty), (false, false));
    assert!(
        tokio::time::timeout(Duration::from_millis(1), wake.notify.notified())
            .await
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn replacement_does_not_inherit_a_failed_change_retry() {
    for pending_recovery in [false, true] {
        let (t, _, a, b) = active(true).await;
        a.set_mode(Refused);
        b.set_mode(Refused);
        change(&t);
        settle().await;
        assert!(!a.alive() && !b.alive());
        if pending_recovery {
            // An old child wake can win the race with the route watch.
            t.inner().health_checks.lock().wakes.lock()[0]
                .1
                .notify
                .notify_one();
        }
        let node = Node::named("new", Healthy);
        let new = Arc::new(FallbackGroup::new("auto", vec![Arc::clone(&node) as _]));
        t.update_proxies(
            [("auto".into(), Arc::clone(&new) as Arc<dyn Proxy>)].into(),
            Default::default(),
        );
        sleep(Duration::from_secs(11)).await;
        assert_eq!(node.dials(), 0);
        assert!(dial(&*new).await);
        settle().await;
        assert_eq!(node.dials(), 2, "new group still wakes on first use");
    }
}

#[tokio::test(start_paused = true)]
async fn coalesced_change_disarms_the_one_shot_wake() {
    let (t, group, _, b) = active(true).await;
    change(&t);
    settle().await;
    change(&t);
    // Register ahead of the loop's next wait to observe any wake from use.
    let notified = group.probe_wake().unwrap().notified();
    tokio::pin!(notified);
    assert!(!notified.as_mut().enable());
    settle().await;
    assert!(dial(&*group).await);
    assert!(tokio::time::timeout(Duration::from_millis(1), notified)
        .await
        .is_err());
    assert_eq!(b.dials(), 2);
    sleep(Duration::from_secs(1)).await;
    assert_eq!(b.dials(), 3);
}

#[tokio::test(start_paused = true)]
async fn refresh_during_member_lookup_is_consumed_with_its_permit() {
    let wake = Arc::new(ParentWake::default());
    let mut parent = ProbeMock::named("parent");
    Arc::get_mut(&mut parent).unwrap().refresh_on_lookup = Some(Arc::clone(&wake));
    let t = start(vec![parent as _], &[]);
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(run_health_check_loop_with_wakes(
        Arc::downgrade(t.inner()),
        spec("parent", false),
        Arc::default(),
        Arc::clone(&wake),
        rx,
    ));
    settle().await;
    task.abort();
    assert!(!wake.refreshed.load(std::sync::atomic::Ordering::Acquire));
    assert!(
        tokio::time::timeout(Duration::from_millis(1), wake.notify.notified())
            .await
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn change_and_parent_wakes_share_the_interval_ceiling() {
    let (t, group, _, _) = active(true).await;
    t.reconcile_health_checks(&[]);
    let mut sup = HealthCheckSupervisor::default();
    sup.reconcile(
        t.inner(),
        &[HealthCheckSpec {
            interval_secs: u64::MAX,
            ..spec("auto", true)
        }],
    );
    // Keep the loop from consuming the supervisor notification.
    sup.tasks["auto"].1.abort();
    let limit = Duration::from_secs(meow_common::MAX_DURATION_SECS);
    tokio::time::advance(limit).await;
    sup.network_changed(t.inner(), None);
    let notified = tokio::time::timeout(
        Duration::from_millis(1),
        group.probe_wake().unwrap().notified(),
    )
    .await
    .is_ok();
    assert_eq!((sup.wakes.lock()[0].1.interval, notified), (limit, false));
}

#[tokio::test(start_paused = true)]
async fn child_switch_reaches_parent_even_if_child_was_never_all_dead() {
    let a = Node::named("a", Healthy);
    let b = Node::named("b", Healthy);
    let slot: meow_common::ProviderSlot =
        Arc::new(parking_lot::RwLock::new(vec![Arc::clone(&b) as _]));
    let child = Arc::new(FallbackGroup::new_with_providers(
        "child",
        vec![Arc::clone(&a) as _],
        vec![slot],
    ));
    let other = Node::named("other", Healthy);
    let parent = Arc::new(FallbackGroup::new(
        "parent",
        vec![Arc::clone(&child) as _, Arc::clone(&other) as _],
    ));
    let t = start(
        vec![Arc::clone(&parent) as _, Arc::clone(&child) as _],
        &[spec("parent", true), spec("child", true)],
    );
    assert!(dial(&*parent).await);
    settle().await;
    a.set_mode(Timeout);
    change(&t);
    sleep(Duration::from_secs(7)).await;
    assert!(!a.alive() && child.alive());
    assert!(dial(&*parent).await);
    assert_eq!(parent.current().as_deref(), Some("child"));
    assert_eq!(child.current().as_deref(), Some("b"));
}

#[tokio::test(start_paused = true)]
async fn load_balance_refreshes_without_changing_manual_choices() {
    let a = Node::named("a", Healthy);
    let b = Node::named("b", Healthy);
    let members: Vec<Arc<dyn Proxy>> = vec![Arc::clone(&a) as _, Arc::clone(&b) as _];
    let manual = Arc::new(SelectorGroup::new("manual", members.clone()));
    let pinned = Arc::new(UrlTestGroup::new("pinned", members.clone(), 50));
    let lb = Arc::new(LoadBalanceGroup::new("lb", members, LbStrategy::RoundRobin));
    let t = start(
        vec![
            Arc::clone(&manual) as _,
            Arc::clone(&pinned) as _,
            Arc::clone(&lb) as _,
        ],
        &[spec("lb", true), spec("pinned", true)],
    );
    for g in [&*manual as &dyn Proxy, &*pinned] {
        g.selection().unwrap().force_set(Some("a"));
        assert!(dial(g).await);
    }
    assert!(dial(&*lb).await);
    settle().await;
    let before = b.dials();
    a.set_mode(Refused);
    change(&t);
    settle().await;
    assert_eq!(manual.current().as_deref(), Some("a"));
    assert_eq!(pinned.selection().unwrap().fixed().as_deref(), Some("a"));
    assert_eq!(b.dials(), before + 2);
    assert!(dial(&*pinned).await);
    assert!(dial(&*lb).await);
    assert!(dial(&*lb).await);
}

#[tokio::test(start_paused = true)]
async fn mode_and_route_notifications_are_not_network_changes() {
    let (t, group, a, b) = active(true).await;
    t.set_mode(meow_common::TunnelMode::Direct);
    t.update_proxies(
        [(SmolStr::from("auto"), group as Arc<dyn Proxy>)].into(),
        Default::default(),
    );
    t.reconcile_health_checks(&[spec("auto", true)]);
    sleep(Duration::from_secs(12)).await;
    assert_eq!((a.dials(), b.dials()), (2, 1));
}

#[tokio::test(start_paused = true)]
async fn unused_lazy_group_is_silent_until_a_real_dial() {
    let a = Node::named("a", Healthy);
    let group = Arc::new(FallbackGroup::new("auto", vec![Arc::clone(&a) as _]));
    let t = start(vec![Arc::clone(&group) as _], &[spec("auto", true)]);
    settle().await;
    change(&t);
    sleep(Duration::from_secs(350)).await;
    assert_eq!(a.dials(), 0);
    assert!(dial(&*group).await);
    settle().await;
    assert_eq!(a.dials(), 2);
}

#[tokio::test(start_paused = true)]
async fn loss_cancels_a_probe_before_it_can_time_out() {
    let (t, _, a, b) = active(false).await;
    a.set_mode(Timeout);
    sleep(Duration::from_secs(301)).await;
    assert_eq!(a.dials(), 3);
    t.set_outbound_network_available(false);
    sleep(Duration::from_secs(6)).await;
    assert!(a.alive());
    assert_eq!(b.dials(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_idle_change_follows_the_group_across_a_route_rebuild() {
    let (t, _, _, _) = active(false).await;
    sleep(Duration::from_secs(301)).await;
    change(&t);
    let a = Node::named("a", Healthy);
    let group = Arc::new(FallbackGroup::new("auto", vec![Arc::clone(&a) as _]));
    t.update_proxies(
        [("auto".into(), Arc::clone(&group) as Arc<dyn Proxy>)].into(),
        Default::default(),
    );
    settle().await;
    assert_eq!(a.dials(), 0);
    assert!(dial(&*group).await);
    settle().await;
    assert_eq!(a.dials(), 2);
}

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use meow_common::conn::{OpenObservation, OpenOutcome};

pub(super) struct PendingOpen {
    open: OpenObservation,
    started: Instant,
    deadline: Pin<Box<tokio::time::Sleep>>,
    wrote: bool,
}

impl PendingOpen {
    pub(super) fn new() -> Self {
        Self {
            open: OpenObservation::default(),
            started: Instant::now(),
            deadline: Box::pin(sleep(meow_common::DIAL_TIMEOUT)),
            wrote: false,
        }
    }

    fn wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(std::future::Future::poll(self.deadline.as_mut(), cx));
        self.open.publish(OpenOutcome::Unanswered);
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncWrite for PendingOpen {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.wrote |= !bytes.is_empty();
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wait(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wait(cx)
    }
}

impl AsyncRead for PendingOpen {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.wait(cx)
    }
}

impl meow_common::ProxyConn for PendingOpen {
    fn open_observation(&self) -> Option<&OpenObservation> {
        Some(&self.open)
    }
}

impl Drop for PendingOpen {
    fn drop(&mut self) {
        if self.wrote && self.started.elapsed() >= Duration::from_secs(3) {
            self.open.publish(OpenOutcome::Unanswered);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn serial_black_hole_recovery() {
    let mut times = Vec::new();
    for provisional in [false, true] {
        for end in ["patient", "FIN", "reset"] {
            let (_t, group, a, b) = active(true).await;
            sleep(Duration::from_secs(166)).await;
            a.set_mode(if provisional {
                ProbeMode::Opening
            } else {
                Timeout
            });
            let start = Instant::now();
            for n in 0..55 {
                tokio::time::sleep_until(start + Duration::from_millis(n * 6070)).await;
                let client = Instant::now() + Duration::from_millis(4500);
                let meta = Metadata::default();
                let dial = meow_common::with_dial_timeout(group.name(), group.dial_tcp(&meta));
                tokio::pin!(dial);
                // During an ordinary dial no relay is reading the inbound end yet.
                if end != "patient" && !provisional && a.alive() {
                    assert!(tokio::time::timeout_at(client, &mut dial).await.is_err());
                }
                let Ok(mut conn) = dial.await else { continue };
                if group.current().as_deref() == Some("b") {
                    assert!(!a.alive());
                    assert_eq!(b.dials(), 3);
                    eprintln!(
                        "provisional={provisional} end={end} failures={n} first B at {:?}",
                        start.elapsed()
                    );
                    times.push(start.elapsed());
                    break;
                }
                conn.write_all(b"request").await.unwrap();
                if end != "patient" {
                    tokio::time::sleep_until(client).await;
                }
                match end {
                    "reset" => drop(conn),
                    "FIN" => assert!(conn.shutdown().await.is_err()),
                    _ => assert!(conn.flush().await.is_err()),
                }
            }
        }
    }
    assert_eq!(times.len(), 6);
    assert!(times.iter().all(|&t| t == Duration::from_millis(18210)));
}

async fn opening(group: &dyn Proxy, a: &Node, internal: bool) -> Box<dyn meow_common::ProxyConn> {
    a.set_mode(ProbeMode::Opening);
    let conn = group
        .dial_tcp(&Metadata {
            internal,
            ..Default::default()
        })
        .await
        .unwrap();
    a.set_mode(Healthy);
    conn
}

async fn miss(group: &dyn Proxy, a: &Node) {
    opening(group, a, false)
        .await
        .open_observation()
        .unwrap()
        .publish(OpenOutcome::Unanswered);
}

#[tokio::test(start_paused = true)]
async fn mixed_traffic_retains_spacing_without_autonomous_retries() {
    let (_t, group, a, b) = active(true).await;
    sleep(Duration::from_secs(15)).await;
    let start = Instant::now();
    let mut wakes = Vec::new();
    for sec in (0..=200).step_by(5) {
        tokio::time::sleep_until(start + Duration::from_secs(sec)).await;
        let before = b.dials();
        // A confirmed user request resets only the streak.
        assert!(dial(&*group).await);
        miss(&*group, &a).await;
        miss(&*group, &a).await;
        settle().await;
        if b.dials() != before {
            wakes.push(sec);
        }
    }
    eprintln!("mixed traffic sweep times: {wakes:?}");
    assert_eq!(wakes, [0, 10, 30, 70, 150]);
    sleep(Duration::from_secs(90)).await;
    assert_eq!(b.dials(), 6, "no timer-driven soft retry");
    // The next hard wake cannot be held by the soft rate limit.
    a.set_mode(Refused);
    assert!(!dial(&*group).await);
    settle().await;
    assert_eq!(b.dials(), 7);
}

#[tokio::test(start_paused = true)]
async fn only_user_tcp_evidence_on_the_current_selection_counts() {
    let (_t, group, a, b) = active(true).await;
    sleep(Duration::from_secs(15)).await;
    let old = opening(&*group, &a, false).await;
    for _ in 0..3 {
        opening(&*group, &a, true)
            .await
            .open_observation()
            .unwrap()
            .publish(OpenOutcome::Unanswered);
    }
    group.selection().unwrap().force_set(Some("a"));
    for _ in 0..3 {
        miss(&*group, &a).await;
    }
    group.selection().unwrap().force_set(None);
    miss(&*group, &a).await;
    old.open_observation()
        .unwrap()
        .publish(OpenOutcome::Unanswered);
    opening(&*group, &a, false)
        .await
        .open_observation()
        .unwrap()
        .publish(OpenOutcome::Confirmed);
    miss(&*group, &a).await;
    settle().await;
    assert_eq!(b.dials(), 1);
    opening(&*group, &a, true)
        .await
        .open_observation()
        .unwrap()
        .publish(OpenOutcome::Confirmed);
    miss(&*group, &a).await;
    settle().await;
    assert_eq!(b.dials(), 2);
}

#[tokio::test(start_paused = true)]
async fn overlapping_open_deadlines_are_soft_only() {
    for kind in ["fallback", "lb", "disabled", "selector"] {
        let a = Node::named("a", Healthy);
        let b = Node::named("b", Healthy);
        let members = vec![Arc::clone(&a) as Arc<dyn Proxy>, Arc::clone(&b) as _];
        let group: Arc<dyn Proxy> = match kind {
            "lb" => Arc::new(LoadBalanceGroup::new("g", members, LbStrategy::RoundRobin)),
            "selector" => Arc::new(SelectorGroup::new("g", members)),
            _ => Arc::new(FallbackGroup::new("g", members)),
        };
        let specs = if kind == "disabled" || kind == "selector" {
            vec![]
        } else {
            vec![spec("g", true)]
        };
        let _t = start(vec![Arc::clone(&group)], &specs);
        assert!(dial(&*group).await);
        settle().await;
        sleep(Duration::from_secs(20)).await;
        let mut pending = Vec::new();
        for _ in 0..12 {
            let conn = opening(&*group, &a, false).await;
            if conn.open_observation().is_some() {
                pending.push(conn);
            }
        }
        let before = b.dials();
        assert!(pending.len() >= 5);
        for conn in pending {
            conn.open_observation()
                .unwrap()
                .publish(OpenOutcome::Unanswered);
            assert!(a.alive());
        }
        settle().await;
        assert_eq!(
            b.dials() - before,
            usize::from(kind == "fallback"),
            "{kind}"
        );
        if kind == "disabled" {
            let wake = group.probe_wake().unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(1), wake.notified())
                    .await
                    .is_err()
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn budget_expires_and_follows_the_selected_member_and_network() {
    let a = Node::named("a", Healthy);
    let b = Node::named("b", Healthy);
    let group: Arc<dyn Proxy> = Arc::new(FallbackGroup::new(
        "g",
        vec![Arc::clone(&a) as _, Arc::clone(&b) as _],
    ));
    let _budget = bind_soft_probe(&group, Duration::from_secs(25));
    let wake = group.probe_wake().unwrap();
    let pair = async |node: &Node| {
        miss(&*group, node).await;
        miss(&*group, node).await;
        tokio::time::timeout(Duration::from_millis(1), wake.notified())
            .await
            .is_ok()
    };
    let start = Instant::now();
    for (time, accepted) in [
        (0, true),
        (9, false),
        (10, true),
        (29, false),
        (30, true),
        (54, false),
        (55, true),
        (65, true),
    ] {
        tokio::time::sleep_until(start + Duration::from_secs(time)).await;
        assert_eq!(pair(&a).await, accepted, "at {time}s");
    }
    let stale = opening(&*group, &a, false).await;
    a.health().set_alive(false);
    assert!(pair(&b).await);
    stale
        .open_observation()
        .unwrap()
        .publish(OpenOutcome::Failed(meow_common::MeowError::Io(
            io::ErrorKind::ConnectionRefused.into(),
        )));
    assert!(!pair(&b).await);
    group.reset_sessions();
    assert!(pair(&b).await);
}

#[tokio::test(start_paused = true)]
async fn interrupted_sweep_cannot_carry_a_miss_to_the_new_network() {
    let (t, group, a, b) = active(true).await;
    sleep(Duration::from_secs(12)).await;
    miss(&*group, &a).await;
    b.set_mode(Timeout);
    group.probe_wake().unwrap().notify_one();
    settle().await;
    assert_eq!(b.dials(), 2);

    // Both edges arrive before the interrupted sweep resumes. No session
    // flush here, so the supervisor must invalidate the old budget itself.
    t.set_outbound_network_available(false);
    b.set_mode(Healthy);
    t.set_outbound_network_available(true);
    sleep(Duration::from_secs(12)).await;
    assert_eq!(b.dials(), 3);
    miss(&*group, &a).await;
    settle().await;
    assert_eq!(b.dials(), 3, "only one miss on the new network");
    miss(&*group, &a).await;
    settle().await;
    assert_eq!(b.dials(), 4);
}

#[tokio::test(start_paused = true)]
async fn child_refresh_preserves_soft_evidence_on_the_same_network() {
    let (t, group, a, b) = active(true).await;
    miss(&*group, &a).await;
    let wake = Arc::clone(&t.inner().health_checks.lock().wakes.lock()[0].1);
    wake.refreshed
        .store(true, std::sync::atomic::Ordering::Release);
    wake.notify.notify_one();
    sleep(Duration::from_secs(12)).await;
    assert_eq!(b.dials(), 2);
    miss(&*group, &a).await;
    settle().await;
    assert_eq!(b.dials(), 3);
}
