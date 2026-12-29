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
async fn without_a_change_serial_timeouts_do_not_form_a_burst() {
    assert!(serial(true, 166, false).await >= Duration::from_secs(139));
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
