use super::fallback::FallbackGroup;
use super::load_balance::{LbStrategy, LoadBalanceGroup};
use super::urltest::UrlTestGroup;
use async_trait::async_trait;
use meow_common::DIAL_TIMEOUT;
use meow_common::{
    with_dial_timeout, AdapterType, DelayHistory, MeowError, Metadata, Proxy, ProxyAdapter,
    ProxyConn, ProxyHealth, ProxyPacketConn, Result,
};
use std::sync::Arc;
use std::time::Duration;

struct SlowProxy {
    health: ProxyHealth,
    kind: AdapterType,
}
#[async_trait]
impl ProxyAdapter for SlowProxy {
    fn name(&self) -> &str {
        "slow-node"
    }
    fn adapter_type(&self) -> AdapterType {
        self.kind
    }
    fn addr(&self) -> &str {
        ""
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<Box<dyn ProxyConn>> {
        if self.kind == AdapterType::Trojan {
            let stream = Pending::default();
            if meta.host == "early.example" {
                stream.0.publish(refusal());
            }
            return Ok(Box::new(Box::new(stream) as Box<dyn ProxyConn>));
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
        Err(MeowError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "native handshake timed out",
        )))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        tokio::time::sleep(Duration::from_secs(10)).await;
        Err(MeowError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "native handshake timed out",
        )))
    }
}
impl Proxy for SlowProxy {
    fn alive(&self) -> bool {
        self.health.alive()
    }
    fn alive_for_url(&self, _: &str) -> bool {
        self.alive()
    }
    fn last_delay(&self) -> u16 {
        1
    }
    fn last_delay_for_url(&self, _: &str) -> u16 {
        1
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        vec![]
    }
}

fn group_with_member(kind: &str, member: Arc<dyn Proxy>) -> Arc<dyn Proxy> {
    match kind {
        "fallback" => Arc::new(FallbackGroup::new("fallback", vec![member])),
        "urltest" => Arc::new(UrlTestGroup::new("urltest", vec![member], 0)),
        "nested" => Arc::new(FallbackGroup::new(
            "outer",
            vec![Arc::new(UrlTestGroup::new("inner", vec![member], 0))],
        )),
        "loadbalance" => Arc::new(LoadBalanceGroup::new(
            "loadbalance",
            vec![member],
            LbStrategy::RoundRobin,
        )),
        _ => unreachable!(),
    }
}

async fn dial(group: &dyn Proxy, udp: bool) -> Result<()> {
    let metadata = Metadata::default();
    if udp {
        group.dial_udp(&metadata).await.map(|_| ())
    } else {
        group.dial_tcp(&metadata).await.map(|_| ())
    }
}

async fn time_out(group: &dyn Proxy, udp: bool) {
    let started = tokio::time::Instant::now();
    let err = with_dial_timeout(group.name(), dial(group, udp))
        .await
        .unwrap_err();
    assert!(matches!(err, MeowError::Io(ref err) if err.kind() == std::io::ErrorKind::TimedOut));
    assert_eq!(started.elapsed(), DIAL_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn native_timeouts_still_mark_members_dead() {
    for kind in ["fallback", "urltest", "loadbalance"] {
        for udp in [false, true] {
            let slow = Arc::new(SlowProxy {
                health: ProxyHealth::new(),
                kind: AdapterType::Hysteria2,
            });
            let group = group_with_member(kind, Arc::clone(&slow) as Arc<dyn Proxy>);
            let results =
                futures::future::join_all((0..5).map(|_| dial(group.as_ref(), udp))).await;
            assert!(results.iter().all(Result::is_err));
            assert!(!slow.alive(), "{kind} udp={udp}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn global_timeouts_count_once_and_track_the_selected_member() {
    for kind in ["fallback", "urltest", "nested", "loadbalance"] {
        for udp in [false, true] {
            let slow = Arc::new(SlowProxy {
                health: ProxyHealth::new(),
                kind: AdapterType::Hysteria2,
            });
            let group = group_with_member(kind, Arc::clone(&slow) as Arc<dyn Proxy>);
            // Four overlapping expired dials must stay below the threshold.
            futures::future::join_all((0..4).map(|_| time_out(group.as_ref(), udp))).await;
            assert!(
                slow.alive(),
                "counted an expired dial twice: {kind}, udp={udp}"
            );
            time_out(group.as_ref(), udp).await;
            assert!(
                !slow.alive(),
                "expiry skipped failure tracking: {kind}, udp={udp}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn early_cancellation_does_not_count_as_a_node_failure() {
    for kind in ["fallback", "urltest", "loadbalance"] {
        let slow = Arc::new(SlowProxy {
            health: ProxyHealth::new(),
            kind: AdapterType::Hysteria2,
        });
        let group = group_with_member(kind, Arc::clone(&slow) as Arc<dyn Proxy>);
        for _ in 0..5 {
            tokio::time::timeout(
                Duration::from_secs(1),
                with_dial_timeout(group.name(), dial(group.as_ref(), false)),
            )
            .await
            .unwrap_err();
        }
        futures::future::join_all((0..4).map(|_| time_out(group.as_ref(), false))).await;
        assert!(
            slow.alive(),
            "early cancellation counted toward escalation: {kind}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn expired_direct_dials_remain_exempt() {
    let slow = Arc::new(SlowProxy {
        health: ProxyHealth::new(),
        kind: AdapterType::Direct,
    });
    let group = group_with_member("fallback", Arc::clone(&slow) as Arc<dyn Proxy>);
    futures::future::join_all((0..5).map(|_| time_out(group.as_ref(), false))).await;
    assert!(slow.alive());
}

use meow_common::conn::{OpenObservation, OpenOutcome};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
struct Pending(OpenObservation);

impl ProxyConn for Pending {
    fn open_observation(&self) -> Option<&OpenObservation> {
        Some(&self.0)
    }
}

impl AsyncRead for Pending {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Pending {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

fn provisional() -> Arc<dyn Proxy> {
    Arc::new(SlowProxy {
        health: ProxyHealth::new(),
        kind: AdapterType::Trojan,
    })
}

fn refusal() -> OpenOutcome {
    OpenOutcome::Failed(MeowError::Io(io::ErrorKind::ConnectionRefused.into()))
}

async fn pending(group: &dyn Proxy) -> Box<dyn ProxyConn> {
    group.dial_tcp(&Metadata::default()).await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn provisional_dials_wait_for_a_single_verdict() {
    for kind in ["fallback", "urltest", "nested", "loadbalance"] {
        let member = provisional();
        let group = group_with_member(kind, Arc::clone(&member));
        let late = pending(&*group).await;
        for n in 1..=5 {
            let conn = pending(&*group).await;
            let open = conn.open_observation().unwrap();
            open.publish(OpenOutcome::Failed(MeowError::Proxy(
                "authentication failed".into(),
            )));
            open.publish(refusal());
            assert_eq!(member.alive(), n < 5, "{kind} attempt {n}");
        }
        late.open_observation()
            .unwrap()
            .publish(OpenOutcome::Confirmed);
        assert!(!member.alive());
        assert!(member.delay_history().is_empty());
    }
}

#[tokio::test]
async fn completed_before_registration_and_old_generation() {
    for kind in ["fallback", "urltest", "nested", "loadbalance"] {
        let member = provisional();
        let group = group_with_member(kind, Arc::clone(&member));
        let old = pending(&*group).await;
        meow_common::reset_sessions_reachable([Arc::clone(&group)]);
        old.open_observation().unwrap().publish(refusal());
        assert!(member.alive());
        let meta = Metadata {
            host: "early.example".into(),
            ..Default::default()
        };
        group.dial_tcp(&meta).await.unwrap();
        assert!(!member.alive(), "{kind}");
    }
}

#[tokio::test]
async fn replacement_and_repin_fence_late_results() {
    let member = provisional();
    let slot: meow_common::ProviderSlot =
        Arc::new(parking_lot::RwLock::new(vec![Arc::clone(&member)]));
    let group = UrlTestGroup::new_with_providers("auto", vec![], 0, vec![Arc::clone(&slot)]);
    let old = pending(&group).await;
    group.selection().unwrap().force_set(Some(member.name()));
    group.selection().unwrap().force_set(None);
    old.open_observation().unwrap().publish(refusal());
    assert!(member.alive());
    let old = pending(&group).await;
    *slot.write() = vec![provisional()];
    old.open_observation().unwrap().publish(refusal());
    assert!(member.alive());
    assert!(slot.read()[0].alive());
}
