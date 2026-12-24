//! Chain verdicts on `dialer-proxy` front hops through automatic groups
//! (see `meow_common::chain_health`).

use super::test_support::{DuplexConn, MockProxy, REPLY};
use super::urltest::UrlTestGroup;
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

fn target() -> ChainTarget {
    ChainTarget::from_server_addr("snell.example.com:8443").unwrap()
}

/// A watched front hop to [`target`] whose server end the test drives.
fn watched(
    health: &Arc<ChainHealth>,
    member: &Arc<dyn Proxy>,
) -> (Box<dyn ProxyConn>, DuplexStream) {
    let (client, server) = tokio::io::duplex(1024);
    let conn = watch_front_hop(
        Box::new(DuplexConn(client)),
        "fast",
        health,
        target(),
        member,
    );
    (conn, server)
}

/// A chain the front closes once it has seen the chained header.
async fn closed_after_the_header(health: &Arc<ChainHealth>, member: &Arc<dyn Proxy>) {
    let (mut conn, mut server) = watched(health, member);
    conn.write_all(b"header").await.unwrap();
    let mut buf = [0u8; 16];
    assert!(server.read(&mut buf).await.unwrap() > 0);
    drop(server);
    assert_eq!(conn.read(&mut buf).await.unwrap(), 0);
}

/// A chain the far end answers.
async fn answered(health: &Arc<ChainHealth>, member: &Arc<dyn Proxy>) {
    let (mut conn, mut server) = watched(health, member);
    conn.write_all(b"header").await.unwrap();
    let mut buf = [0u8; 64];
    assert!(server.read(&mut buf).await.unwrap() > 0);
    server.write_all(REPLY).await.unwrap();
    assert_eq!(conn.read(&mut buf).await.unwrap(), REPLY.len());
    // Whatever happens after the first byte says nothing more.
    drop(server);
    assert_eq!(conn.read(&mut buf).await.unwrap(), 0);
}

#[tokio::test]
async fn two_chains_closed_before_a_reply_block_the_member() {
    let health = Arc::new(ChainHealth::new());
    let member: Arc<dyn Proxy> = MockProxy::new("SG-01");
    closed_after_the_header(&health, &member).await;
    assert!(
        !health.is_blocked(&target(), "SG-01"),
        "one strike is no block"
    );
    closed_after_the_header(&health, &member).await;
    assert!(health.is_blocked(&target(), "SG-01"));
    assert!(
        !health.is_blocked(
            &ChainTarget::from_server_addr("other.example.com:8443").unwrap(),
            "SG-01"
        ),
        "the block holds for that target only"
    );
}

#[tokio::test]
async fn an_answered_chain_clears_the_strikes() {
    let health = Arc::new(ChainHealth::new());
    let member: Arc<dyn Proxy> = MockProxy::new("SG-01");
    closed_after_the_header(&health, &member).await;
    answered(&health, &member).await;
    answered(&health, &member).await;
    closed_after_the_header(&health, &member).await;
    assert!(!health.is_blocked(&target(), "SG-01"));
}

#[tokio::test]
async fn eof_before_a_write_or_after_our_shutdown_says_nothing() {
    let health = Arc::new(ChainHealth::new());
    let member: Arc<dyn Proxy> = MockProxy::new("SG-01");
    let mut buf = [0u8; 16];
    for _ in 0..3 {
        let (mut conn, server) = watched(&health, &member);
        drop(server);
        assert_eq!(conn.read(&mut buf).await.unwrap(), 0);
    }
    for _ in 0..3 {
        let (mut conn, mut server) = watched(&health, &member);
        conn.write_all(b"header").await.unwrap();
        conn.shutdown().await.unwrap();
        assert!(server.read(&mut buf).await.unwrap() > 0);
        drop(server);
        assert_eq!(conn.read(&mut buf).await.unwrap(), 0);
    }
    assert!(!health.is_blocked(&target(), "SG-01"));
}

#[tokio::test]
async fn a_write_error_before_a_reply_counts_against_the_member() {
    let health = Arc::new(ChainHealth::new());
    let member: Arc<dyn Proxy> = MockProxy::new("SG-01");
    for _ in 0..2 {
        let (mut conn, server) = watched(&health, &member);
        drop(server);
        assert!(conn.write_all(b"header").await.is_err());
    }
    assert!(health.is_blocked(&target(), "SG-01"));
}

/// An automatic group as a member judges its own pick; the outer group
/// leaves the stream alone.
#[tokio::test]
async fn a_member_group_keeps_its_own_verdicts() {
    let health = Arc::new(ChainHealth::new());
    let inner: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
        "inner",
        vec![MockProxy::new("SG-01") as Arc<dyn Proxy>],
        0,
    ));
    closed_after_the_header(&health, &inner).await;
    closed_after_the_header(&health, &inner).await;
    assert!(!health.is_blocked(&target(), "inner"));
}

#[tokio::test]
async fn a_blocked_pick_gives_way_to_the_next_usable_member() {
    use super::fallback::FallbackGroup;

    let [a, b, c]: [Arc<dyn Proxy>; 3] = ["a", "b", "c"].map(|n| MockProxy::new(n) as _);
    let dead: Arc<dyn Proxy> = {
        let dead = MockProxy::new("dead");
        dead.set_alive(false);
        dead
    };
    let group = FallbackGroup::new(
        "fast",
        vec![
            Arc::clone(&a),
            Arc::clone(&dead),
            Arc::clone(&b),
            Arc::clone(&c),
        ],
    );
    let health = group.chain_health().unwrap();
    let t = target();
    let block = |name: &str| {
        health.record_failed(
            &t,
            name,
            ChainVerdict::Probe {
                hold: Duration::from_secs(600),
            },
            "timed out",
        );
    };
    let meta = Metadata {
        host: "snell.example.com".into(),
        dst_port: 8443,
        ..Default::default()
    };
    let hop = crate::dialer::FrontHop::tcp(t.clone());
    crate::dialer::scoped_front_hop(Some(hop), async {
        let pick = || group.unwrap_proxy(&meta, false).unwrap().name().to_owned();
        assert_eq!(pick(), "a", "an unblocked pick stands");
        block("a");
        assert_eq!(pick(), "b", "the next live, unblocked member");
        block("b");
        assert_eq!(pick(), "c");
        block("c");
        assert_eq!(
            pick(),
            "a",
            "with every live member blocked the group's own pick stands"
        );
    })
    .await;
}

/// `风之谷`, a fallback over `daniel`, which dials its server through
/// `fast`, and a spare.
struct Wind {
    wind: Arc<dyn Proxy>,
    daniel: Arc<dyn Proxy>,
    fast: Arc<dyn Proxy>,
    /// Resolves `fast` for `daniel`'s dials.
    _registry: crate::dialer::ProxyRegistry,
}

/// [`Wind`] with `fast` a url-test over `members`.
fn wind_over(members: Vec<Arc<dyn Proxy>>) -> Wind {
    use super::fallback::FallbackGroup;
    use super::test_support::{registry_of, ChainedProxy};
    let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new("fast", members, 0));
    let registry = registry_of(&[&fast]);
    let daniel: Arc<dyn Proxy> =
        ChainedProxy::handshaking("daniel", "snell.example.com:8443", "fast", &registry);
    daniel.health().record_delay(30);
    let spare = MockProxy::new("daniel-eu");
    spare.set_delay(40);
    let wind: Arc<dyn Proxy> = Arc::new(FallbackGroup::new(
        "风之谷",
        vec![Arc::clone(&daniel), spare as Arc<dyn Proxy>],
    ));
    Wind {
        wind,
        daniel,
        fast,
        _registry: registry,
    }
}

/// A front member refusing the connection is `fast`'s failure: `fast`
/// marks its member dead, and `风之谷` keeps `daniel`, whose next dial
/// goes through the next member.
#[tokio::test]
async fn a_refusing_front_member_does_not_take_the_chained_outbound_down() {
    use super::test_support::StreamProxy;
    let refusing = MockProxy::new_failing("SG-01", AdapterType::Vless, "connection refused");
    refusing.set_delay(10);
    let clean = StreamProxy::new("HK-01", "10.0.0.2:443");
    clean.set_delay(20);
    let w = wind_over(vec![
        Arc::clone(&refusing) as Arc<dyn Proxy>,
        Arc::clone(&clean) as Arc<dyn Proxy>,
    ]);

    let metadata = Metadata::default();
    assert!(w.wind.dial_tcp(&metadata).await.is_err());
    assert!(
        !refusing.alive(),
        "fast counts the refusal against its member"
    );
    assert!(w.daniel.alive(), "风之谷 does not count it against daniel");
    assert!(w.wind.dial_tcp(&metadata).await.is_ok());
    assert_eq!(clean.dials(), 1);
}

/// With no live member left in its front group, the chained outbound has
/// no way out: the refusal counts against it.
#[tokio::test]
async fn a_front_group_with_no_live_member_left_counts_against_the_outbound() {
    let refusing = MockProxy::new_failing("SG-01", AdapterType::Vless, "connection refused");
    refusing.set_delay(10);
    let w = wind_over(vec![refusing as Arc<dyn Proxy>]);
    assert!(w.wind.dial_tcp(&Metadata::default()).await.is_err());
    assert!(!w.daniel.alive());
}

/// A chained outbound its group's dials take down between health checks:
/// no health check failed, so the logbook records it then, with the member
/// of the front group the dials went through, and the next passing health
/// check ends it.
#[tokio::test]
async fn a_chained_outbound_its_dials_take_down_is_in_the_logbook() {
    use super::fallback::FallbackGroup;
    use super::test_support::{registry_of, ChainedProxy, StreamProxy, TestLogbook};
    let book = TestLogbook::install();
    let refusing = MockProxy::new_failing("SG-01", AdapterType::Vless, "connection refused");
    refusing.set_delay(10);
    let clean = StreamProxy::new("HK-01", "10.0.0.2:443");
    let clean_member: Arc<dyn Proxy> = Arc::clone(&clean) as _;
    clean_member.health().set_alive(false);
    let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
        "fast",
        vec![Arc::clone(&refusing) as Arc<dyn Proxy>, clean_member],
        0,
    ));
    let registry = registry_of(&[&fast]);
    let owner = "daniel-dials";
    let daniel: Arc<dyn Proxy> =
        ChainedProxy::new(owner, "snell.example.com:8443", "fast", &registry);
    daniel.health().record_delay(30);
    let wind: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("风之谷", vec![Arc::clone(&daniel)]));

    assert!(wind.dial_tcp(&Metadata::default()).await.is_err());
    assert!(!daniel.alive());
    let entries = book.entries(owner);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(
        (entries[0].kind.as_str(), entries[0].level),
        (logbook::kind::DIALER_PROXY_CHECK, Level::Error)
    );
    assert_eq!(
        entries[0].message,
        "'daniel-dials' is down: its dials from '风之谷' failed (connection refused) through \
         'SG-01' of 'fast'"
    );
    let fields = &entries[0].fields;
    assert_eq!(
        (
            &fields["group"],
            &fields["member"],
            &fields["by"],
            &fields["reason"]
        ),
        (
            &"fast".into(),
            &"SG-01".into(),
            &"风之谷".into(),
            &"connection refused".into()
        )
    );

    // HK-01 is back, and the health check reaches the server through it.
    clean.set_delay(20);
    let swept = crate::health::sweep_members(
        vec![(owner.to_owned(), Arc::clone(&daniel))],
        std::slice::from_ref(&fast),
        "http://probe.example/generate_204",
        None,
        None,
        Duration::from_secs(5),
        1,
        Duration::from_secs(600),
    )
    .await;
    assert!(swept[0].delay > 0, "{swept:?}");
    let checks: Vec<_> = book
        .entries(owner)
        .into_iter()
        .filter(|e| e.kind == logbook::kind::DIALER_PROXY_CHECK)
        .collect();
    assert_eq!(checks.len(), 2, "{checks:?}");
    assert_eq!(
        (checks[0].level, checks[0].message.as_str()),
        (Level::Info, "'daniel-dials' passes its health check again")
    );
}

/// An outbound whose front is a single proxy, or that has none, is not a
/// chain the logbook follows: its group takes it down without an entry.
#[tokio::test]
async fn an_outbound_its_dials_take_down_without_a_front_group_is_not_recorded() {
    use super::fallback::FallbackGroup;
    use super::test_support::{registry_of, ChainedProxy, TestLogbook};
    let book = TestLogbook::install();
    let front: Arc<dyn Proxy> =
        MockProxy::new_failing("single-front", AdapterType::Vless, "connection refused");
    let registry = registry_of(&[&front]);
    let chained: Arc<dyn Proxy> = ChainedProxy::new(
        "over-single-front",
        "snell.example.com:8443",
        "single-front",
        &registry,
    );
    chained.health().record_delay(30);
    let unchained: Arc<dyn Proxy> =
        MockProxy::new_failing("unchained-dials", AdapterType::Vless, "connection refused");
    unchained.health().record_delay(30);

    for member in [chained, unchained] {
        let group: Arc<dyn Proxy> =
            Arc::new(FallbackGroup::new("风之谷", vec![Arc::clone(&member)]));
        assert!(group.dial_tcp(&Metadata::default()).await.is_err());
        assert!(!member.alive(), "{}", member.name());
        assert!(book.entries(member.name()).is_empty(), "{}", member.name());
    }
}

/// A url-test front keeps a target's chains on their carrier while faster
/// members stay within `tolerance`, and moves them once the carrier is
/// blocked or dead, which the logbook records under the chained outbound.
#[tokio::test]
async fn a_url_test_front_keeps_chains_on_their_carrier() {
    use super::test_support::{registry_of, StreamProxy, TestLogbook};
    use crate::dialer::{DialerTarget, NamedProxyDialer, TcpDialer as _};
    let book = TestLogbook::install();
    let first = StreamProxy::new("SG-01", "10.0.0.1:443");
    first.set_delay(40);
    let second = StreamProxy::new("HK-01", "10.0.0.2:443");
    second.set_delay(60);
    let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
        "fast",
        vec![
            Arc::clone(&first) as Arc<dyn Proxy>,
            Arc::clone(&second) as Arc<dyn Proxy>,
        ],
        50,
    ));
    let registry = registry_of(&[&fast]);
    let owner = "carrier-daniel";
    let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry)).owned_by(owner);
    let chain = || async {
        let mut stream = dialer.dial("snell.example.com", 8443, false).await.unwrap();
        stream.write_all(b"chained header").await.unwrap();
        let mut buf = [0u8; 128];
        stream.read(&mut buf).await.unwrap_or(0)
    };

    assert_eq!(chain().await, REPLY.len());
    let health = fast.chain_health().unwrap();
    assert_eq!(health.carrier(&target()).as_deref(), Some("SG-01"));

    // HK-01 is now faster, but still within tolerance (5 + 50 >= 40): stay on SG-01.
    second.set_delay(5);
    assert_eq!(chain().await, REPLY.len());
    assert_eq!((first.dials(), second.dials()), (2, 0));

    let hold = ChainVerdict::Probe {
        hold: Duration::from_secs(600),
    };
    health.record_failed(&target(), "SG-01", hold, "timed out");
    assert_eq!(chain().await, REPLY.len());
    assert_eq!((first.dials(), second.dials()), (2, 1));
    assert_eq!(health.carrier(&target()).as_deref(), Some("HK-01"));
    let entries = book.entries(owner);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(
        entries[0].message,
        "'carrier-daniel' now dials through 'HK-01' of 'fast' (was 'SG-01': timed out)"
    );

    // A dead carrier gives way too.
    health.record_reached(&target(), "SG-01");
    meow_common::ProxyAdapter::health(&*first).set_alive(false);
    assert_eq!(chain().await, REPLY.len());
    assert_eq!((first.dials(), second.dials()), (2, 2));
}

/// A degraded or slower carrier yields once an unblocked member beats it by
/// more than `tolerance` (exact boundary stays; 1 ms past boundary switches)
/// and updates the carrier + logbook cleanly.
#[tokio::test]
async fn a_url_test_front_switches_carrier_when_faster_member_exceeds_tolerance() {
    use super::test_support::{registry_of, StreamProxy, TestLogbook};
    use crate::dialer::{DialerTarget, NamedProxyDialer, TcpDialer as _};
    let book = TestLogbook::install();
    let jp = StreamProxy::new("JP-02", "10.0.0.1:443");
    jp.set_delay(737);
    let us = StreamProxy::new("US-02", "10.0.0.2:443");
    us.set_delay(750);
    let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
        "fast",
        vec![
            Arc::clone(&jp) as Arc<dyn Proxy>,
            Arc::clone(&us) as Arc<dyn Proxy>,
        ],
        80,
    ));
    let registry = registry_of(&[&fast]);
    let owner = "carrier-los";
    let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry)).owned_by(owner);
    let chain = || async {
        let mut stream = dialer.dial("snell.example.com", 8443, false).await.unwrap();
        stream.write_all(b"chained header").await.unwrap();
        let mut buf = [0u8; 128];
        stream.read(&mut buf).await.unwrap_or(0)
    };

    assert_eq!(chain().await, REPLY.len());
    let health = fast.chain_health().unwrap();
    assert_eq!(health.carrier(&target()).as_deref(), Some("JP-02"));

    // Exact boundary (657 + 80 == 737) stays on JP-02.
    us.set_delay(657);
    assert_eq!(chain().await, REPLY.len());
    assert_eq!((jp.dials(), us.dials()), (2, 0));

    // US-02 improves well past tolerance (335 + 80 < 737): switch immediately.
    us.set_delay(335);
    assert_eq!(chain().await, REPLY.len());
    assert_eq!((jp.dials(), us.dials()), (2, 1));
    assert_eq!(health.carrier(&target()).as_deref(), Some("US-02"));
    let entries = book.entries(owner);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(
        entries[0].message,
        "'carrier-los' now dials through 'US-02' of 'fast' (was 'JP-02')"
    );
}

/// Even when the group's overall pick is blocked for the target, a slow
/// carrier yields to a faster alive unblocked member beyond `tolerance`, and
/// the new carrier still gets tolerance hysteresis against minor jitter.
#[tokio::test]
async fn a_url_test_front_switches_slow_carrier_even_when_group_pick_is_blocked() {
    use super::test_support::{registry_of, StreamProxy};
    use crate::dialer::{DialerTarget, NamedProxyDialer, TcpDialer as _};
    let hk = StreamProxy::auditing("HK-01", "10.0.0.1:443", 8443);
    hk.set_delay(50);
    let jp = StreamProxy::new("JP-02", "10.0.0.2:443");
    jp.set_delay(737);
    let us1 = StreamProxy::new("US-01", "10.0.0.3:443");
    us1.set_delay(300);
    let us2 = StreamProxy::new("US-02", "10.0.0.4:443");
    us2.set_delay(335);
    let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
        "fast",
        vec![
            Arc::clone(&hk) as Arc<dyn Proxy>,
            Arc::clone(&jp) as Arc<dyn Proxy>,
            Arc::clone(&us1) as Arc<dyn Proxy>,
            Arc::clone(&us2) as Arc<dyn Proxy>,
        ],
        80,
    ));
    let health = fast.chain_health().unwrap();
    health.record_failed(
        &target(),
        "HK-01",
        ChainVerdict::Probe {
            hold: Duration::from_secs(600),
        },
        CLOSED_BEFORE_REPLY,
    );
    health.record_reached(&target(), "JP-02");

    let registry = registry_of(&[&fast]);
    let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry)).owned_by("los");
    let chain = || async {
        let mut stream = dialer.dial("snell.example.com", 8443, false).await.unwrap();
        stream.write_all(b"chained header").await.unwrap();
        let mut buf = [0u8; 128];
        stream.read(&mut buf).await.unwrap_or(0)
    };

    // HK-01 is the group's pick (50ms) but blocked; US-01 (300ms) beats JP-02 (737ms).
    assert_eq!(chain().await, REPLY.len());
    assert_eq!(health.carrier(&target()).as_deref(), Some("US-01"));
    assert_eq!(
        (hk.dials(), jp.dials(), us1.dials(), us2.dials()),
        (0, 0, 1, 0)
    );

    // US-02 improves to 260ms, still within 80ms of US-01 (300ms): stay on US-01.
    us2.set_delay(260);
    assert_eq!(chain().await, REPLY.len());
    assert_eq!((us1.dials(), us2.dials()), (2, 0));
}

/// A carrier recorded before probes finish (`last_delay() == 0`) stays pinned
/// while all members are unprobed, and immediately yields once a probed
/// unblocked member appears.
#[tokio::test]
async fn a_url_test_front_replaces_unprobed_carrier_once_delays_arrive() {
    use super::test_support::{registry_of, StreamProxy};
    use crate::dialer::{DialerTarget, NamedProxyDialer, TcpDialer as _};
    let jp = StreamProxy::new("JP-02", "10.0.0.1:443");
    let us = StreamProxy::new("US-02", "10.0.0.2:443");
    let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
        "fast",
        vec![
            Arc::clone(&jp) as Arc<dyn Proxy>,
            Arc::clone(&us) as Arc<dyn Proxy>,
        ],
        80,
    ));
    let registry = registry_of(&[&fast]);
    let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry)).owned_by("los");
    let chain = || async {
        let mut stream = dialer.dial("snell.example.com", 8443, false).await.unwrap();
        stream.write_all(b"chained header").await.unwrap();
        let mut buf = [0u8; 128];
        stream.read(&mut buf).await.unwrap_or(0)
    };

    // Startup before any probe completes: JP-02 becomes carrier and stays while all are 0ms.
    assert_eq!(chain().await, REPLY.len());
    assert_eq!(chain().await, REPLY.len());
    assert_eq!((jp.dials(), us.dials()), (2, 0));

    // US-02 gets probed (JP-02 still 0ms): US-02 immediately takes over.
    us.set_delay(335);
    assert_eq!(chain().await, REPLY.len());
    assert_eq!((jp.dials(), us.dials()), (2, 1));
    assert_eq!(
        fast.chain_health().unwrap().carrier(&target()).as_deref(),
        Some("US-02")
    );
}

/// When `pick` stays within `tolerance` of an older `carrier` (335 vs 400 with
/// tolerance 80) and another unblocked member `US-01` (310) stays within
/// `tolerance` of `pick` yet beats `carrier` beyond `tolerance` (310 + 80 < 400),
/// the front hop moves to `US-01` instead of staying stuck on `carrier`.
#[tokio::test]
async fn a_url_test_front_switches_carrier_across_transitive_tolerance_gap() {
    use super::test_support::{registry_of, StreamProxy};
    use crate::dialer::{DialerTarget, NamedProxyDialer, TcpDialer as _};
    let us2 = StreamProxy::new("US-02", "10.0.0.1:443");
    us2.set_delay(335);
    let jp = StreamProxy::new("JP-02", "10.0.0.2:443");
    jp.set_delay(400);
    let us1 = StreamProxy::new("US-01", "10.0.0.3:443");
    us1.set_delay(310);
    let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
        "fast",
        vec![
            Arc::clone(&us2) as Arc<dyn Proxy>,
            Arc::clone(&jp) as Arc<dyn Proxy>,
            Arc::clone(&us1) as Arc<dyn Proxy>,
        ],
        80,
    ));
    // Establish US-02 as `fastest` first (before US-01 improves to 310ms),
    // and JP-02 as the per-target carrier.
    us1.set_delay(350);
    assert_eq!(
        fast.unwrap_proxy(&Metadata::default(), false)
            .unwrap()
            .name(),
        "US-02"
    );
    us1.set_delay(310);
    fast.chain_health()
        .unwrap()
        .record_reached(&target(), "JP-02");

    let registry = registry_of(&[&fast]);
    let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry)).owned_by("los");
    let mut stream = dialer.dial("snell.example.com", 8443, false).await.unwrap();
    stream.write_all(b"chained header").await.unwrap();
    let mut buf = [0u8; 128];
    assert_eq!(stream.read(&mut buf).await.unwrap(), REPLY.len());
    assert_eq!(
        fast.chain_health().unwrap().carrier(&target()).as_deref(),
        Some("US-01")
    );
    assert_eq!((us2.dials(), jp.dials(), us1.dials()), (0, 0, 1));
}

/// Trying a faster unblocked challenger that turns out to audit the server's
/// port excuses the chained outbound (`verdict.carrier == false`), blocks the
/// audited challenger after `PASSIVE_STRIKES`, and falls back to the carrier.
#[tokio::test]
async fn a_faster_audited_challenger_does_not_take_down_the_chained_outbound() {
    use super::fallback::FallbackGroup;
    use super::test_support::{registry_of, ChainedProxy, StreamProxy};
    use meow_common::chain_health::PASSIVE_STRIKES;

    let jp = StreamProxy::new("JP-02", "10.0.0.1:443");
    jp.set_delay(737);
    let audited = StreamProxy::auditing("HK-audit", "10.0.0.2:443", 8443);
    audited.set_delay(50);
    let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
        "fast",
        vec![
            Arc::clone(&jp) as Arc<dyn Proxy>,
            Arc::clone(&audited) as Arc<dyn Proxy>,
        ],
        80,
    ));
    fast.chain_health()
        .unwrap()
        .record_reached(&target(), "JP-02");

    let registry = registry_of(&[&fast]);
    let daniel: Arc<dyn Proxy> =
        ChainedProxy::handshaking("daniel", "snell.example.com:8443", "fast", &registry);
    daniel.health().record_delay(30);
    let wind: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("风之谷", vec![Arc::clone(&daniel)]));

    for _ in 0..PASSIVE_STRIKES {
        assert!(wind.dial_tcp(&Metadata::default()).await.is_err());
    }
    assert!(
        daniel.alive(),
        "failures through an unproven faster challenger must not mark the outbound dead"
    );
    assert!(fast
        .chain_health()
        .unwrap()
        .is_blocked(&target(), "HK-audit"));

    // Next dial returns cleanly to JP-02.
    assert!(wind.dial_tcp(&Metadata::default()).await.is_ok());
    assert_eq!(jp.dials(), 1);
    assert_eq!(audited.dials(), usize::from(PASSIVE_STRIKES));
}

/// A burst of dials through a front member that closes the server's port
/// before any reply, a member that never carried a chain there: each fails
/// for the member, so `风之谷` keeps `daniel`, and the next dial goes
/// through the next member. The member is blocked while the rest of the
/// burst is in flight, which makes none of them a last resort: `fast` took
/// it unblocked.
#[tokio::test]
async fn a_burst_through_an_unproven_front_member_keeps_the_outbound() {
    use super::test_support::StreamProxy;
    use meow_common::chain_health::PASSIVE_STRIKES;
    let audited = StreamProxy::auditing("SG-01", "10.0.0.1:443", 8443);
    audited.set_delay(10);
    let clean = StreamProxy::new("HK-01", "10.0.0.2:443");
    clean.set_delay(20);
    let w = wind_over(vec![
        Arc::clone(&audited) as Arc<dyn Proxy>,
        Arc::clone(&clean) as Arc<dyn Proxy>,
    ]);

    // Enough that the failures after the block would take `daniel` down.
    let size = usize::from(PASSIVE_STRIKES) + DIAL_FAILURE_THRESHOLD as usize;
    let metadata = Metadata::default();
    let burst = (0..size).map(|_| w.wind.dial_tcp(&metadata));
    let failed = futures::future::join_all(burst)
        .await
        .iter()
        .filter(|r| r.is_err())
        .count();
    assert_eq!((failed, audited.dials()), (size, size));
    assert!(w.daniel.alive());
    assert!(w.wind.dial_tcp(&metadata).await.is_ok());
    assert_eq!(clean.dials(), 1);
}

/// The same burst through the member that carried the chains before counts
/// against `daniel`: a carrier failing is the likelier sign of a server
/// that is down.
#[tokio::test]
async fn a_burst_through_the_carrier_counts_against_the_outbound() {
    use super::test_support::StreamProxy;
    let audited = StreamProxy::auditing("SG-01", "10.0.0.1:443", 8443);
    audited.set_delay(10);
    let w = wind_over(vec![Arc::clone(&audited) as Arc<dyn Proxy>]);
    w.fast
        .chain_health()
        .unwrap()
        .record_reached(&target(), "SG-01");

    let metadata = Metadata::default();
    let burst = (0..6).map(|_| w.wind.dial_tcp(&metadata));
    futures::future::join_all(burst).await;
    assert!(!w.daniel.alive());
}

/// While the failing member is the front group's last live one, the chained
/// outbound has no other way out: each failure counts against it, and the
/// two go down together.
#[tokio::test]
async fn a_failing_last_live_front_member_counts_against_the_outbound() {
    let failing = MockProxy::new_failing("SG-01", AdapterType::Vless, "handshake timed out");
    failing.set_delay(10);
    let dead = MockProxy::new("HK-01");
    dead.set_alive(false);
    let w = wind_over(vec![
        Arc::clone(&failing) as Arc<dyn Proxy>,
        dead as Arc<dyn Proxy>,
    ]);
    let metadata = Metadata::default();
    for _ in 0..DIAL_FAILURE_THRESHOLD {
        assert!(w.wind.dial_tcp(&metadata).await.is_err());
    }
    assert!(!failing.alive());
    assert!(!w.daniel.alive());
}

/// `风之谷`'s dial under the deadline the tunnel sets.
async fn dial_in_time(w: &Wind) -> meow_common::Result<Box<dyn ProxyConn>> {
    meow_common::with_dial_timeout(w.wind.name(), w.wind.dial_tcp(&Metadata::default())).await
}

fn timed_out(result: &meow_common::Result<Box<dyn ProxyConn>>) -> bool {
    matches!(result, Err(MeowError::Io(e)) if e.kind() == io::ErrorKind::TimedOut)
}

/// A burst of dials that expire at a front member whose dials hang: the
/// member's own dial times out first, inside `fast`, which counts it; and
/// `风之谷` keeps `daniel`, whose next dial goes through the next member.
#[tokio::test(start_paused = true)]
async fn front_dials_that_hang_past_the_deadline_keep_the_outbound() {
    use super::test_support::StreamProxy;
    let hanging = StreamProxy::hanging("SG-01", "10.0.0.1:443");
    hanging.set_delay(10);
    let clean = StreamProxy::new("HK-01", "10.0.0.2:443");
    clean.set_delay(20);
    let w = wind_over(vec![
        Arc::clone(&hanging) as Arc<dyn Proxy>,
        Arc::clone(&clean) as Arc<dyn Proxy>,
    ]);

    let burst = (0..DIAL_FAILURE_THRESHOLD).map(|_| dial_in_time(&w));
    let results = futures::future::join_all(burst).await;
    assert!(results.iter().all(timed_out));
    assert!(!hanging.alive(), "fast counts the hung dials");
    assert!(
        w.daniel.alive(),
        "风之谷 does not count them against daniel"
    );
    assert!(dial_in_time(&w).await.is_ok());
    assert_eq!(clean.dials(), 1);
}

/// A burst through a front member that black-holes the server's port: the
/// chained handshake waits until the deadline drops it, which fails for the
/// member like EOF before a reply. `风之谷` keeps `daniel`, and `fast`, with
/// the member blocked for the server, routes the next dial around it.
#[tokio::test(start_paused = true)]
async fn a_front_member_that_black_holes_the_server_keeps_the_outbound() {
    use super::test_support::StreamProxy;
    let silent = StreamProxy::black_holing("SG-01", "10.0.0.1:443", 8443);
    silent.set_delay(10);
    let clean = StreamProxy::new("HK-01", "10.0.0.2:443");
    clean.set_delay(20);
    let w = wind_over(vec![
        Arc::clone(&silent) as Arc<dyn Proxy>,
        Arc::clone(&clean) as Arc<dyn Proxy>,
    ]);

    let burst = (0..DIAL_FAILURE_THRESHOLD).map(|_| dial_in_time(&w));
    let results = futures::future::join_all(burst).await;
    assert!(results.iter().all(timed_out));
    assert!(w.daniel.alive());
    let health = w.fast.chain_health().unwrap();
    assert!(health.is_blocked(&target(), "SG-01"));
    assert!(dial_in_time(&w).await.is_ok());
    assert_eq!(clean.dials(), 1);
}

/// The same black hole in the member that carried the chains counts
/// against `daniel`, as a carrier's EOF does.
#[tokio::test(start_paused = true)]
async fn a_carrier_that_black_holes_the_server_counts_against_the_outbound() {
    use super::test_support::StreamProxy;
    let silent = StreamProxy::black_holing("SG-01", "10.0.0.1:443", 8443);
    silent.set_delay(10);
    let w = wind_over(vec![Arc::clone(&silent) as Arc<dyn Proxy>]);
    w.fast
        .chain_health()
        .unwrap()
        .record_reached(&target(), "SG-01");

    let burst = (0..DIAL_FAILURE_THRESHOLD).map(|_| dial_in_time(&w));
    futures::future::join_all(burst).await;
    assert!(!w.daniel.alive());
}

/// `风之谷`'s dials until it gives up on `daniel`, each one failing, at most
/// `limit`.
async fn dials_until_daniel_is_down(w: &Wind, limit: usize) -> usize {
    let mut dials = 0;
    while w.daniel.alive() {
        assert!(
            dials < limit,
            "daniel is still up after {dials} failed dials"
        );
        assert!(w.wind.dial_tcp(&Metadata::default()).await.is_err());
        dials += 1;
    }
    dials
}

/// `daniel`'s server is down and closes every chain, through any member of
/// `fast`. The first members to fail it take the blame, each blocked after
/// two strikes; the next one makes the server the likelier fault, so its
/// failures count against `daniel` and block no member, and `风之谷` gives
/// up on `daniel` however many members `fast` has.
#[tokio::test]
async fn a_server_that_closes_every_chain_takes_the_outbound_down() {
    use super::test_support::StreamProxy;
    use meow_common::chain_health::{BLAMED_MEMBERS, PASSIVE_STRIKES};
    let members: Vec<Arc<StreamProxy>> = (0..8u16)
        .map(|i| {
            let member =
                StreamProxy::auditing(&format!("M{i}"), &format!("10.0.0.{}:443", i + 1), 8443);
            member.set_delay(10 + i);
            member
        })
        .collect();
    let w = wind_over(
        members
            .iter()
            .map(|m| Arc::clone(m) as Arc<dyn Proxy>)
            .collect(),
    );

    let dials = dials_until_daniel_is_down(&w, 32).await;
    assert_eq!(
        dials,
        BLAMED_MEMBERS * usize::from(PASSIVE_STRIKES) + DIAL_FAILURE_THRESHOLD as usize
    );
    let health = w.fast.chain_health().unwrap();
    let blocked: Vec<String> = (0..members.len())
        .map(|i| format!("M{i}"))
        .filter(|name| health.is_blocked(&target(), name))
        .collect();
    assert_eq!(blocked, ["M0", "M1", "M2"]);
    let front_dials = || members.iter().map(|m| m.dials()).sum::<usize>();
    let before = front_dials();
    let _ = w.wind.dial_tcp(&Metadata::default()).await;
    assert_eq!(front_dials(), before, "风之谷 dials daniel-eu now");
}

/// The same server refusing every chain, through front members that report
/// it in the dial, as hysteria2 does: `fast` marks each member dead, and
/// once the server is the likelier fault, the refusal takes `daniel` down at
/// once, rather than after every member of `fast` is gone.
#[tokio::test]
async fn a_server_that_refuses_every_chain_takes_the_outbound_down() {
    use meow_common::chain_health::BLAMED_MEMBERS;
    let members: Vec<Arc<MockProxy>> = (0..8u16)
        .map(|i| {
            let member = MockProxy::new_failing(
                &format!("M{i}"),
                AdapterType::Hysteria2,
                "remote TCP error: connection refused",
            );
            member.set_delay(10 + i);
            member
        })
        .collect();
    let w = wind_over(
        members
            .iter()
            .map(|m| Arc::clone(m) as Arc<dyn Proxy>)
            .collect(),
    );

    let dials = dials_until_daniel_is_down(&w, 16).await;
    assert_eq!(dials, BLAMED_MEMBERS + 1);
    let alive = members.iter().filter(|m| m.alive()).count();
    assert_eq!(alive, members.len() - dials);
}

/// Block `names` for [`target`] in `fast`'s chain health, as an earlier
/// outage of the server would have.
fn blocked_before(w: &Wind, names: &[&str]) {
    let health = w.fast.chain_health().unwrap();
    for name in names {
        for _ in 0..meow_common::chain_health::PASSIVE_STRIKES {
            health.record_failed(&target(), name, ChainVerdict::Passive, CLOSED_BEFORE_REPLY);
        }
        assert!(health.is_blocked(&target(), name));
    }
}

/// The server closing every chain again while a member is still blocked
/// from its last outage: once the other members are blocked too, `fast`
/// dials its own pick with nowhere else to go, and those failures count
/// against `daniel`, although no 4th member failed it in a row.
#[tokio::test]
async fn a_server_that_closes_every_chain_takes_the_outbound_down_with_members_left_blocked() {
    use super::test_support::StreamProxy;
    use meow_common::chain_health::{BLAMED_MEMBERS, PASSIVE_STRIKES};
    let members: Vec<Arc<StreamProxy>> = (0..=BLAMED_MEMBERS as u16)
        .map(|i| {
            let member =
                StreamProxy::auditing(&format!("M{i}"), &format!("10.0.0.{}:443", i + 1), 8443);
            member.set_delay(10 + i);
            member
        })
        .collect();
    let w = wind_over(
        members
            .iter()
            .map(|m| Arc::clone(m) as Arc<dyn Proxy>)
            .collect(),
    );
    blocked_before(&w, &[&format!("M{BLAMED_MEMBERS}")]);

    let dials = dials_until_daniel_is_down(&w, 32).await;
    assert_eq!(
        dials,
        BLAMED_MEMBERS * usize::from(PASSIVE_STRIKES) + DIAL_FAILURE_THRESHOLD as usize
    );
    assert_eq!(
        members[BLAMED_MEMBERS].dials(),
        0,
        "the member blocked before is not dialled"
    );
}

/// Every member of `fast` blocked for the server, and the server's chains
/// failing in the dial: the member `fast` takes anyway is its last resort,
/// so the failures count against `daniel` at once rather than after
/// `fast` marks members dead one by one.
#[tokio::test]
async fn a_failed_dial_through_a_last_resort_member_counts_against_the_outbound() {
    let members: Vec<Arc<MockProxy>> = (0..4u16)
        .map(|i| {
            let member = MockProxy::new_failing(&format!("M{i}"), AdapterType::Vless, "early eof");
            member.set_delay(10 + i);
            member
        })
        .collect();
    let w = wind_over(
        members
            .iter()
            .map(|m| Arc::clone(m) as Arc<dyn Proxy>)
            .collect(),
    );
    blocked_before(&w, &["M0", "M1", "M2", "M3"]);

    let dials = dials_until_daniel_is_down(&w, 12).await;
    assert_eq!(dials, DIAL_FAILURE_THRESHOLD as usize);
}

/// Regression (Bug #4.1): a synchronous front proxy (HTTP / SOCKS5) that
/// rejects the chained server during `dial_tcp` with a non-"refused" error
/// (e.g. HTTP 403 / SOCKS5 ruleset denied) must accumulate passive strikes
/// against that `(target, member)` in `ChainHealth` and skip it on later
/// dials without globally dead-marking the healthy front member.
#[tokio::test]
async fn synchronous_front_non_refused_dial_failures_block_member_for_target() {
    use super::test_support::StreamProxy;
    let audited = MockProxy::new_failing("SG-01", AdapterType::Http, "http proxy: CONNECT 403");
    audited.set_delay(10);
    let clean = StreamProxy::new("HK-01", "10.0.0.2:443");
    clean.set_delay(20);
    let w = wind_over(vec![
        Arc::clone(&audited) as Arc<dyn Proxy>,
        Arc::clone(&clean) as Arc<dyn Proxy>,
    ]);

    let metadata = Metadata::default();
    for _ in 0..meow_common::chain_health::PASSIVE_STRIKES {
        assert!(w.wind.dial_tcp(&metadata).await.is_err());
    }
    assert!(
        w.fast
            .chain_health()
            .unwrap()
            .is_blocked(&target(), "SG-01"),
        "non-refused dial_tcp errors must block the member for that target"
    );
    assert!(
        audited.alive(),
        "two target-specific dial failures must not globally dead-mark the member"
    );
    assert!(w.daniel.alive(), "风之谷 must keep daniel alive");
    assert!(
        w.wind.dial_tcp(&metadata).await.is_ok(),
        "next dial must route around SG-01 to HK-01"
    );
    assert_eq!(clean.dials(), 1);
}

/// Regression (Bug #4.2): once a member is the established carrier for a
/// target, an active `dial_tcp` failure (e.g. target server went down and
/// returned `connection refused`) must count against the chained outbound
/// rather than excusing it via `front_hop_failed()`.
#[tokio::test]
async fn active_dial_failure_on_established_carrier_counts_against_outbound() {
    use super::test_support::StreamProxy;
    let carrier = MockProxy::new_failing("SG-01", AdapterType::Hysteria2, "connection refused");
    carrier.set_delay(10);
    let spare = StreamProxy::new("HK-01", "10.0.0.2:443");
    spare.set_delay(20);
    let w = wind_over(vec![
        Arc::clone(&carrier) as Arc<dyn Proxy>,
        Arc::clone(&spare) as Arc<dyn Proxy>,
    ]);
    w.fast
        .chain_health()
        .unwrap()
        .record_reached(&target(), "SG-01");

    assert!(w.wind.dial_tcp(&Metadata::default()).await.is_err());
    assert!(
        !w.daniel.alive(),
        "carrier active dial refusal must count against the chained outbound"
    );
}

/// Regression (Bug #4.3): when `dialer-proxy` points to a manual `SelectorGroup`
/// whose selected member is an automatic group (`UrlTestGroup`), an active
/// front-member refusal must still excuse the chained outbound.
#[tokio::test]
async fn selector_wrapping_auto_group_excuses_active_front_refusal() {
    use super::fallback::FallbackGroup;
    use super::selector::SelectorGroup;
    use super::test_support::{registry_of, ChainedProxy, StreamProxy};

    let refusing = MockProxy::new_failing("SG-01", AdapterType::Vless, "connection refused");
    refusing.set_delay(10);
    let clean = StreamProxy::new("HK-01", "10.0.0.2:443");
    clean.set_delay(20);
    let auto: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
        "auto-front",
        vec![Arc::clone(&refusing) as _, Arc::clone(&clean) as _],
        0,
    ));
    let selector: Arc<dyn Proxy> =
        Arc::new(SelectorGroup::new("front-sel", vec![Arc::clone(&auto)]));
    let registry = registry_of(&[&selector, &auto]);
    let daniel: Arc<dyn Proxy> =
        ChainedProxy::handshaking("daniel", "snell.example.com:8443", "front-sel", &registry);
    daniel.health().record_delay(30);
    let wind: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("风之谷", vec![Arc::clone(&daniel)]));

    assert!(wind.dial_tcp(&Metadata::default()).await.is_err());
    assert!(!refusing.alive(), "auto-front marked refusing member dead");
    assert!(
        daniel.alive(),
        "Selector -> AutoGroup active refusal must still excuse daniel"
    );
    assert!(wind.dial_tcp(&Metadata::default()).await.is_ok());
    assert_eq!(clean.dials(), 1);
}

/// Regression (Bug #4.4): UDP front-hop failures through an automatic group
/// must scope `FRONT_HOP` so `blame_front_hop` converges to `Blame::Target`
/// after `BLAMED_MEMBERS` instead of excusing a dead chained UDP outbound
/// forever.
#[tokio::test]
async fn udp_front_hop_failures_converge_to_target_blame() {
    use super::fallback::FallbackGroup;
    use super::test_support::registry_of;
    use crate::dialer::{DialerTarget, NamedProxyDialer, TcpDialer, UdpTarget};
    use meow_common::chain_health::BLAMED_MEMBERS;

    struct UdpChainedLeaf {
        dialer: NamedProxyDialer,
        health: meow_common::ProxyHealth,
    }
    #[async_trait::async_trait]
    impl ProxyAdapter for UdpChainedLeaf {
        fn name(&self) -> &str {
            "hy2-chained"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Hysteria2
        }
        fn addr(&self) -> &str {
            "hy2.example.com:443"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _m: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
            self.dialer
                .dial_udp_conn(UdpTarget::named("hy2.example.com", 443), false)
                .await
                .map_err(MeowError::Io)?;
            unreachable!()
        }
        async fn dial_udp(
            &self,
            _m: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            unreachable!()
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }
    impl Proxy for UdpChainedLeaf {
        fn alive(&self) -> bool {
            self.health.alive()
        }
        fn alive_for_url(&self, _: &str) -> bool {
            self.health.alive()
        }
        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }
        fn last_delay_for_url(&self, _: &str) -> u16 {
            self.health.last_delay()
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            self.health.delay_history()
        }
    }

    let members: Vec<Arc<dyn Proxy>> = (0..8u16)
        .map(|i| {
            let m =
                MockProxy::new_failing(&format!("U{i}"), AdapterType::Socks5, "connection refused");
            m.set_delay(10 + i);
            m as Arc<dyn Proxy>
        })
        .collect();
    let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new("fast-udp", members, 0));
    let registry = registry_of(&[&fast]);
    let leaf: Arc<dyn Proxy> = Arc::new(UdpChainedLeaf {
        dialer: NamedProxyDialer::new(DialerTarget::new("fast-udp", &registry)),
        health: meow_common::ProxyHealth::new(),
    });
    let outer: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("outer", vec![Arc::clone(&leaf)]));

    let mut dials = 0;
    while leaf.alive() && dials < 10 {
        dials += 1;
        let _ = outer.dial_tcp(&Metadata::default()).await;
    }
    assert!(
        !leaf.alive(),
        "UDP front failures must converge to target blame"
    );
    assert_eq!(dials, BLAMED_MEMBERS + 1);
}

/// Regression (Bug #8): `FrontHopConn` must preserve `WriteBytes` and
/// `preferred_bulk_write_size` (so `CountedHopConn` keeps the zero-copy path)
/// and mark `wrote = true` on `poll_write_bytes` so a subsequent EOF before
/// any reply settles a passive strike.
#[tokio::test]
async fn front_hop_conn_preserves_write_bytes_and_judges_written_bytes() {
    use bytes::{BufMut, BytesMut};
    use meow_common::WriteBytes;

    struct WbEofConn {
        headroom: usize,
        bulk: usize,
        written: Vec<Vec<u8>>,
    }
    impl AsyncRead for WbEofConn {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for WbEofConn {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Ok(buf.len()).into()
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl WriteBytes for WbEofConn {
        fn want_write_headroom(&self) -> usize {
            self.headroom
        }
        fn poll_write_bytes(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &mut Option<BytesMut>,
        ) -> Poll<io::Result<()>> {
            if let Some(buf) = bytes.take() {
                let this = self.get_mut();
                this.written.push(buf[this.headroom..].to_vec());
            }
            Poll::Ready(Ok(()))
        }
    }
    impl ProxyConn for WbEofConn {
        fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
            Some(self)
        }
        fn preferred_bulk_write_size(&self) -> Option<usize> {
            Some(self.bulk)
        }
    }

    let health = Arc::new(ChainHealth::new());
    let member: Arc<dyn Proxy> = MockProxy::new("SG-01");
    for _ in 0..meow_common::chain_health::PASSIVE_STRIKES {
        let inner = Box::new(WbEofConn {
            headroom: 4,
            bulk: 32_768,
            written: Vec::new(),
        });
        let mut watched = watch_front_hop(inner, "fast", &health, target(), &member);
        assert_eq!(watched.preferred_bulk_write_size(), Some(32_768));
        {
            let wb = watched
                .write_bytes()
                .expect("FrontHopConn must preserve WriteBytes");
            assert_eq!(wb.want_write_headroom(), 4);
            let mut slot = BytesMut::with_capacity(4 + 6);
            slot.put_bytes(0, 4);
            slot.extend_from_slice(b"header");
            let mut pending = Some(slot);
            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(
                Pin::new(&mut *wb).poll_write_bytes(&mut cx, &mut pending),
                Poll::Ready(Ok(()))
            ));
            assert!(pending.is_none());
        }
        let mut buf = [0u8; 8];
        assert_eq!(watched.read(&mut buf).await.unwrap(), 0);
    }
    assert!(
        health.is_blocked(&target(), "SG-01"),
        "WriteBytes followed by EOF before reply must settle passive strikes"
    );

    // Also cover an inner `WriteBytes` that consumes `bytes` into an internal
    // buffer and returns `Poll::Pending`: a subsequent EOF must still settle.
    struct PendingConsumeConn;
    impl AsyncRead for PendingConsumeConn {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for PendingConsumeConn {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Ok(buf.len()).into()
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl WriteBytes for PendingConsumeConn {
        fn poll_write_bytes(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &mut Option<BytesMut>,
        ) -> Poll<io::Result<()>> {
            let _ = bytes.take();
            Poll::Pending
        }
    }
    impl ProxyConn for PendingConsumeConn {
        fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
            Some(self)
        }
    }

    let health2 = Arc::new(ChainHealth::new());
    let member2: Arc<dyn Proxy> = MockProxy::new("JP-01");
    for _ in 0..meow_common::chain_health::PASSIVE_STRIKES {
        let mut watched = watch_front_hop(
            Box::new(PendingConsumeConn),
            "fast",
            &health2,
            target(),
            &member2,
        );
        {
            let wb = watched.write_bytes().unwrap();
            let mut pending = Some(BytesMut::from(&b"hello"[..]));
            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(
                Pin::new(&mut *wb).poll_write_bytes(&mut cx, &mut pending),
                Poll::Pending
            ));
            assert!(pending.is_none());
        }
        let mut buf = [0u8; 8];
        assert_eq!(watched.read(&mut buf).await.unwrap(), 0);
    }
    assert!(
        health2.is_blocked(&target(), "JP-01"),
        "WriteBytes consuming bytes before Poll::Pending must still mark wrote = true"
    );
}
