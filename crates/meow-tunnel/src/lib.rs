//! Core routing engine for the meow-rs proxy kernel.
//!
//! TCP/UDP relay, rule-matching dispatch, and connection statistics.
//! [`Tunnel`] is the shared engine listeners hand connections to.

mod app_lookup;
pub mod health_check;
pub mod match_engine;
pub mod nftset;
pub mod relay;
pub mod rule_ir;
pub mod rule_stats;
pub mod rules_dialer;
mod sniff;
pub mod statistics;
pub mod tcp;
pub mod tunnel;
pub mod udp;

/// Scoped WARN capture — `with_default` is thread-local, so parallel tests
/// in this binary don't see each other's lines; see
/// [`install_capture_fallback`] for the process-wide part.
#[cfg(test)]
pub(crate) fn capture_warns<R>(f: impl FnOnce() -> R) -> (R, String) {
    install_capture_fallback();
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = Sink;
        fn make_writer(&'a self) -> Sink {
            self.clone()
        }
    }
    let sink = Sink(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    let captured = sink.0.lock().unwrap();
    (out, String::from_utf8_lossy(&captured).into_owned())
}

/// Called by every test that captures log lines with a scoped subscriber.
///
/// `with_default` scopes the subscriber to one thread, but callsite interest
/// and the max-level hint are process-wide. A callsite another test thread
/// hits first, with no subscriber of its own, can cache `never` while a
/// capture registers, and the capture's lines are then dropped before they
/// reach its sink. A global subscriber that answers `sometimes` for every
/// callsite and sets no level hint keeps every event checked per thread.
#[cfg(test)]
pub(crate) fn install_capture_fallback() {
    use tracing::span::{Attributes, Id, Record};
    use tracing::subscriber::Interest;
    use tracing::{Event, Metadata, Subscriber};

    struct Fallback;

    impl Subscriber for Fallback {
        fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
            Interest::sometimes()
        }
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            false
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, _: &Event<'_>) {}
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = tracing::subscriber::set_global_default(Fallback);
    });
}

pub use health_check::HealthCheckSupervisor;
pub use relay::{
    copy_bidirectional_buf, no_write_bytes_view, proxy_conn_tcp_view, proxy_conn_write_bytes_view,
    relay_owned_conn, relay_owned_tcp, relay_owned_tcp_conn, tcp_view, RelayOptions, TcpView,
    WriteBytesView, RELAY_BUF_SIZE,
};
pub use statistics::{ProxyTraffic, Statistics};
pub use tcp::{
    route_inbound_tcp, route_inbound_tcp_conn, route_inbound_tcp_owned, ConnectionGuard, DialVia,
};
pub use tunnel::{
    MatchedRule, OutboundFlush, PreHandleOutcome, PreHandleVerdict, ResolvedTarget, TrackedTcp,
    TunHandle, TunOwner, Tunnel, TunnelInner, UsingProxy,
};
pub use udp::UdpFlushWatch;
