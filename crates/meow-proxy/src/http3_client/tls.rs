//! The QUIC/TLS configuration for the HTTP/3 transport.
//!
//! quiche links the same vendored BoringSSL as `meow-transport` (via the
//! `boring` crate), so the trust decision is expressed with
//! `boring::ssl::SslContextBuilder` and handed to quiche — no second crypto
//! library, and the same Mozilla root bundle the `TlsLayer` uses.

use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::{io, net::IpAddr, time::Duration};

/// The only protocol this transport may negotiate (PROTOCOL.md §3.2).
pub(crate) const ALPN_H3: &[u8] = b"h3";
/// Per-stream and whole-connection receive windows. A proxied flow is a
/// stream, so the stream window is what bounds a single download's in-flight
/// bytes; the connection window is deliberately larger but not a multiple of
/// the per-connection stream count, which is what keeps one busy flow from
/// starving its siblings.
const STREAM_RECEIVE_WINDOW: u64 = 4 * 1024 * 1024;
const CONN_RECEIVE_WINDOW: u64 = 16 * 1024 * 1024;
/// Streams the *endpoint* may open towards us. Neither proxy transport has
/// the server initiate a request, so this only needs to be non-zero; the uni
/// allowance has to cover HTTP/3's own control and QPACK streams.
const PEER_STREAMS: u64 = 16;
/// quic-go's ceiling (1500 − IPv6 40 − UDP 8); PMTUD finds the path's.
/// Same constant the hysteria2 client applies — a `dialer-proxy` front's
/// `mtu_hint` clamps it further per connection.
pub(crate) const MAX_SEND_UDP_PAYLOAD: usize = 1452;

/// Build the client QUIC config for one HTTP/3 endpoint.
///
/// `ip` is set when the endpoint is named by an IP literal: the connector
/// then gives quiche no server name, and the certificate is checked against
/// that address's `iPAddress` SAN here instead. `extra_roots` are DER
/// certificates trusted beside the webpki bundle, as `TlsConfig`'s
/// `additional_roots` are on the HTTP/2 path. `idle` is the QUIC idle
/// timeout; see [`super::QuicConnector`] for how the spec's
/// `2 × (connection_timeout + health_check_timeout)` is derived.
pub(crate) fn build(
    insecure: bool,
    ip: Option<IpAddr>,
    extra_roots: &[Vec<u8>],
    idle: Duration,
) -> io::Result<quiche::Config> {
    build_custom(insecure, ip, extra_roots, idle, |_| {})
}

/// One offer per fresh dial. Capture a replacement only on an authenticated
/// local ECH rejection, never based on a remote QUIC close code.
#[cfg(feature = "xhttp-h3")]
pub(crate) struct EchOffer {
    pub(crate) list: Arc<[u8]>,
    pub(crate) retry: std::sync::OnceLock<Arc<[u8]>>,
}

#[cfg(feature = "xhttp-h3")]
impl EchOffer {
    pub(crate) fn new(list: Arc<[u8]>) -> Arc<Self> {
        Arc::new(Self {
            list,
            retry: std::sync::OnceLock::new(),
        })
    }
}

#[cfg(feature = "xhttp-h3")]
struct EchInfo {
    state: Arc<AtomicU8>,
    offer: Arc<EchOffer>,
    authenticated: bool,
}

#[cfg(feature = "xhttp-h3")]
type EchIndex = boring::ex_data::Index<boring::ssl::SslContext, EchInfo>;

#[cfg(feature = "xhttp-h3")]
static ECH_INFO: std::sync::LazyLock<Result<EchIndex, boring::error::ErrorStack>> =
    std::sync::LazyLock::new(boring::ssl::SslContext::new_ex_index);

/// The Rust info callback does not expose the numeric ECH_REQUIRED alert.
/// Check the exact outbound alert before asking BoringSSL for retry_configs:
/// accessing them on an arbitrary handshake error violates its API contract.
#[cfg(feature = "xhttp-h3")]
unsafe extern "C" fn ech_info(ssl: *const boring_sys::SSL, mode: i32, value: i32) {
    use foreign_types::ForeignTypeRef;
    // SAFETY: BoringSSL supplies the live SSL for the duration of this call.
    // No Rust reference or slice borrowed from it escapes the callback.
    let session = unsafe { boring::ssl::SslRef::from_ptr(ssl.cast_mut()) };
    let Ok(index) = &*ECH_INFO else { return };
    let Some(info) = session.ssl_context().ex_data(*index) else {
        return;
    };
    if mode == boring_sys::SSL_CB_HANDSHAKE_START {
        let list = &info.offer.list;
        // SAFETY: before ClientHello the driver exclusively owns this SSL.
        // The synchronous setter copies the list and retains no Rust pointers.
        let ok = unsafe {
            boring_sys::SSL_set1_ech_config_list(ssl.cast_mut(), list.as_ptr(), list.len())
        };
        info.state.store(
            if ok == 1 { EchCheck::CONFIGURED } else { 0 },
            Ordering::Release,
        );
    } else if mode == boring_sys::SSL_CB_HANDSHAKE_DONE && session.ech_accepted() {
        let _ = info.state.compare_exchange(
            EchCheck::CONFIGURED,
            EchCheck::ACCEPTED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    } else if mode == boring_sys::SSL_CB_WRITE_ALERT
        && value & 0xff == boring_sys::SSL_AD_ECH_REQUIRED
        && info.authenticated
        && info.state.load(Ordering::Acquire) == EchCheck::CONFIGURED
    {
        // BoringSSL verifies the outer certificate against the public name
        // before emitting this alert. A rejected handshake never carries HTTP.
        if let Some(bytes) = session.get_ech_retry_configs().filter(|b| !b.is_empty()) {
            let _ = info.offer.retry.set(Arc::from(bytes));
        }
    }
}

/// One state per handshake. Never share an ECH-configured context between
/// dials, even when the endpoint, credentials and ECHConfigList are identical.
pub(crate) struct EchCheck(Arc<AtomicU8>);

impl EchCheck {
    const CONFIGURED: u8 = 1;
    const ACCEPTED: u8 = 2;

    pub(crate) fn before_send(&self) -> io::Result<()> {
        match self.0.load(Ordering::Acquire) {
            Self::CONFIGURED | Self::ACCEPTED => Ok(()),
            _ => Err(io::Error::other(
                "HTTP/3 ECH setup failed, refusing to send ClientHello",
            )),
        }
    }

    pub(crate) fn verify(&self) -> io::Result<()> {
        if self.0.load(Ordering::Acquire) != Self::ACCEPTED {
            return Err(io::Error::other("HTTP/3 ECH required but not accepted"));
        }
        tracing::debug!("xhttp h3: ECH accepted");
        Ok(())
    }

    #[cfg(feature = "xhttp-h3")]
    pub(crate) fn build(
        insecure: bool,
        extra_roots: &[Vec<u8>],
        idle: Duration,
        offer: Arc<EchOffer>,
    ) -> io::Result<(quiche::Config, Self)> {
        let index = *ECH_INFO
            .as_ref()
            .map_err(|e| io::Error::other(format!("ECH context index: {e}")))?;
        let check = Self(Arc::new(AtomicU8::new(0)));
        let info = EchInfo {
            state: Arc::clone(&check.0),
            offer,
            authenticated: !insecure,
        };
        let config = build_custom(insecure, None, extra_roots, idle, |ctx| {
            ctx.set_ex_data(index, info);
            // SAFETY: the context owns its typed callback state. The callback
            // has no borrowed data and only runs on the TLS driver thread.
            unsafe { boring_sys::SSL_CTX_set_info_callback(ctx.as_ptr(), Some(ech_info)) };
        })?;
        Ok((config, check))
    }
}

fn build_custom(
    insecure: bool,
    ip: Option<IpAddr>,
    extra_roots: &[Vec<u8>],
    idle: Duration,
    configure: impl FnOnce(&mut SslContextBuilder),
) -> io::Result<quiche::Config> {
    let mut ssl = SslContextBuilder::new(SslMethod::tls())
        .map_err(|e| io::Error::other(format!("HTTP/3 BoringSSL context: {e}")))?;
    if insecure {
        ssl.set_verify(SslVerifyMode::NONE);
    } else {
        // BoringSSL's default store is empty, so the roots must be seeded
        // explicitly or every chain fails. The roots come pre-parsed and
        // shared (meow_transport::tls::mozilla_roots): parsing ~120
        // certificates each time cost CPU per connect and kept a private copy
        // alive with every connection.
        let mut store = boring::x509::store::X509StoreBuilder::new()
            .map_err(|e| io::Error::other(format!("HTTP/3 X509StoreBuilder: {e}")))?;
        for x509 in meow_transport::tls::mozilla_roots() {
            store
                .add_cert(x509.clone())
                .map_err(|e| io::Error::other(format!("HTTP/3 root store: {e}")))?;
        }
        for cert in extra_roots {
            let parsed = boring::x509::X509::from_der(cert)
                .map_err(|e| io::Error::other(format!("HTTP/3 root cert: {e}")))?;
            store
                .add_cert(parsed)
                .map_err(|e| io::Error::other(format!("HTTP/3 root store: {e}")))?;
        }
        // For a DNS name, quiche installs the server name as the verify-param
        // hostname per connection, so `PEER` covers the chain *and* the name.
        // An IP literal is never handed to quiche (it would be compared as a
        // DNS name and never match an `iPAddress` SAN), so it is pinned on
        // this connector's own store instead: every chain verification
        // inherits the store's param, and the per-connection param, which
        // carries no address, cannot clear it.
        if let Some(ip) = ip {
            store
                .verify_param_mut()
                .set_ip(ip)
                .map_err(|e| io::Error::other(format!("HTTP/3 verify address: {e}")))?;
        }
        ssl.set_cert_store_builder(store);
        ssl.set_verify_callback(
            SslVerifyMode::PEER,
            meow_transport::tls::distrust::verify_callback,
        );
    }

    configure(&mut ssl);
    let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl)
        .map_err(|e| io::Error::other(format!("HTTP/3 quiche config: {e}")))?;
    config
        .set_application_protos(&[ALPN_H3])
        .map_err(|e| io::Error::other(format!("HTTP/3 quiche ALPN: {e}")))?;
    config.set_max_idle_timeout(u64::try_from(idle.as_millis()).unwrap_or(u64::MAX));
    config.set_initial_max_data(CONN_RECEIVE_WINDOW);
    config.set_initial_max_stream_data_bidi_local(STREAM_RECEIVE_WINDOW);
    config.set_initial_max_stream_data_bidi_remote(STREAM_RECEIVE_WINDOW);
    config.set_initial_max_stream_data_uni(STREAM_RECEIVE_WINDOW);
    config.set_initial_max_streams_bidi(PEER_STREAMS);
    config.set_initial_max_streams_uni(PEER_STREAMS);
    // QUIC-bit greasing and the datagram extension are both left at quiche's
    // default (on, off): a tunnel whose whole point is to look like ordinary
    // HTTP/3 should not advertise a transport parameter no browser sends,
    // and the protocol carries UDP on streams, so DATAGRAM frames would be
    // a capability nothing in this client ever uses.
    // Never a loss-driven CC — the hysteria2 driver learned this the same
    // way: a `dialer-proxy` front's bounded send queue tail-drops under
    // load, and quiche's default CUBIC reads each drop as congestion and
    // collapses its window on a policer's decision rather than the
    // path's. BBRv2 paces through it.
    config.set_cc_algorithm(quiche::CongestionControlAlgorithm::Bbr2Gcongestion);
    // quiche sends 1200-byte packets by default; quic-go grows to 1452
    // with DPLPMTUD. Do the same, probing so a smaller path MTU (PPPoE +
    // IPv6, or a front proxy's per-packet overhead — the `mtu_hint`
    // clamp in `QuicConnector::dial` re-caps this ceiling) is found
    // rather than black-holed.
    config.set_max_send_udp_payload_size(MAX_SEND_UDP_PAYLOAD);
    config.discover_pmtu(true);
    Ok(config)
}
