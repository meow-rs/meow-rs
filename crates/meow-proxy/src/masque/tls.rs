use super::{ClientIdentity, ServerPin};
use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode, SslVersion};
use boring::x509::X509StoreContextRef;
use std::io;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Instant as StdInstant;

const ALPN_H3: &[u8] = b"h3";
const MAX_SEND_UDP_PAYLOAD: usize = 1452;
const DGRAM_QUEUE_LEN: usize = 256;

/// Local QUIC idle-timeout advertisement. The keepalive derivation
/// shares this constant rather than pinning a second copy downstream.
pub(crate) const LOCAL_IDLE_TIMEOUT_MS: u64 = 30_000;

type PinEvidenceHook = Arc<dyn Fn(StdInstant) + Send + Sync>;

#[derive(Clone, Default)]
pub(crate) struct PinFailure {
    mismatched: Arc<AtomicBool>,
    mismatched_at: Arc<Mutex<Option<StdInstant>>>,
    evidence_hook: Arc<Mutex<Option<PinEvidenceHook>>>,
}

impl PinFailure {
    /// Bind the shared verdict sink before the QUIC connection first
    /// receives peer bytes. The TLS callback itself is synchronous, so the
    /// typed evidence is published at the same determination point rather
    /// than imported by a later driver pass.
    pub(crate) fn set_evidence_hook<F>(&self, hook: F)
    where
        F: Fn(StdInstant) + Send + Sync + 'static,
    {
        *self
            .evidence_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(hook));
    }

    pub(crate) fn mismatched(&self) -> bool {
        self.mismatched.load(Ordering::Acquire)
    }

    pub(crate) fn marked_at(&self) -> Option<StdInstant> {
        *self
            .mismatched_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn mark(&self) {
        let (observed_at, first) = {
            let mut at = self
                .mismatched_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let first = at.is_none();
            if first {
                *at = Some(StdInstant::now());
            }
            (at.expect("pin mismatch time installed"), first)
        };
        if first {
            let hook = self
                .evidence_hook
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook(observed_at);
            }
        }
        self.mismatched.store(true, Ordering::Release);
    }
}

pub(crate) fn build_quiche_config(
    identity: &ClientIdentity,
    pin: &ServerPin,
) -> io::Result<(quiche::Config, PinFailure)> {
    let mut ssl = SslContextBuilder::new(SslMethod::tls()).map_err(|_| tls_error())?;
    ssl.set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| tls_error())?;
    ssl.set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| tls_error())?;
    ssl.set_certificate(identity.certificate())
        .map_err(|_| tls_error())?;
    ssl.set_private_key(identity.key())
        .map_err(|_| tls_error())?;
    ssl.check_private_key().map_err(|_| tls_error())?;

    let failure = PinFailure::default();
    let callback_failure = failure.clone();
    let expected = pin.der().to_vec();
    ssl.set_verify_callback(SslVerifyMode::PEER, move |_preverify_ok, ctx| {
        leaf_spki_matches(ctx, &expected, &callback_failure)
    });

    let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl)
        .map_err(|e| io::Error::other(format!("MASQUE QUIC setup failed: {e}")))?;
    config
        .set_application_protos(&[ALPN_H3])
        .map_err(|e| io::Error::other(format!("MASQUE ALPN setup failed: {e}")))?;
    config.set_max_idle_timeout(LOCAL_IDLE_TIMEOUT_MS);
    config.set_initial_max_data(4 * 1024 * 1024);
    config.set_initial_max_stream_data_bidi_local(1024 * 1024);
    config.set_initial_max_stream_data_bidi_remote(1024 * 1024);
    config.set_initial_max_stream_data_uni(1024 * 1024);
    config.set_initial_max_streams_bidi(16);
    config.set_initial_max_streams_uni(16);
    config.enable_dgram(true, DGRAM_QUEUE_LEN, DGRAM_QUEUE_LEN);
    config.set_max_send_udp_payload_size(MAX_SEND_UDP_PAYLOAD);
    config.discover_pmtu(true);
    Ok((config, failure))
}

fn leaf_spki_matches(ctx: &mut X509StoreContextRef, expected: &[u8], failure: &PinFailure) -> bool {
    if ctx.error_depth() != 0 {
        return true;
    }
    let leaf = ctx
        .chain()
        .and_then(|chain| chain.get(0))
        .or_else(|| ctx.current_cert());
    let matched = leaf
        .and_then(|cert| cert.public_key().ok())
        .and_then(|key| key.public_key_to_der().ok())
        .is_some_and(|spki| spki == expected);
    if !matched {
        failure.mark();
    }
    matched
}

fn tls_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "MASQUE TLS client identity construction failed",
    )
}
