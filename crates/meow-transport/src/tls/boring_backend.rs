//! BoringSSL backend for [`TlsLayer`](super::TlsLayer).
//!
//! Every non-REALITY handshake goes through here: plain TLS, uTLS
//! fingerprint shaping, ECH (with server `retry_configs` self-healing),
//! mTLS and ALPN.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

use tokio::io::{AsyncRead, AsyncWrite};

use tracing::warn;

use super::boring_stream::{BoringTlsStream, BufferedTlsIo};
use super::{ConnectTypedError, EchOpts, TlsConfig, TlsVersion};
use crate::{Result, Stream, TransportError};

impl TlsVersion {
    fn to_ssl(self) -> boring::ssl::SslVersion {
        match self {
            Self::Tls12 => boring::ssl::SslVersion::TLS1_2,
            Self::Tls13 => boring::ssl::SslVersion::TLS1_3,
        }
    }
}

struct FingerprintParams {
    /// OpenSSL cipher-list string controlling TLS 1.2 cipher order.
    /// TLS 1.3 ciphers (AES-128-GCM-SHA256, AES-256-GCM-SHA384,
    /// CHACHA20-POLY1305-SHA256) are always included by BoringSSL and are
    /// not controlled by this string.
    cipher_list: &'static str,
    /// OpenSSL curve-list string (e.g. `"X25519:P-256:P-384"`).
    ///
    /// Unversioned `chrome`, `firefox`, `safari`, `ios`, and `edge`
    /// (and therefore `random`) lead with `X25519MLKEM768`. The
    /// version-pinned historical parrots (`chrome120`, `firefox120`,
    /// `safari16`, `ios14`, `edge85`) and `android` stay on classical
    /// groups. shadow-tls v2 sets `TlsConfig::strip_hybrid_pq` so the
    /// hybrid group is removed after this list is applied, without
    /// replacing the rest of it.
    curves_list: &'static str,
    /// Inject GREASE values in ciphers, extensions, and named groups.
    /// Also enables ECH GREASE automatically.
    grease: bool,
    /// Randomise extension order (Chrome behaviour since v106).
    permute_extensions: bool,
    /// OpenSSL sigalgs string (`:` separated).
    sigalgs_list: &'static str,
}

// ── Profile constants (derived from metacubex/utls u_parrots.go) ─────────────
//
// TLS 1.2 cipher strings only — BoringSSL always prepends the three TLS 1.3
// ciphers (TLS_AES_128_GCM_SHA256 / TLS_AES_256_GCM_SHA384 /
// TLS_CHACHA20_POLY1305_SHA256) regardless of what set_cipher_list receives.
// GREASE placeholders are omitted here; set_grease_enabled(true) handles them.

/// Chrome 120 historical parrot (`chrome120`).
/// Reference: u_parrots.go lines 665–736, HelloChrome_120.
const CHROME_120: FingerprintParams = FingerprintParams {
    cipher_list: "ECDHE-ECDSA-AES128-GCM-SHA256:\
                  ECDHE-RSA-AES128-GCM-SHA256:\
                  ECDHE-ECDSA-AES256-GCM-SHA384:\
                  ECDHE-RSA-AES256-GCM-SHA384:\
                  ECDHE-ECDSA-CHACHA20-POLY1305:\
                  ECDHE-RSA-CHACHA20-POLY1305:\
                  ECDHE-RSA-AES128-SHA:\
                  ECDHE-RSA-AES256-SHA:\
                  AES128-GCM-SHA256:\
                  AES256-GCM-SHA384:\
                  AES128-SHA:\
                  AES256-SHA",
    curves_list: "X25519:P-256:P-384",
    grease: true,
    permute_extensions: true,
    sigalgs_list: "ecdsa_secp256r1_sha256:\
                   rsa_pss_rsae_sha256:\
                   rsa_pkcs1_sha256:\
                   ecdsa_secp384r1_sha384:\
                   rsa_pss_rsae_sha384:\
                   rsa_pkcs1_sha384:\
                   rsa_pss_rsae_sha512:\
                   rsa_pkcs1_sha512",
};

/// Unversioned `chrome`: the Chrome 120 parrot with the hybrid key share
/// current Chrome sends ahead of X25519.
const CHROME: FingerprintParams = FingerprintParams {
    curves_list: "X25519MLKEM768:X25519:P-256:P-384",
    ..CHROME_120
};

/// Firefox 120 historical parrot (`firefox120`).
/// Reference: u_parrots.go lines ~1197, HelloFirefox_120.
const FIREFOX_120: FingerprintParams = FingerprintParams {
    cipher_list: "ECDHE-ECDSA-AES128-GCM-SHA256:\
                  ECDHE-RSA-AES128-GCM-SHA256:\
                  ECDHE-ECDSA-CHACHA20-POLY1305:\
                  ECDHE-RSA-CHACHA20-POLY1305:\
                  ECDHE-ECDSA-AES256-GCM-SHA384:\
                  ECDHE-RSA-AES256-GCM-SHA384:\
                  ECDHE-ECDSA-AES256-SHA:\
                  ECDHE-ECDSA-AES128-SHA:\
                  ECDHE-RSA-AES128-SHA:\
                  ECDHE-RSA-AES256-SHA:\
                  AES128-GCM-SHA256:\
                  AES256-GCM-SHA384:\
                  AES128-SHA:\
                  AES256-SHA:\
                  DES-CBC3-SHA",
    curves_list: "X25519:P-256:P-384:P-521",
    grease: false,
    permute_extensions: false,
    sigalgs_list: "ecdsa_secp256r1_sha256:\
                   ecdsa_secp384r1_sha384:\
                   ecdsa_secp521r1_sha512:\
                   rsa_pss_rsae_sha256:\
                   rsa_pss_rsae_sha384:\
                   rsa_pss_rsae_sha512:\
                   rsa_pkcs1_sha256:\
                   rsa_pkcs1_sha384:\
                   rsa_pkcs1_sha512",
};

/// Unversioned `firefox`: the Firefox 120 parrot with the hybrid key
/// share current Firefox sends ahead of X25519. P-521 stays.
const FIREFOX: FingerprintParams = FingerprintParams {
    curves_list: "X25519MLKEM768:X25519:P-256:P-384:P-521",
    ..FIREFOX_120
};

/// Safari 16 / `safari16`.
/// Reference: u_parrots.go lines ~1851, HelloSafari_16_0.
const SAFARI_16: FingerprintParams = FingerprintParams {
    cipher_list: "ECDHE-ECDSA-AES256-GCM-SHA384:\
                  ECDHE-ECDSA-AES128-GCM-SHA256:\
                  ECDHE-ECDSA-CHACHA20-POLY1305:\
                  ECDHE-RSA-AES256-GCM-SHA384:\
                  ECDHE-RSA-AES128-GCM-SHA256:\
                  ECDHE-RSA-CHACHA20-POLY1305:\
                  ECDHE-ECDSA-AES256-SHA:\
                  ECDHE-ECDSA-AES128-SHA:\
                  ECDHE-RSA-AES256-SHA:\
                  ECDHE-RSA-AES128-SHA:\
                  AES256-GCM-SHA384:\
                  AES128-GCM-SHA256:\
                  AES256-SHA:\
                  AES128-SHA:\
                  ECDHE-ECDSA-3DES-EDE-CBC-SHA:\
                  ECDHE-RSA-3DES-EDE-CBC-SHA:\
                  DES-CBC3-SHA",
    curves_list: "X25519:P-256:P-384",
    grease: false,
    permute_extensions: false,
    sigalgs_list: "ecdsa_secp256r1_sha256:\
                   rsa_pss_rsae_sha256:\
                   rsa_pkcs1_sha256:\
                   ecdsa_secp384r1_sha384:\
                   ecdsa_secp521r1_sha512:\
                   rsa_pss_rsae_sha384:\
                   rsa_pss_rsae_sha512:\
                   rsa_pkcs1_sha384:\
                   rsa_pkcs1_sha512:\
                   rsa_pkcs1_sha1",
};

/// Unversioned `safari`: the Safari 16 parrot with the hybrid key share
/// current Safari sends ahead of X25519.
const SAFARI: FingerprintParams = FingerprintParams {
    curves_list: "X25519MLKEM768:X25519:P-256:P-384",
    ..SAFARI_16
};

/// iOS 14 / `ios14`.
/// Reference: u_parrots.go lines ~1510, HelloIOS_14.
/// Cipher and curve list is identical to Safari 16; sigalg order differs.
const IOS_14: FingerprintParams = FingerprintParams {
    cipher_list: "ECDHE-ECDSA-AES256-GCM-SHA384:\
                  ECDHE-ECDSA-AES128-GCM-SHA256:\
                  ECDHE-ECDSA-CHACHA20-POLY1305:\
                  ECDHE-RSA-AES256-GCM-SHA384:\
                  ECDHE-RSA-AES128-GCM-SHA256:\
                  ECDHE-RSA-CHACHA20-POLY1305:\
                  ECDHE-ECDSA-AES256-SHA:\
                  ECDHE-ECDSA-AES128-SHA:\
                  ECDHE-RSA-AES256-SHA:\
                  ECDHE-RSA-AES128-SHA:\
                  AES256-GCM-SHA384:\
                  AES128-GCM-SHA256:\
                  AES256-SHA:\
                  AES128-SHA:\
                  ECDHE-ECDSA-3DES-EDE-CBC-SHA:\
                  ECDHE-RSA-3DES-EDE-CBC-SHA:\
                  DES-CBC3-SHA",
    curves_list: "X25519:P-256:P-384",
    grease: false,
    permute_extensions: false,
    sigalgs_list: "ecdsa_secp256r1_sha256:\
                   rsa_pss_rsae_sha256:\
                   rsa_pkcs1_sha256:\
                   ecdsa_secp384r1_sha384:\
                   ecdsa_secp521r1_sha512:\
                   rsa_pss_rsae_sha384:\
                   rsa_pss_rsae_sha512:\
                   rsa_pkcs1_sha384:\
                   rsa_pkcs1_sha512:\
                   rsa_pkcs1_sha1",
};

/// Unversioned `ios`: the iOS 14 parrot with the hybrid key share current
/// iOS sends ahead of X25519. Cipher and sigalg lists stay the iOS 14 parrot.
const IOS: FingerprintParams = FingerprintParams {
    curves_list: "X25519MLKEM768:X25519:P-256:P-384",
    ..IOS_14
};

/// Android 11 OkHttp.
/// Reference: u_parrots.go lines ~1595, HelloAndroid_11_OkHttp.
/// No TLS 1.3 ciphers in OkHttp's list; boring still offers them by default.
/// P-256 precedes X25519 (OkHttp ordering).
const ANDROID: FingerprintParams = FingerprintParams {
    cipher_list: "ECDHE-ECDSA-AES128-GCM-SHA256:\
                  ECDHE-RSA-AES128-GCM-SHA256:\
                  ECDHE-ECDSA-AES256-GCM-SHA384:\
                  ECDHE-RSA-AES256-GCM-SHA384:\
                  ECDHE-ECDSA-CHACHA20-POLY1305:\
                  ECDHE-RSA-CHACHA20-POLY1305:\
                  ECDHE-RSA-AES128-SHA:\
                  ECDHE-RSA-AES256-SHA:\
                  AES128-GCM-SHA256:\
                  AES256-GCM-SHA384:\
                  AES128-SHA:\
                  AES256-SHA",
    curves_list: "P-256:X25519",
    grease: false,
    permute_extensions: false,
    sigalgs_list: "ecdsa_secp256r1_sha256:\
                   rsa_pss_rsae_sha256:\
                   rsa_pkcs1_sha256:\
                   ecdsa_secp384r1_sha384:\
                   rsa_pss_rsae_sha384:\
                   rsa_pkcs1_sha384:\
                   rsa_pss_rsae_sha512:\
                   rsa_pkcs1_sha512",
};

/// Edge 85 / `edge85` (Chrome 83 base).
/// Reference: u_parrots.go lines ~1641, HelloEdge_85 / HelloChrome_83.
/// GREASE enabled; extension permutation absent (pre-Chrome-106).
const EDGE_85: FingerprintParams = FingerprintParams {
    cipher_list: "ECDHE-ECDSA-AES128-GCM-SHA256:\
                  ECDHE-RSA-AES128-GCM-SHA256:\
                  ECDHE-ECDSA-AES256-GCM-SHA384:\
                  ECDHE-RSA-AES256-GCM-SHA384:\
                  ECDHE-ECDSA-CHACHA20-POLY1305:\
                  ECDHE-RSA-CHACHA20-POLY1305:\
                  ECDHE-RSA-AES128-SHA:\
                  ECDHE-RSA-AES256-SHA:\
                  AES128-GCM-SHA256:\
                  AES256-GCM-SHA384:\
                  AES128-SHA:\
                  AES256-SHA",
    curves_list: "X25519:P-256:P-384",
    grease: true,
    permute_extensions: false,
    sigalgs_list: "ecdsa_secp256r1_sha256:\
                   rsa_pss_rsae_sha256:\
                   rsa_pkcs1_sha256:\
                   ecdsa_secp384r1_sha384:\
                   rsa_pss_rsae_sha384:\
                   rsa_pkcs1_sha384:\
                   rsa_pss_rsae_sha512:\
                   rsa_pkcs1_sha512:\
                   rsa_pkcs1_sha1",
};

/// Unversioned `edge`: the Edge 85 parrot with the hybrid key share current
/// Edge sends ahead of X25519. GREASE and the cipher list stay the Edge 85 parrot.
const EDGE: FingerprintParams = FingerprintParams {
    curves_list: "X25519MLKEM768:X25519:P-256:P-384",
    ..EDGE_85
};

/// Groups a hello falls back to when hybrid post-quantum groups must
/// be removed and no profile supplied a list. BoringSSL's own default
/// includes `X25519MLKEM768`, so leaving the default is not classical.
const CLASSIC_CURVES_PIN: &str = "X25519:P-256:P-384";

/// Drop `MLKEM` / `KYBER` tokens from a BoringSSL curve list.
///
/// An empty result (the list was only hybrid groups) falls back to
/// [`CLASSIC_CURVES_PIN`] so `set_curves_list` is never handed `""`.
fn strip_hybrid_pq_groups(list: &str) -> String {
    let kept: Vec<&str> = list
        .split(':')
        .filter(|group| {
            let upper = group.to_ascii_uppercase();
            !upper.contains("MLKEM") && !upper.contains("KYBER")
        })
        .collect();
    if kept.is_empty() {
        CLASSIC_CURVES_PIN.to_string()
    } else {
        kept.join(":")
    }
}

/// Resolve a fingerprint string to its `FingerprintParams`.
///
/// Returns `None` for deferred/unknown profiles — `build_connector` warns
/// and falls back to BoringSSL defaults for those.
fn resolve_fingerprint(fp: &str) -> Option<&'static FingerprintParams> {
    if fp == "random" {
        // Weighted random at construction: chrome(6) safari(3) ios(2) firefox(1).
        // Use a simple modulo on a thread-local random u8.
        let v: u8 = rand::random();
        return Some(match v % 12 {
            0..=5 => &CHROME,
            6..=8 => &SAFARI,
            9..=10 => &IOS,
            _ => &FIREFOX,
        });
    }
    resolve_named_fingerprint(fp)
}

fn resolve_named_fingerprint(fp: &str) -> Option<&'static FingerprintParams> {
    match fp {
        "chrome" => Some(&CHROME),
        "chrome120" => Some(&CHROME_120),
        "firefox" => Some(&FIREFOX),
        "firefox120" => Some(&FIREFOX_120),
        "safari" => Some(&SAFARI),
        "safari16" => Some(&SAFARI_16),
        "ios" => Some(&IOS),
        "ios14" => Some(&IOS_14),
        "android" => Some(&ANDROID),
        "edge" => Some(&EDGE),
        "edge85" => Some(&EDGE_85),
        _ => None,
    }
}

/// Whether `fp` names a fingerprint this backend actually shapes —
/// `random` counts (it always resolves to a real profile).  Pure
/// counterpart of [`resolve_fingerprint`]: it must not consume the
/// weighted pick, so it matches names rather than resolving.
pub(crate) fn fingerprint_is_known(fp: &str) -> bool {
    fp == "random" || resolve_named_fingerprint(fp).is_some()
}

/// Process-global parsed Mozilla CA roots. Parsed once from DER; each `X509`
/// is refcount-shared (`X509_up_ref` on clone), so building a per-connector
/// store from these is cheap and never re-parses the ~150 KB of DER. (boring's
/// `X509Store` is not `Clone`, so the store itself cannot be shared directly;
/// the certs are.)
static BORING_ROOTS: OnceLock<Vec<boring::x509::X509>> = OnceLock::new();

pub(crate) fn boring_roots() -> &'static [boring::x509::X509] {
    BORING_ROOTS.get_or_init(|| {
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|cert| {
                boring::x509::X509::from_der(cert.as_ref())
                    .expect("webpki_root_certs: invalid CA cert")
            })
            .collect()
    })
}

/// Build a fresh Mozilla-roots `X509StoreBuilder`, optionally seeded with extra
/// DER roots. Called once per distinct connector cache key, not per proxy.
/// Native OS anchors are **not** added here — restls and outbound TLS stay
/// Mozilla-only; [`TlsLayer::with_system_roots`] goes through
/// [`build_root_store_with`].
#[cfg_attr(not(feature = "restls"), allow(dead_code))]
pub(crate) fn build_root_store(
    additional_roots: &[Vec<u8>],
) -> Result<boring::x509::store::X509StoreBuilder> {
    build_root_store_with(additional_roots, false)
}

fn build_root_store_with(
    additional_roots: &[Vec<u8>],
    include_system_roots: bool,
) -> Result<boring::x509::store::X509StoreBuilder> {
    let mut builder = boring::x509::store::X509StoreBuilder::new()
        .map_err(|e| TransportError::Config(format!("X509StoreBuilder::new: {e}")))?;
    for cert in boring_roots() {
        builder
            .add_cert(cert.clone())
            .map_err(|e| TransportError::Config(format!("root store add_cert: {e}")))?;
    }
    if include_system_roots {
        add_native_roots(&mut builder);
    }
    for der in additional_roots {
        let x509 = boring::x509::X509::from_der(der).map_err(|e| {
            TransportError::Config(format!("additional_roots: invalid CA cert (boring): {e}"))
        })?;
        builder.add_cert(x509).map_err(|e| {
            TransportError::Config(format!("additional_roots: add_cert (boring): {e}"))
        })?;
    }
    Ok(builder)
}

/// Process-global parsed native trust anchors. Loaded once, only when a
/// connector is built with `include_system_roots`. Mozilla-only paths never
/// call the loader. Each `X509` is refcount-shared, same as [`boring_roots`].
static NATIVE_ROOTS: OnceLock<Vec<boring::x509::X509>> = OnceLock::new();

/// Extra native anchors installed by unit tests. Merged at store-build time
/// so a cache-key test that already loaded the OS snapshot cannot starve a
/// later handshake test of its private CA (the handshake uses a distinct
/// [`ConnectorKey`]).
#[cfg(test)]
static TEST_EXTRA_NATIVE_ROOTS: Mutex<Vec<boring::x509::X509>> = Mutex::new(Vec::new());

fn native_roots() -> &'static [boring::x509::X509] {
    NATIVE_ROOTS.get_or_init(load_native_roots)
}

/// Parse DER blobs as BoringSSL `X509`, keeping usable anchors and counting
/// parse failures. Does not log certificate contents.
fn parse_native_der_anchors<'a, I>(ders: I) -> (Vec<boring::x509::X509>, usize)
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut usable = Vec::new();
    let mut failed = 0usize;
    for der in ders {
        match boring::x509::X509::from_der(der) {
            Ok(cert) => usable.push(cert),
            Err(_) => failed += 1,
        }
    }
    (usable, failed)
}

fn load_native_roots() -> Vec<boring::x509::X509> {
    let loaded = rustls_native_certs::load_native_certs();
    let load_errors = loaded.errors.len();
    let (usable, parse_failures) = parse_native_der_anchors(loaded.certs.iter().map(AsRef::as_ref));
    if load_errors > 0 || parse_failures > 0 || usable.is_empty() {
        warn_native_roots_once(usable.len(), load_errors, parse_failures);
    }
    usable
}

fn warn_native_roots_once(usable: usize, load_errors: usize, parse_failures: usize) {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        if usable == 0 {
            warn!(
                load_errors,
                parse_failures,
                "native CA store produced no usable anchors; \
                 internal HTTPS will use Mozilla roots only"
            );
        } else {
            warn!(
                usable,
                load_errors,
                parse_failures,
                "native CA store: kept usable anchors and skipped unparsable entries; \
                 internal HTTPS will use Mozilla roots plus the usable native anchors"
            );
        }
    });
}

/// Append native anchors to an already Mozilla-seeded store. Duplicates
/// (overlap with Mozilla, or repeated native entries) are harmless.
fn add_native_roots(builder: &mut boring::x509::store::X509StoreBuilder) {
    for cert in native_roots() {
        if builder.add_cert(cert.clone()).is_err() {
            let _ = boring::error::ErrorStack::get();
        }
    }
    #[cfg(test)]
    {
        for cert in TEST_EXTRA_NATIVE_ROOTS
            .lock()
            .expect("test native roots poisoned")
            .iter()
        {
            if builder.add_cert(cert.clone()).is_err() {
                let _ = boring::error::ErrorStack::get();
            }
        }
    }
}

/// Cache key for [`CONNECTOR_CACHE`] — the [`TlsConfig`] fields that shape
/// the `SSL_CTX`, plus whether the store includes the native-root snapshot.
/// SNI and ECH are per-connection (`ConnectConfiguration`), so they stay
/// out of the key. The native-root bit is enough because that snapshot is
/// immutable for the process lifetime; it is **not** enough for arbitrary
/// `additional_roots` (those bypass the cache).
#[derive(PartialEq, Eq, Hash)]
struct ConnectorKey {
    fingerprint: Option<String>,
    curves: Option<String>,
    /// shadow-tls v2 removes hybrid groups after the profile list is
    /// applied. Same fingerprint with and without the strip must not
    /// share an `SSL_CTX`.
    strip_hybrid_pq: bool,
    alpn: Vec<String>,
    skip_cert_verify: bool,
    include_system_roots: bool,
}

/// FIFO store of `(server_name, session)` pairs shared between an
/// `SSL_CTX`'s new-session callback (producer — fires once per received
/// ticket, post-handshake for TLS 1.3) and the connect path (consumer).
type SessionCache = Arc<Mutex<VecDeque<(String, boring::ssl::SslSession)>>>;

/// Total tickets held per `SSL_CTX` across all server names; the FIFO
/// drops the oldest entry beyond this.  A BoringSSL server sends two
/// tickets per TLS 1.3 handshake (`num_tickets = 2`), so 64 covers
/// sustained churn to a handful of upstreams without unbounded growth.
const SESSION_CACHE_CAP: usize = 64;

/// An `SslConnector` bundled with the client-session ticket store bound
/// to its `SSL_CTX`.
///
/// The two are inseparable: `SSL_set_session` ([`SslRef::set_session`])
/// is `unsafe` precisely because the offered session must have been
/// minted by the *same* `SSL_CTX` that will resume it — a global store
/// keyed by SNI alone would hand tickets across contexts whenever two
/// connectors (different fingerprint/verify shaping) share a
/// `server_name`.  [`BoringInner::build_connector`] installs the ctx's
/// new-session callback feeding `sessions`, and [`shared_connector`]
/// caches the pair, so every `BoringInner` on one ctx also shares its
/// tickets.
struct SharedConnector {
    connector: boring::ssl::SslConnector,
    /// TLS 1.3 tickets are single-use — the server rotates them on every
    /// resume — so [`BoringInner::take_session`] *pops* the newest match
    /// rather than peeking; the next handshake's callback deposits fresh
    /// ones.  Keyed by SNI: one `SSL_CTX` serves several `server_name`s
    /// (SNI is per-connection, not in [`ConnectorKey`]).
    sessions: SessionCache,
}

/// Process-wide cache of BoringSSL `SslConnector`s.
///
/// `Ssl` ex_data flag marking a connection whose certificate check runs
/// under an override policy (`cert_pin`/`verify_name`).  The shared
/// `SSL_CTX`'s new-session callback skips depositing their tickets:
/// they were minted under a different policy, and a resumed handshake
/// carries no Certificate — a later override-free connection on this
/// ctx offering one would complete with the cert never inspected.
static VERIFY_OVERRIDE: LazyLock<boring::ex_data::Index<boring::ssl::Ssl, bool>> =
    LazyLock::new(|| boring::ssl::Ssl::new_ex_index().expect("Ssl ex_data index allocation"));

/// An `SSL_CTX` with its verify store and session cache is ~160 KB; with
/// e.g. 100 TLS proxies from a subscription that would be ~16 MB of
/// identical contexts.  `SslConnector::clone()` is an `SSL_CTX_up_ref`, so
/// every layer with the same key shares one C-level context.
static CONNECTOR_CACHE: OnceLock<Mutex<HashMap<ConnectorKey, Arc<SharedConnector>>>> =
    OnceLock::new();

/// Return a shared [`SharedConnector`] for `config`, building (and caching)
/// it on first use.
///
/// Only configs without `additional_roots` / `client_cert` are cached —
/// those are rare (tests, mTLS) and would force hashing certificate blobs
/// into the key.  `fingerprint = "random"` is also uncached because the
/// profile is drawn at construction time and each layer should get its own
/// draw.  Such configs get a private, uncached build.
///
/// `include_system_roots` is part of the cache key so Mozilla-only outbound
/// TLS and opted-in internal HTTPS never share an `SSL_CTX`.
fn shared_connector(
    config: &TlsConfig,
    include_system_roots: bool,
) -> Result<Arc<SharedConnector>> {
    let cacheable = config.additional_roots.is_empty()
        && config.client_cert.is_none()
        && config.fingerprint.as_deref() != Some("random");
    if !cacheable {
        return BoringInner::build_connector(config, include_system_roots).map(Arc::new);
    }

    let key = ConnectorKey {
        fingerprint: config.fingerprint.clone(),
        curves: config.curves.clone(),
        strip_hybrid_pq: config.strip_hybrid_pq,
        alpn: config.alpn.clone(),
        skip_cert_verify: config.skip_cert_verify,
        include_system_roots,
    };
    let cache = CONNECTOR_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let map = cache.lock().expect("boring connector cache poisoned");
        if let Some(shared) = map.get(&key) {
            return Ok(Arc::clone(shared));
        }
    }
    // Build outside the lock (SSL_CTX setup parses cipher/curve lists and
    // seeds the verify store); a racing builder for the same key just wins
    // or loses harmlessly.
    let built = Arc::new(BoringInner::build_connector(config, include_system_roots)?);
    let mut map = cache.lock().expect("boring connector cache poisoned");
    Ok(Arc::clone(map.entry(key).or_insert(built)))
}

/// Fold a bracketed IP literal (`[::1]` — e.g. a `server:` display form
/// propagated as the default SNI / verification name, issue #701) to the
/// bare literal: SNI cannot carry it (RFC 6066 §3) and
/// `X509_VERIFY_PARAM` must see the unbracketed form to take the
/// `set1_ip`/`iPAddress` SAN path instead of a doomed DNS-name compare.
/// A non-IP bracketed string stays verbatim.
pub(super) fn unbracket_ip_literal(name: &str) -> &str {
    name.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
        .unwrap_or(name)
}

pub(super) struct BoringInner {
    /// The shared `SSL_CTX` plus its client-session ticket store —
    /// `Arc` so the connector cache can hand the pair to every
    /// `BoringInner` built on the same [`ConnectorKey`].
    ctx: Arc<SharedConnector>,
    server_name: String,
    /// Certificate-verification hostname when it differs from
    /// `server_name` (gost-plugin `name-cert-verify`). Per-connection
    /// `X509_VERIFY_PARAM` state, so it stays out of the connector key.
    verify_name: Option<String>,
    /// SHA-256 cert-chain pin (mihomo `fingerprint`). Per-connection
    /// `SSL_set_custom_verify` state — like `verify_name`, it stays out
    /// of the connector cache key.
    cert_pin: Option<[u8; 32]>,
    /// Disable session-ticket offering and caching on this connection (e.g.
    /// shadow-tls cover handshakes).
    disable_session_cache: bool,
    /// Per-connection version bounds (`ConnectConfiguration` carries
    /// them, not the `SSL_CTX`, so they stay out of the connector key).
    min_version: Option<boring::ssl::SslVersion>,
    max_version: Option<boring::ssl::SslVersion>,
    /// Per-connection ECH config (task #9). Wrapped in a `Mutex` so the
    /// connect path can transparently rotate to server-supplied
    /// `retry_configs` after an ECH-rejection (task: ECH self-healing).
    /// The current connect attempt still fails — the inner stream has
    /// already been consumed by `tokio_boring::connect` — but every
    /// subsequent connect uses the refreshed key, recovering the proxy
    /// without operator intervention.
    ech: std::sync::Mutex<Option<EchOpts>>,
    /// Copied from [`TlsConfig::ech_required`]. Checked on every dial so a
    /// DNS miss cannot fall through to a cleartext ClientHello.
    ech_required: bool,
}

impl BoringInner {
    /// Cheap validation of the config — called eagerly from `TlsLayer::new()`
    /// so errors surface at startup, not on first connection.
    ///
    /// Everything that can make [`Self::build_connector`] fail is checked
    /// here so `TlsLayer::new` reports it at startup: `sni`, ALPN entry lengths (the wire format
    /// carries a one-byte length prefix), and — for the rare configs that
    /// carry `additional_roots` / `client_cert` / `curves` — a full dry-run
    /// build, since DER/PEM parse errors and an unparsable curve list are
    /// only discoverable by building.  The first two bypass the connector
    /// cache anyway; `curves` configs pay one extra `SSL_CTX` at startup
    /// and nothing on the dial path.
    pub(super) fn validate(config: &TlsConfig) -> Result<()> {
        if config.sni.is_none() {
            return Err(TransportError::Config(
                "TlsLayer requires sni to be Some; None is reserved for non-TLS paths.".into(),
            ));
        }
        if let Some(bad) = config
            .alpn
            .iter()
            .find(|p| p.is_empty() || p.len() > u8::MAX as usize)
        {
            return Err(TransportError::Config(format!(
                "alpn: protocol id {bad:?} must be 1–255 bytes (RFC 7301 §3.1)"
            )));
        }
        if let Some(EchOpts::Config(bytes)) = &config.ech {
            // ECHConfigList is u16-length-prefixed on the wire; a larger
            // blob is malformed — reject once at construction instead of
            // re-parsing it on every handshake. A list BoringSSL would
            // accept and then ignore (no supported HPKE suite) is also
            // rejected: that path sends the real SNI in cleartext.
            if bytes.len() > u16::MAX as usize {
                return Err(TransportError::Config(format!(
                    "ech: ECHConfigList {} bytes exceeds the u16 wire bound",
                    bytes.len()
                )));
            }
            ensure_ech_config_list_usable(bytes)?;
        }
        if let Some(verify_name) = &config.verify_name {
            // `X509_VERIFY_PARAM_set1_host` rejects NUL bytes and names
            // longer than 255 (DNS name cap) — surface that at startup
            // instead of failing every dial.
            if verify_name.is_empty() || verify_name.len() > 255 || verify_name.contains('\0') {
                return Err(TransportError::Config(format!(
                    "verify_name {verify_name:?} must be 1–255 bytes without NUL"
                )));
            }
        }
        if config.min_version == Some(TlsVersion::Tls13)
            && config.max_version == Some(TlsVersion::Tls12)
        {
            return Err(TransportError::Config(
                "min_version TLS 1.3 conflicts with max_version TLS 1.2".into(),
            ));
        }
        if (config.ech.is_some() || config.ech_required)
            && config.max_version == Some(TlsVersion::Tls12)
        {
            return Err(TransportError::Config(
                "ech requires TLS 1.3 but max_version caps at TLS 1.2".into(),
            ));
        }
        if !config.additional_roots.is_empty()
            || config.client_cert.is_some()
            || config.curves.is_some()
        {
            Self::build_connector(config, false)?;
        }
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn new(config: &TlsConfig) -> Result<Self> {
        Self::new_with_system_roots(config, false)
    }

    fn new_with_system_roots(config: &TlsConfig, include_system_roots: bool) -> Result<Self> {
        let server_name = config.sni.clone().ok_or_else(|| {
            TransportError::Config(
                "TlsLayer requires sni to be Some; None is reserved for non-TLS paths.".into(),
            )
        })?;
        if let Some(EchOpts::Config(bytes)) = &config.ech {
            ensure_ech_config_list_usable(bytes)?;
        }
        let ctx = shared_connector(config, include_system_roots)?;
        Ok(Self {
            ctx,
            server_name: unbracket_ip_literal(&server_name).to_owned(),
            verify_name: config
                .verify_name
                .as_deref()
                .map(|v| unbracket_ip_literal(v).to_owned()),
            cert_pin: config.cert_pin,
            disable_session_cache: config.disable_session_cache,
            min_version: config.min_version.map(TlsVersion::to_ssl),
            max_version: config.max_version.map(TlsVersion::to_ssl),
            ech: std::sync::Mutex::new(config.ech.clone()),
            ech_required: config.ech_required || config.ech.is_some(),
        })
    }

    /// Build a fresh [`SharedConnector`] (one `SSL_CTX` plus its session
    /// ticket store) for `config`.
    ///
    /// Callers should go through [`shared_connector`] so identical shaping
    /// keys share a single context; this is the uncached primitive.
    fn build_connector(config: &TlsConfig, include_system_roots: bool) -> Result<SharedConnector> {
        let mut b = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls())
            .map_err(|e| TransportError::Config(format!("boring TLS init: {e}")))?;
        b.set_mode(boring::ssl::SslMode::ACCEPT_MOVING_WRITE_BUFFER);

        // ── Fingerprint shaping ──────────────────────────────────────────────
        // The curve list actually installed, so a later hybrid-group strip
        // can edit that list instead of guessing BoringSSL's default.
        let mut applied_curves: Option<&str> = None;
        if let Some(fp_str) = &config.fingerprint {
            if let Some(p) = resolve_fingerprint(fp_str) {
                b.set_cipher_list(p.cipher_list)
                    .map_err(|e| TransportError::Config(format!("boring: set_cipher_list: {e}")))?;
                b.set_curves_list(p.curves_list)
                    .map_err(|e| TransportError::Config(format!("boring: set_curves_list: {e}")))?;
                applied_curves = Some(p.curves_list);
                b.set_grease_enabled(p.grease);
                b.set_permute_extensions(p.permute_extensions);
                b.set_sigalgs_list(p.sigalgs_list).map_err(|e| {
                    TransportError::Config(format!("boring: set_sigalgs_list: {e}"))
                })?;
            } else {
                // Deferred profile — warn and continue with boring defaults.
                warn!(
                    "client-fingerprint=\"{}\" is not yet supported; \
                     using BoringSSL defaults. \
                     See docs/specs/ech-utls-design.md §10 for the deferred list.",
                    fp_str
                );
            }
        }

        // ── supported_groups override ────────────────────────────────────────
        // An explicit `curves` list applies after — and therefore overrides —
        // a resolved fingerprint profile's own list.
        if let Some(curves) = &config.curves {
            b.set_curves_list(curves)
                .map_err(|e| TransportError::Config(format!("boring: set_curves_list: {e}")))?;
            applied_curves = Some(curves.as_str());
        }

        // shadow-tls v2: drop hybrid groups after the profile (or the
        // explicit list) is in place. `random` is resolved above, so the
        // strip follows whichever parrot was drawn and keeps Firefox's
        // P-521 and Android's P-256-first order. No list at all means
        // BoringSSL's default hello, which offers `X25519MLKEM768`.
        if config.strip_hybrid_pq {
            let stripped = match applied_curves {
                Some(list) => strip_hybrid_pq_groups(list),
                None => CLASSIC_CURVES_PIN.to_string(),
            };
            if applied_curves != Some(stripped.as_str()) {
                b.set_curves_list(&stripped)
                    .map_err(|e| TransportError::Config(format!("boring: set_curves_list: {e}")))?;
            }
        }

        // ── ALPN ────────────────────────────────────────────────────────────
        if !config.alpn.is_empty() {
            // ALPN wire format: each entry is a length-prefixed byte sequence.
            let wire: Vec<u8> = config
                .alpn
                .iter()
                .flat_map(|p| {
                    let b = p.as_bytes();
                    let mut v = Vec::with_capacity(1 + b.len());
                    v.push(b.len() as u8);
                    v.extend_from_slice(b);
                    v
                })
                .collect();
            b.set_alpn_protos(&wire)
                .map_err(|e| TransportError::Config(format!("boring: set_alpn_protos: {e}")))?;
        }

        // ── Certificate verification ─────────────────────────────────────────
        if config.skip_cert_verify {
            // Warned about once per proxy in `TlsLayer::new`.
            b.set_verify(boring::ssl::SslVerifyMode::NONE);
        } else {
            b.set_verify_callback(
                boring::ssl::SslVerifyMode::PEER,
                super::distrust::verify_callback,
            );
            // Mozilla CA bundle (plus any `additional_roots`, plus a native
            // snapshot when `include_system_roots`) as the verify store,
            // rebuilt per distinct connector cache key from the shared,
            // pre-parsed root certs. `set_cert_store_builder` hands over the
            // builder as-is; boring 4.x deprecated the `X509Store` variant and
            // 5.x lifted that again, so either works.
            let store = build_root_store_with(&config.additional_roots, include_system_roots)?;
            b.set_cert_store_builder(store);
        }

        // ── Client certificate (mTLS) ────────────────────────────────────────
        if let Some(cc) = &config.client_cert {
            let cert = boring::x509::X509::from_pem(&cc.cert_pem).map_err(|e| {
                TransportError::Config(format!(
                    "client_cert.cert_pem: PEM parse error (boring): {e}"
                ))
            })?;
            let key = boring::pkey::PKey::private_key_from_pem(&cc.key_pem).map_err(|e| {
                TransportError::Config(format!(
                    "client_cert.key_pem: PEM parse error (boring): {e}"
                ))
            })?;
            b.set_certificate(&cert)
                .map_err(|e| TransportError::Tls(format!("boring: set_certificate: {e}")))?;
            b.set_private_key(&key)
                .map_err(|e| TransportError::Tls(format!("boring: set_private_key: {e}")))?;
        }

        // ── Client session resumption ────────────────────────────────────
        // ssl_update_cache short-circuits a client SSL unless the ctx mode
        // carries SSL_SESS_CACHE_CLIENT (the default is SERVER-only), so
        // this is what makes the new-session callback below fire at all —
        // the previous `set_session_cache_size(64)` only capped the
        // internal cache, which `ssl_update_cache` never populates on a
        // client ("Clients never use the internal session cache"), making
        // it dead code.  Our store is the callback-fed `sessions` deque;
        // CLIENT mode adds nothing else on this side.
        b.set_session_cache_mode(boring::ssl::SslSessionCacheMode::CLIENT);
        let sessions: SessionCache = Arc::new(Mutex::new(VecDeque::new()));
        let cb_sessions = Arc::clone(&sessions);
        b.set_new_session_callback(move |ssl, session| {
            // INVARIANT: every verify-override connection MUST set
            // VERIFY_OVERRIDE (the `connect_typed` override arm does) —
            // this gate depends on it; a missed flag lets
            // override-minted tickets into the store, where they get
            // offered to stock connections.  The deposit half of the
            // override invariant: a ticket minted under a
            // `cert_pin`/`verify_name` connection must never enter the
            // store — `offer_cached_session` withholds tickets FROM
            // override connections, and this withholds override
            // connections' tickets from the store.  A resumed handshake
            // carries no Certificate, so a stock connection offering
            // such a ticket would finish without the override policy's
            // check ever running.
            if ssl.ex_data(*VERIFY_OVERRIDE).copied().unwrap_or(false) {
                return;
            }
            // Keyed by the SNI this connection sent — an IP-literal
            // target sends none (RFC 6066 §3) and gets no resumption.
            // Poison can only come from a panic while held; nothing here
            // panics, so recover rather than propagate across FFI.
            let Some(name) = ssl.servername(boring::ssl::NameType::HOST_NAME) else {
                return;
            };
            let mut q = cb_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if q.len() >= SESSION_CACHE_CAP {
                q.pop_front();
            }
            q.push_back((name.to_owned(), session));
        });

        Ok(SharedConnector {
            connector: b.build(),
            sessions,
        })
    }

    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        // Multiplexed transports (anytls, smux, …) implement `poll_flush` as a
        // barrier on a writer-task acknowledgement, so the first poll almost
        // always returns `Poll::Pending`.  tokio-boring's BIO bridge maps that
        // Pending to `ErrorKind::WouldBlock`; boring 5.x carries
        // cloudflare/boring@ed76885, which sets `BIO_set_retry_write` on
        // `BIO_CTRL_FLUSH`, so the handshake retries as `WANT_WRITE` instead of
        // dying with `SSL_ERROR_SYSCALL` (#569).  The 4.x-era
        // `TolerantFlushStream` workaround from #571 is gone;
        // `d1_tls_handshake_over_pending_flush_stream` guards the upstream
        // behaviour.
        //
        // `BoringTlsStream` adds XTLS-Vision's raw switch (issue #495).
        self.connect_typed(BufferedTlsIo::new(inner))
            .await
            .map(|s| Box::new(BoringTlsStream::new(s)) as Box<dyn Stream>)
            .map_err(ConnectTypedError::into_transport)
    }

    /// Pop the newest queued ticket for `self.server_name`, if any.
    ///
    /// TLS 1.3 tickets are single-use — the server rotates them on every
    /// resume — so the offered ticket leaves the store whether the server
    /// accepts it or not; every full *and* resumed handshake deposits
    /// fresh ones via the new-session callback.  Newest-first (`rposition`)
    /// because a later ticket carries the later expiry window.
    fn take_session(&self) -> Option<boring::ssl::SslSession> {
        let mut q = self
            .ctx
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = q.iter().rposition(|(name, _)| name == &self.server_name)?;
        q.remove(idx).map(|(_, session)| session)
    }

    /// Offer a cached ticket to `ssl` before the handshake (best-effort —
    /// a rejected `set_session` just falls through to a full handshake,
    /// the ticket already spent).  Returns whether a ticket was actually
    /// installed: `connect_typed` narrows [`invalidate_sessions`] to
    /// handshake failures that could implicate one.
    ///
    /// [`invalidate_sessions`]: Self::invalidate_sessions
    fn offer_cached_session(&self, ssl: &mut boring::ssl::Ssl) -> bool {
        // Per-connection verify overrides (`cert_pin`, `verify_name`)
        // inspect the peer's Certificate — a resumed handshake carries
        // none, so offering a ticket minted under the stock policy
        // would silently skip their check.  These configs are rare;
        // lose the resumption, keep the guarantee.  (Their own deposits
        // are withheld in the new-session callback — see VERIFY_OVERRIDE.)
        if self.disable_session_cache || self.cert_pin.is_some() || self.verify_name.is_some() {
            return false;
        }
        let Some(session) = self.take_session() else {
            return false;
        };
        // SAFETY: `self.ctx.sessions` only ever receives tickets minted by
        // `self.ctx.connector`'s `SSL_CTX` — the new-session callback bound
        // at build is the sole producer — and `ssl` was built from the same
        // ctx, so `set_session`'s same-`SslContext` requirement holds.
        unsafe { ssl.set_session(&session) }.is_ok()
    }

    /// Drop every queued ticket for `self.server_name`.  Called after a
    /// failed handshake *that offered one*: a restart or ticket-key
    /// rotation on the peer would make all outstanding tickets stale.
    /// A failure offering nothing (a full handshake — TCP reset, cert
    /// rejection) implicates no ticket, so `connect_typed` skips this.
    fn invalidate_sessions(&self) {
        self.ctx
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(name, _)| name != &self.server_name);
    }

    /// [`connect`](Self::connect) over a caller-provided stream type,
    /// returning the concrete `SslStream<S>` so the inner stream can be
    /// recovered after the handshake.  shadow-tls needs this: the cover
    /// handshake runs over a sniffer/patcher shim, then the TLS session
    /// is discarded and the recovered inner stream carries the framed
    /// data path.  Handshake failures keep the source stream recoverable
    /// via [`ConnectTypedError::Handshake`] (shadow-tls v3 expects the
    /// cover handshake to fail at Finished — the wire-patched ClientHello
    /// diverges the transcript — and proceeds off the recovered shim).
    ///
    /// Pending flushes retry natively under boring 5.x (see `connect`) —
    /// no caller-side workaround is needed for mux transports.
    async fn connect_typed<S>(&self, inner: S) -> super::TypedConnectResult<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut cfg = self
            .ctx
            .connector
            .configure()
            .map_err(|e| TransportError::Tls(format!("boring: configure: {e}")))
            .map_err(ConnectTypedError::Transport)?;

        // SNI — omitted for IP literals (RFC 6066 §3), matching Go's
        // crypto/tls.  Hostname
        // verification still runs: `tokio_boring::connect` hands the
        // literal to `X509_VERIFY_PARAM_set1_ip`, so a SAN `iPAddress`
        // match is required unless `skip_cert_verify` is set.
        cfg.set_use_server_name_indication(self.server_name.parse::<std::net::IpAddr>().is_err());

        // Version bounds — per-connection `ConnectConfiguration` state,
        // so they stay out of the connector cache key.  ECH's own
        // TLS 1.3 floor below intentionally overrides a lower `min`.
        if let Some(min) = self.min_version {
            cfg.set_min_proto_version(Some(min))
                .map_err(|e| TransportError::Config(format!("boring: set_min_proto_version: {e}")))
                .map_err(ConnectTypedError::Transport)?;
        }
        if let Some(max) = self.max_version {
            cfg.set_max_proto_version(Some(max))
                .map_err(|e| TransportError::Config(format!("boring: set_max_proto_version: {e}")))
                .map_err(ConnectTypedError::Transport)?;
        }

        // Snapshot the current ECH config before consuming `inner`. The lock
        // is held only across this snapshot — never across the await.
        let ech_snapshot = self.ech.lock().expect("ech mutex poisoned").clone();
        let ech_requested = ech_snapshot.is_some();
        if self.ech_required && !ech_requested {
            return Err(ConnectTypedError::Transport(TransportError::Tls(
                "ECH was required but no ECHConfigList is available; refusing to send a cleartext ClientHello".into(),
            )));
        }

        // ECH inline path — per-connection setup on ConnectConfiguration.
        if let Some(EchOpts::Config(ech_bytes)) = &ech_snapshot {
            cfg.set_ech_config_list(ech_bytes)
                .map_err(|e| TransportError::Config(format!("boring: set_ech_config_list: {e}")))
                .map_err(ConnectTypedError::Transport)?;
            // RFC 9180 §6: ECH requires TLS 1.3.  BoringSSL enforces this
            // automatically when an ECH config list is set, but we set it
            // explicitly here so the requirement is visible at the call site.
            cfg.set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_3))
                .map_err(|e| {
                    TransportError::Config(format!("boring: set_min_proto_version TLS1.3: {e}"))
                })
                .map_err(ConnectTypedError::Transport)?;
        }

        // `verify_name`-only (no pin): `into_ssl` would seed the verify
        // param with `server_name` (hosts for DNS names, ip for IP
        // literals), and `check_id` enforces hosts and ip
        // *independently* — a `host=1.2.3.4; name-cert-verify=example.com`
        // config would demand a cert matching both, and BoringSSL has no
        // clear API (`set1_ip(NULL,0)` is rejected, unlike OpenSSL).
        // Prevent the seed instead: the param stays clean and exactly
        // one name check is installed below.  The pin arm doesn't need
        // this — its custom verify callback replaces verification
        // entirely, so the seeded fields are never consulted.
        if self.cert_pin.is_none() && self.verify_name.is_some() {
            cfg.set_verify_hostname(false);
        }

        // Same path `tokio_boring::connect` takes — `into_ssl` then
        // `SslStreamBuilder::connect` — split so cached tickets and verify
        // overrides can be installed on `SSL*`.
        let mut ssl = cfg
            .into_ssl(&self.server_name)
            .map_err(|e| TransportError::Tls(format!("boring: into_ssl: {e}")))
            .map_err(ConnectTypedError::Transport)?;
        let session_offered = self.offer_cached_session(&mut ssl);
        if self.disable_session_cache {
            // Suppress ticket deposits into the shared `SSL_CTX` cache too.
            ssl.set_ex_data(*VERIFY_OVERRIDE, true);
        }

        // `name-cert-verify` (mihomo `NameCertVerify`): the certificate is
        // verified against `verify_name` while SNI keeps `server_name`.
        // `fingerprint` (mihomo SSL pinning) goes further: upstream sets
        // `InsecureSkipVerify` and replaces verification with a SHA-256
        // pin check via `SSL_set_custom_verify`.
        if self.verify_name.is_some() || self.cert_pin.is_some() {
            // INVARIANT: every verify-override connection MUST set
            // VERIFY_OVERRIDE — the new-session gate in
            // `build_connector` depends on it; a missed flag lets
            // override-minted tickets into the store and get offered
            // to stock connections.  Kept textually adjacent to the
            // verify installs below so the pairing survives edits.
            ssl.set_ex_data(*VERIFY_OVERRIDE, true);
            if let Some(pin) = self.cert_pin {
                // Upstream: `serverName = state.ServerName`, overridden by
                // `NameCertVerify` — the pin's chain-verify DNS name.
                let check_name = self
                    .verify_name
                    .clone()
                    .unwrap_or_else(|| self.server_name.clone());
                ssl.set_custom_verify_callback(boring::ssl::SslVerifyMode::PEER, move |ssl| {
                    verify_cert_pin(ssl, &pin, &check_name)
                });
            } else if let Some(verify_name) = &self.verify_name {
                let param = ssl.param_mut();
                // Mirror `setup_verify_hostname`, keyed on `verify_name`
                // instead of `server_name`: NO_PARTIAL_WILDCARDS plus
                // `set_ip` for IP literals (`set_host` compares them as
                // DNS names and never matches an iPAddress SAN).
                param.set_hostflags(boring::x509::verify::X509CheckFlags::NO_PARTIAL_WILDCARDS);
                match verify_name.parse::<std::net::IpAddr>() {
                    Ok(ip) => param.set_ip(ip),
                    Err(_) => param.set_host(verify_name),
                }
                .map_err(|e| TransportError::Tls(format!("boring: set verify name: {e}")))
                .map_err(ConnectTypedError::Transport)?;
            }
        }
        let handshake = tokio_boring::SslStreamBuilder::new(ssl, inner)
            .connect()
            .await;

        match handshake {
            Ok(tls_stream) => {
                let ech_accepted = tls_stream.ssl().ech_accepted();
                let version = tls_stream.ssl().version_str();
                let kex = tls_stream.ssl().curve_name().unwrap_or("unknown");
                tracing::debug!(
                    sni = %self.server_name,
                    ech_requested = ech_requested,
                    ech_accepted = ech_accepted,
                    tls_version = %version,
                    kex = kex,
                    session_reused = tls_stream.ssl().session_reused(),
                    "boring TLS handshake complete"
                );
                if ech_requested && !ech_accepted {
                    return Err(ConnectTypedError::Transport(TransportError::Tls(
                        "boring TLS handshake completed without accepting ECH; refusing the cleartext session".into(),
                    )));
                }
                Ok(tls_stream)
            }
            Err(e) => {
                // Only a handshake that offered a cached ticket can fail
                // *because* of one — the peer restarted or rotated its
                // ticket key, so the rest of the SNI's queue is equally
                // stale and gets dropped.  A fresh full handshake
                // failing (TCP reset, cert rejection) implicates no
                // ticket: the queued ones stay.  (The offered ticket
                // already left the store via `take_session`; this clears
                // its siblings.  The ECH self-heal path below shares the
                // same reset.)
                if session_offered {
                    self.invalidate_sessions();
                }
                // If ECH was active and the server rejected with `ech_required`,
                // BoringSSL surfaces the new `retry_configs` blob the server
                // signed. Self-heal: store the new bytes so the *next*
                // `connect()` uses them. The current attempt still fails — the
                // inner stream is already consumed by `tokio_boring::connect`,
                // so we cannot re-dial here.
                // The retry-configs read MUST be gated on a real
                // `SSL_R_ECH_REJECTED` failure: `SSL_get0_ech_retry_configs`
                // is only valid for an authenticated ECH rejection — called
                // on any other failure (cert verify, reset mid-handshake) it
                // aborts debug builds and returns a non-empty garbage
                // placeholder that would poison `self.ech` for every
                // subsequent connect.
                if ech_requested && handshake_failed_ech_rejected(&e) {
                    if let Some(retry_configs) = e.ssl().and_then(|ssl| ssl.get_ech_retry_configs())
                    {
                        if !retry_configs.is_empty() {
                            let new_bytes = retry_configs.to_vec();
                            if let Err(err) = ensure_ech_config_list_usable(&new_bytes) {
                                return Err(ConnectTypedError::Transport(err));
                            }
                            let hex = new_bytes
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>();
                            *self.ech.lock().expect("ech mutex poisoned") =
                                Some(EchOpts::Config(new_bytes));
                            tracing::warn!(
                                sni = %self.server_name,
                                retry_configs = %hex,
                                "ECH rejected by server; rotated to retry_configs — \
                                 next connect will use the new key"
                            );
                            return Err(ConnectTypedError::Transport(TransportError::Tls(
                                format!(
                                    "boring TLS handshake (ECH rejected; retry_configs={hex}): {e}"
                                ),
                            )));
                        }
                    }
                }
                Err(ConnectTypedError::Handshake(e))
            }
        }
    }
}

/// True when `e` is a mid-handshake failure carrying `SSL_R_ECH_REJECTED`
/// — the only state where `get_ech_retry_configs` is legal.
fn handshake_failed_ech_rejected<S>(e: &tokio_boring::HandshakeError<S>) -> bool {
    // `HandshakeError::ssl()` is `Some` only for a mid-handshake Failure —
    // a SetupFailure (pre-handshake, no ECH attempted) must not consult the
    // stored error. `code() == SSL` narrows to SSL-library failures (an
    // ECH rejection is always SSL_ERROR_SSL, never SYSCALL), and the
    // Display embeds the registered reason-code name `[ECH_REJECTED]` —
    // tokio-boring exposes reason codes only through `Error::source()`,
    // which requires `S: Debug` that `connect_typed`'s generic streams
    // don't have. `ECH_REJECTED` is a canonical reason symbol, not
    // free-form text, so it cannot collide with unrelated errors.
    e.ssl().is_some()
        && e.code() == Some(boring::ssl::ErrorCode::SSL)
        && e.to_string().contains("ECH_REJECTED")
}

/// Defers BoringSSL `SslConnector` construction to the first `connect()` call,
/// avoiding session cache and SSL_CTX allocation for proxy adapters that are
/// configured but never receive traffic (e.g. unused selector members).
///
/// Config is validated eagerly in [`TlsLayer::new`](super::TlsLayer::new)
/// via [`BoringInner::validate`], so the deferred build is not expected to
/// fail; if it does, the error is stored and returned from every `connect`.
pub(super) struct LazyBoringInner {
    config: TlsConfig,
    include_system_roots: bool,
    /// `Err` only if construction fails despite [`BoringInner::validate`]
    /// having passed (e.g. BoringSSL out of memory); surfaced as
    /// `TransportError::Config` on every connect rather than panicking.
    inner: OnceLock<std::result::Result<BoringInner, String>>,
}

impl LazyBoringInner {
    pub(super) fn new(config: TlsConfig, include_system_roots: bool) -> Self {
        Self {
            config,
            include_system_roots,
            inner: OnceLock::new(),
        }
    }

    fn get_or_init(&self) -> Result<&BoringInner> {
        self.inner
            .get_or_init(|| {
                BoringInner::new_with_system_roots(&self.config, self.include_system_roots)
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| TransportError::Config(format!("boring TLS init: {e}")))
    }

    pub(super) async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        self.get_or_init()?.connect(inner).await
    }

    pub(super) async fn connect_typed<S>(&self, inner: S) -> super::TypedConnectResult<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.get_or_init()
            .map_err(ConnectTypedError::Transport)?
            .connect_typed(inner)
            .await
    }
}

// ── Certificate pinning (mihomo `fingerprint`) ──────────────────────────────

/// Upstream `component/ca.NewFingerprintVerifier`: scan the peer chain
/// for a cert whose `SHA-256(DER)` equals `pin`.
///
/// - **Leaf match (i == 0)** → accept outright; the pin replaces CA
///   verification entirely (upstream sets `InsecureSkipVerify` before
///   installing `VerifyConnection`).
/// - **Non-leaf match (i > 0)** → the pinned cert becomes the trusted
///   root and the leaf is verified against it plus a `check_name`
///   hostname check (upstream `x509.VerifyOptions{Roots: {cert[i]},
///   Intermediates: certs[1..=i], DNSName: serverName}`).
/// - **No match** → reject with `bad_certificate`.
fn verify_cert_pin(
    ssl: &mut boring::ssl::SslRef,
    pin: &[u8; 32],
    check_name: &str,
) -> std::result::Result<(), boring::ssl::SslVerifyError> {
    use boring::ssl::{SslAlert, SslVerifyError};
    fn reject() -> SslVerifyError {
        SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE)
    }
    let Some(chain) = ssl.peer_cert_chain() else {
        return Err(reject());
    };
    pinned_chain_decision(chain, pin, check_name).map_err(|_| reject())
}

/// The pin decision, split out of `verify_cert_pin` so unit tests can
/// drive it without an `SslRef`: a pin on `certs[0]` accepts the leaf
/// as-pinned (upstream `FingerprintVerifier`'s `i == 0` arm — no name or
/// chain check); a deeper pin runs [`verify_leaf_under_pinned_cert`].
///
/// Divergence note: upstream composes `NewNameCertVerifier` *around* the
/// fingerprint verifier, so a leaf-pin hit still runs `VerifyHostname`
/// when `name-cert-verify` is set. Here a leaf pin is an identity check —
/// the cert bytes themselves are the pinned identity — so no name check
/// applies on that arm (meow accepts where upstream rejects).
fn pinned_chain_decision(
    chain: &boring::stack::StackRef<boring::x509::X509>,
    pin: &[u8; 32],
    check_name: &str,
) -> std::result::Result<(), boring::error::ErrorStack> {
    for (i, cert) in chain.iter().enumerate() {
        let Ok(digest) = cert.digest(boring::hash::MessageDigest::sha256()) else {
            continue;
        };
        if digest.as_ref() != pin.as_slice() {
            continue;
        }
        if i == 0 {
            return Ok(());
        }
        return verify_leaf_under_pinned_cert(chain, i, check_name);
    }
    Err(boring::error::ErrorStack::get())
}

/// `FingerprintVerifier`'s non-leaf arm: `certs[i]` is treated as the
/// only trusted root, `certs[1..=i]` as intermediates (the pinned cert
/// itself included — harmless, mirrors upstream's `certs[1 : i+1]`
/// slice), and the leaf must chain to the root and match `check_name`.
fn verify_leaf_under_pinned_cert(
    chain: &boring::stack::StackRef<boring::x509::X509>,
    pin_idx: usize,
    check_name: &str,
) -> std::result::Result<(), boring::error::ErrorStack> {
    use boring::{
        stack::Stack,
        x509::{
            store::X509StoreBuilder,
            verify::{X509CheckFlags, X509VerifyFlags},
            X509StoreContext,
        },
    };
    use foreign_types::ForeignTypeRef;
    let mut store_b = X509StoreBuilder::new()?;
    store_b.add_cert(&chain[pin_idx])?;
    let store = store_b.build();
    let mut untrusted = Stack::new()?;
    for cert in chain.iter().skip(1).take(pin_idx) {
        untrusted.push(cert.to_owned())?;
    }
    let mut ctx = X509StoreContext::new()?;
    let ok = ctx.init(&store, &chain[0], &untrusted, |ctx| {
        let param = ctx.verify_param_mut();
        // A pinned intermediate that is not itself self-signed must still
        // terminate the chain — Go's `Roots:` semantics. Without
        // PARTIAL_CHAIN the lookup keeps walking to a root that was never
        // sent and fails with "unable to get issuer certificate".
        // TRUSTED_FIRST is already the client default, but the partial-chain
        // check relies on it (the store copy of the pinned cert must be
        // preferred over the presented one), so set it explicitly.
        param.set_flags(X509VerifyFlags::PARTIAL_CHAIN | X509VerifyFlags::TRUSTED_FIRST);
        // A client `SSL_CTX` verifies with purpose `sslserver` by default;
        // this hand-built context must match that so a cert minted by the
        // pinned CA but unusable for server auth (e.g. a clientAuth-only
        // EKU) is rejected. boring's safe bindings omit `set_purpose`, so
        // call it through boring-sys — the same vendored BoringSSL boring
        // itself links.
        // SAFETY: `param` is the live `X509_VERIFY_PARAM` owned by this
        // context; the call only writes a scalar field on it.
        if unsafe {
            boring_sys::X509_VERIFY_PARAM_set_purpose(
                param.as_ptr(),
                boring_sys::X509_PURPOSE_SSL_SERVER,
            )
        } != 1
        {
            return Err(boring::error::ErrorStack::get());
        }
        // Exact parity with `X509_STORE_CTX_set_default("ssl_server")`,
        // which sets purpose AND trust; trust only matters for certs
        // carrying aux-trust entries (never on the wire), but set it
        // anyway so the param is identical to the normal client path.
        // SAFETY: same live `X509_VERIFY_PARAM`, scalar field write.
        if unsafe {
            boring_sys::X509_VERIFY_PARAM_set_trust(
                param.as_ptr(),
                boring_sys::X509_TRUST_SSL_SERVER,
            )
        } != 1
        {
            return Err(boring::error::ErrorStack::get());
        }
        param.set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
        // IP literals must go through `set_ip`: `set_host` compares them
        // as DNS names and never matches an iPAddress SAN.
        match check_name.parse::<std::net::IpAddr>() {
            Ok(ip) => param.set_ip(ip)?,
            Err(_) => param.set_host(check_name)?,
        }
        ctx.verify_cert()
    })?;
    if ok {
        Ok(())
    } else {
        Err(boring::error::ErrorStack::get())
    }
}

/// BoringSSL's `SSL_set1_ech_config_list` accepts syntactically valid
/// `ECHConfigList`s whose entries it cannot offer (unsupported KEM/AEAD,
/// invalid `public_name`, unknown mandatory extensions) and silently falls
/// back to a cleartext ClientHello (`boring-sys 5.2` does not yet expose
/// `SSL_set_reject_unusable_ech_config`). Refuse those lists eagerly at
/// construction and `retry_configs` rotation, mirroring BoringSSL's
/// `encrypted_client_hello.cc` (`parse_ech_config` + `ssl_select_ech_config`:
/// X25519 + HKDF-SHA256 + AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305).
fn ensure_ech_config_list_usable(bytes: &[u8]) -> Result<()> {
    match ech_config_list_support(bytes) {
        EchListSupport::Usable => Ok(()),
        EchListSupport::Malformed => Err(TransportError::Config(
            "ech: ECHConfigList is malformed; refusing to send a cleartext ClientHello".into(),
        )),
        EchListSupport::Unsupported => Err(TransportError::Config(
            "ech: ECHConfigList has no HPKE suite or usable config this client can offer; refusing to send a cleartext ClientHello".into(),
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EchListSupport {
    Usable,
    Malformed,
    Unsupported,
}

fn ech_config_list_support(bytes: &[u8]) -> EchListSupport {
    let Some((list_len, rest)) = take_u16(bytes) else {
        return EchListSupport::Malformed;
    };
    if list_len == 0 || rest.len() != list_len {
        return EchListSupport::Malformed;
    }
    let mut rest = rest;
    let mut usable = false;
    while !rest.is_empty() {
        let Some((version, after_version)) = take_u16(rest) else {
            return EchListSupport::Malformed;
        };
        let Some((contents_len, after_len)) = take_u16(after_version) else {
            return EchListSupport::Malformed;
        };
        if after_len.len() < contents_len {
            return EchListSupport::Malformed;
        }
        let (contents, next) = after_len.split_at(contents_len);
        rest = next;
        if version != 0xfe0d {
            continue;
        }
        match ech_contents_supported(contents) {
            EchListSupport::Usable => usable = true,
            EchListSupport::Unsupported => {}
            EchListSupport::Malformed => return EchListSupport::Malformed,
        }
    }
    if usable {
        EchListSupport::Usable
    } else {
        EchListSupport::Unsupported
    }
}

fn ech_contents_supported(bytes: &[u8]) -> EchListSupport {
    let Some((_config_id, rest)) = take_u8(bytes) else {
        return EchListSupport::Malformed;
    };
    let Some((kem, rest)) = take_u16(rest) else {
        return EchListSupport::Malformed;
    };
    let Some((pk_len, rest)) = take_u16(rest) else {
        return EchListSupport::Malformed;
    };
    if pk_len == 0 {
        return EchListSupport::Malformed;
    }
    let Some((_pk, rest)) = take_bytes(rest, pk_len) else {
        return EchListSupport::Malformed;
    };
    let Some((suites_len, rest)) = take_u16(rest) else {
        return EchListSupport::Malformed;
    };
    if suites_len < 4 || suites_len % 4 != 0 {
        return EchListSupport::Malformed;
    }
    let Some((suites, rest)) = take_bytes(rest, suites_len) else {
        return EchListSupport::Malformed;
    };
    let Some((_max_name, rest)) = take_u8(rest) else {
        return EchListSupport::Malformed;
    };
    let Some((name_len, rest)) = take_u8(rest) else {
        return EchListSupport::Malformed;
    };
    if name_len == 0 {
        return EchListSupport::Malformed;
    }
    let Some((public_name, rest)) = take_bytes(rest, name_len) else {
        return EchListSupport::Malformed;
    };
    let Some((ext_len, rest)) = take_u16(rest) else {
        return EchListSupport::Malformed;
    };
    let Some((mut ext_rest, rest)) = take_bytes(rest, ext_len) else {
        return EchListSupport::Malformed;
    };
    if !rest.is_empty() {
        return EchListSupport::Malformed;
    }
    // Mirror BoringSSL `parse_ech_config`: validate extension framing (malformed
    // is a decode error) and skip any config with a mandatory unknown extension
    // (high bit `0x8000` set — BoringSSL currently implements no ECH extensions).
    let mut has_mandatory_extension = false;
    while !ext_rest.is_empty() {
        let Some((ext_type, after_type)) = take_u16(ext_rest) else {
            return EchListSupport::Malformed;
        };
        let Some((body_len, after_len)) = take_u16(after_type) else {
            return EchListSupport::Malformed;
        };
        let Some((_body, next)) = take_bytes(after_len, body_len) else {
            return EchListSupport::Malformed;
        };
        if (ext_type & 0x8000) != 0 {
            has_mandatory_extension = true;
        }
        ext_rest = next;
    }
    if has_mandatory_extension || !is_valid_ech_public_name(public_name) {
        return EchListSupport::Unsupported;
    }
    let suite_ok = suites.as_chunks::<4>().0.iter().any(|suite| {
        let kdf = u16::from_be_bytes([suite[0], suite[1]]);
        let aead = u16::from_be_bytes([suite[2], suite[3]]);
        // Match BoringSSL `kSupportedAEADs`: AES-128-GCM (0x0001),
        // AES-256-GCM (0x0002), ChaCha20-Poly1305 (0x0003).
        kdf == 0x0001 && matches!(aead, 0x0001..=0x0003)
    });
    if kem == 0x0020 && pk_len == 32 && suite_ok {
        EchListSupport::Usable
    } else {
        EchListSupport::Unsupported
    }
}

/// Mirror BoringSSL's `ssl_is_valid_ech_public_name` (RFC 9849 §4 / RFC 5890
/// LDH labels, no leading/trailing dot, final label neither decimal nor `0x`
/// hex).
fn is_valid_ech_public_name(public_name: &[u8]) -> bool {
    if public_name.is_empty() {
        return false;
    }
    let mut last: &[u8] = &[];
    for label in public_name.split(|&b| b == b'.') {
        if label.is_empty()
            || label.len() > 63
            || label[0] == b'-'
            || label[label.len() - 1] == b'-'
            || !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
        last = label;
    }
    let is_decimal = !last.is_empty() && last.iter().all(u8::is_ascii_digit);
    let is_hex = last.len() >= 2
        && last[0] == b'0'
        && (last[1] == b'x' || last[1] == b'X')
        && last[2..].iter().all(u8::is_ascii_hexdigit);
    !is_decimal && !is_hex
}

fn take_u8(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    Some((usize::from(first), rest))
}

fn take_u16(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (prefix, rest) = take_bytes(bytes, 2)?;
    Some((u16::from_be_bytes([prefix[0], prefix[1]]) as usize, rest))
}

fn take_bytes(bytes: &[u8], len: usize) -> Option<(&[u8], &[u8])> {
    if bytes.len() < len {
        None
    } else {
        Some(bytes.split_at(len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::TlsLayer;
    use crate::Transport as _;

    fn same_ctx(a: &SharedConnector, b: &SharedConnector) -> bool {
        std::ptr::eq(a.connector.context(), b.connector.context())
    }

    /// Same (fingerprint, curves, alpn, skip_cert_verify, system-roots bit)
    /// → same shared `SSL_CTX`; different key → different context;
    /// uncacheable configs bypass the cache.
    #[test]
    fn boring_connector_is_shared_per_key() {
        let a = shared_connector(&TlsConfig::new("a.example"), false).expect("build a");
        let b = shared_connector(&TlsConfig::new("b.example"), false).expect("build b");
        assert!(
            same_ctx(&a, &b),
            "same key (no fingerprint, no alpn, no skip-verify) must share one SSL_CTX"
        );

        let alpn = shared_connector(
            &TlsConfig {
                alpn: vec!["h2".into()],
                ..TlsConfig::new("c.example")
            },
            false,
        )
        .expect("build alpn");
        assert!(
            !same_ctx(&a, &alpn),
            "different alpn must build a distinct SSL_CTX"
        );

        let fp = shared_connector(
            &TlsConfig {
                fingerprint: Some("chrome".into()),
                ..TlsConfig::new("d.example")
            },
            false,
        )
        .expect("build fp");
        assert!(
            !same_ctx(&a, &fp),
            "fingerprint must build a distinct SSL_CTX"
        );
        let fp2 = shared_connector(
            &TlsConfig {
                fingerprint: Some("chrome".into()),
                ..TlsConfig::new("e.example")
            },
            false,
        )
        .expect("build fp2");
        assert!(
            same_ctx(&fp, &fp2),
            "same fingerprint must share the SSL_CTX"
        );

        let curves = shared_connector(
            &TlsConfig {
                curves: Some("X25519:P-256:P-384".into()),
                ..TlsConfig::new("g.example")
            },
            false,
        )
        .expect("build curves");
        assert!(
            !same_ctx(&a, &curves),
            "explicit curves must build a distinct SSL_CTX"
        );
        let curves2 = shared_connector(
            &TlsConfig {
                curves: Some("P-256:X25519".into()),
                ..TlsConfig::new("h.example")
            },
            false,
        )
        .expect("build curves2");
        assert!(
            !same_ctx(&curves, &curves2),
            "different curves lists must build distinct SSL_CTXs"
        );

        let skip = shared_connector(
            &TlsConfig {
                skip_cert_verify: true,
                ..TlsConfig::new("f.example")
            },
            false,
        )
        .expect("build skip");
        assert!(
            !same_ctx(&a, &skip),
            "skip_cert_verify must build a distinct SSL_CTX"
        );

        // `random` draws a profile per construction — never shared.
        let r1 = shared_connector(
            &TlsConfig {
                fingerprint: Some("random".into()),
                ..TlsConfig::new("g.example")
            },
            false,
        )
        .expect("build r1");
        let r2 = shared_connector(
            &TlsConfig {
                fingerprint: Some("random".into()),
                ..TlsConfig::new("h.example")
            },
            false,
        )
        .expect("build r2");
        assert!(!same_ctx(&r1, &r2), "random fingerprint must not be cached");

        // Re-asking for an existing key hits the cache.
        let a2 = shared_connector(&TlsConfig::new("i.example"), false).expect("build a2");
        assert!(same_ctx(&a, &a2));
    }

    /// Mozilla-only and system-roots connectors must never share an
    /// `SSL_CTX`, in either warm-up order — otherwise outbound TLS and
    /// opted-in internal HTTPS would reuse each other's trust store.
    #[test]
    fn connector_key_distinguishes_system_roots_either_order() {
        let mozilla_first =
            shared_connector(&TlsConfig::new("sysca-a.example"), false).expect("mozilla first");
        let system_after = shared_connector(&TlsConfig::new("sysca-a.example"), true)
            .expect("system after mozilla");
        assert!(
            !same_ctx(&mozilla_first, &system_after),
            "mozilla-then-system must not reuse the Mozilla-only SSL_CTX"
        );

        let system_first =
            shared_connector(&TlsConfig::new("sysca-b.example"), true).expect("system first");
        let mozilla_after = shared_connector(&TlsConfig::new("sysca-b.example"), false)
            .expect("mozilla after system");
        assert!(
            !same_ctx(&system_first, &mozilla_after),
            "system-then-mozilla must not reuse the system-roots SSL_CTX"
        );

        assert!(
            same_ctx(&mozilla_first, &mozilla_after),
            "mozilla-only slots still share across warm-up order"
        );
        assert!(
            same_ctx(&system_after, &system_first),
            "system-roots slots still share across warm-up order"
        );
    }

    /// Nonempty `additional_roots` must bypass the cache even when the
    /// system-roots bit matches — the bit is not a hash of the extra DERs.
    #[test]
    fn additional_roots_bypass_connector_cache() {
        let ca = make_cert("cache-bypass CA", &CA, None).0.to_der().unwrap();
        let cfg = |sni: &str| TlsConfig {
            additional_roots: vec![ca.clone()],
            ..TlsConfig::new(sni)
        };
        let a = shared_connector(&cfg("a.example"), false).expect("a mozilla");
        let b = shared_connector(&cfg("b.example"), false).expect("b mozilla");
        assert!(
            !same_ctx(&a, &b),
            "nonempty additional_roots must not share an SSL_CTX"
        );

        let c = shared_connector(&cfg("c.example"), true).expect("c system");
        let d = shared_connector(&cfg("d.example"), true).expect("d system");
        assert!(
            !same_ctx(&c, &d),
            "nonempty additional_roots must stay uncached with system roots too"
        );
        assert!(!same_ctx(&a, &c));
    }

    #[test]
    fn native_root_parse_keeps_usable_anchors() {
        let good = make_cert("parse CA", &CA, None).0.to_der().unwrap();
        let (usable, failed) = parse_native_der_anchors([&good[..], b"not-a-cert", &good[..]]);
        assert_eq!(failed, 1, "garbage DER must count as a parse failure");
        assert_eq!(
            usable.len(),
            2,
            "valid anchors must be kept when a sibling fails to parse"
        );
    }

    /// Unversioned Chrome, Firefox, Safari, iOS and Edge lead with the
    /// hybrid share. Version-pinned parrots and Android stay classical.
    /// `random` draws chrome, safari, ios and firefox, so every draw is hybrid.
    #[test]
    fn named_profiles_hybrid_pq_groups() {
        for (name, hybrid) in [
            ("chrome", true),
            ("chrome120", false),
            ("firefox", true),
            ("firefox120", false),
            ("safari", true),
            ("safari16", false),
            ("ios", true),
            ("ios14", false),
            ("android", false),
            ("edge", true),
            ("edge85", false),
        ] {
            let p = resolve_named_fingerprint(name).expect("named profile");
            let curves = p.curves_list;
            let upper = curves.to_ascii_uppercase();
            let offers = upper.contains("MLKEM") || upper.contains("KYBER");
            assert_eq!(offers, hybrid, "{name} curves {curves}");
            if hybrid {
                assert!(
                    curves.starts_with("X25519MLKEM768:"),
                    "{name} must lead with the hybrid group, got {curves}"
                );
            }
        }
        assert!(CHROME.curves_list.starts_with("X25519MLKEM768:"));
        assert!(FIREFOX.curves_list.starts_with("X25519MLKEM768:"));
        assert!(SAFARI.curves_list.starts_with("X25519MLKEM768:"));
        assert!(IOS.curves_list.starts_with("X25519MLKEM768:"));
        assert!(EDGE.curves_list.starts_with("X25519MLKEM768:"));
        assert!(!ANDROID.curves_list.to_ascii_uppercase().contains("MLKEM"));
    }

    #[test]
    fn strip_hybrid_pq_groups_keeps_the_classical_tail() {
        assert_eq!(
            strip_hybrid_pq_groups("X25519MLKEM768:X25519:P-256:P-384:P-521"),
            "X25519:P-256:P-384:P-521"
        );
        assert_eq!(
            strip_hybrid_pq_groups("P-256:X25519"),
            "P-256:X25519",
            "a classical list is unchanged, including Android's order"
        );
        assert_eq!(
            strip_hybrid_pq_groups("X25519MLKEM768:P256Kyber768Draft00"),
            CLASSIC_CURVES_PIN,
            "a list of only hybrid groups falls back to the classical pin"
        );
    }

    #[test]
    fn strip_hybrid_pq_does_not_share_a_context_with_the_offering_profile() {
        let offering = TlsConfig {
            fingerprint: Some("chrome".into()),
            skip_cert_verify: true,
            ..TlsConfig::new("example.com")
        };
        let stripped = TlsConfig {
            strip_hybrid_pq: true,
            ..offering.clone()
        };
        let offered = shared_connector(&offering, false).expect("offering chrome");
        let without = shared_connector(&stripped, false).expect("stripped chrome");
        assert!(
            !same_ctx(&offered, &without),
            "stripping the hybrid group must not reuse the offering SSL_CTX"
        );
    }

    /// Issue #701: `server: "[::1]"` propagated as the default SNI /
    /// verification name must arrive unbracketed — SNI cannot carry an IP
    /// literal (RFC 6066 §3) and the bracketed string would take the
    /// DNS-name verify path instead of `set_ip`/`iPAddress` SAN.
    /// A bracketed non-IP stays verbatim: stripping could mint a valid
    /// name out of one the operator never typed.
    #[test]
    fn boring_inner_unbrackets_ip_literal_names() {
        let inner = BoringInner::new(&TlsConfig::new("[::1]")).expect("build");
        assert_eq!(inner.server_name, "::1");

        // `verify_name` (name-cert-verify) gets the same fold.
        let inner = BoringInner::new(&TlsConfig {
            verify_name: Some("[2001:db8::1]".into()),
            ..TlsConfig::new("example.com")
        })
        .expect("build");
        assert_eq!(inner.verify_name.as_deref(), Some("2001:db8::1"));

        let inner = BoringInner::new(&TlsConfig::new("[foo]")).expect("build");
        assert_eq!(inner.server_name, "[foo]", "non-IP bracket stays verbatim");
    }

    #[test]
    fn unbracket_ip_literal_table() {
        // Only a fully-bracketed IP literal folds; everything else —
        // malformed brackets, non-IP content, fused ports, zone IDs —
        // stays verbatim.
        for (input, want) in [
            ("[::1]", "::1"),
            ("[1.2.3.4]", "1.2.3.4"),
            ("::1", "::1"),
            ("example.com", "example.com"),
            ("[]", "[]"),
            ("[foo]", "[foo]"),
            ("[[::1]]", "[[::1]]"),
            ("[::1]x", "[::1]x"),
            ("[::1]:443", "[::1]:443"),
            ("[fe80::1%eth0]", "[fe80::1%eth0]"),
        ] {
            assert_eq!(unbracket_ip_literal(input), want, "{input}");
        }
    }

    /// Issue #701, wire-level: with `sni: "[::1]"` the client must (a)
    /// omit SNI on the wire — RFC 6066 §3 forbids IP literals — and (b)
    /// verify the peer leaf against its `iPAddress` SAN. Pre-fix both
    /// failed: the bracketed string was sent as SNI and compared as a
    /// DNS name.
    #[tokio::test]
    async fn bracketed_ip_sni_omits_sni_and_verifies_ip_san() {
        let (ca, ca_key) = make_cert("Test CA", &CA, None);
        let (leaf, leaf_key) = make_cert(
            "v6 loopback",
            &CertOpts {
                ips: &["::1"],
                ..CertOpts::DEFAULT
            },
            Some(("Test CA", &ca, &ca_key)),
        );

        let mut builder =
            boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls())
                .expect("acceptor");
        builder.set_certificate(&leaf).unwrap();
        builder.set_private_key(&leaf_key).unwrap();
        let acceptor = builder.build();

        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = tokio_boring::accept(&acceptor, tcp)
                .await
                .expect("server handshake");
            stream
                .ssl()
                .servername(boring::ssl::NameType::HOST_NAME)
                .map(str::to_owned)
        });

        let cfg = TlsConfig {
            additional_roots: vec![ca.to_der().unwrap()],
            ..TlsConfig::new("[::1]")
        };
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        BoringInner::new(&cfg)
            .expect("build")
            .connect_typed(tcp)
            .await
            .unwrap_or_else(|_| panic!("client must verify ::1 against the iPAddress SAN"));
        assert_eq!(
            server.await.unwrap(),
            None,
            "an IP literal must not be sent as SNI"
        );
    }

    /// Knobs for `make_cert` — keep the common leaf case terse.
    struct CertOpts<'a> {
        /// CA:TRUE + keyCertSign/crlSign.
        is_ca: bool,
        /// dNSName SANs.
        dns: &'a [&'a str],
        /// iPAddress SANs ("127.0.0.1", "::1", …).
        ips: &'a [&'a str],
        /// ExtendedKeyUsage carrying only clientAuth — a cert the issuer
        /// minted for client use; the sslserver purpose check must reject
        /// it on a server handshake.
        client_auth_eku: bool,
    }

    /// Generate a throwaway cert for the CA-pin path. `issuer` is the
    /// issuer's (CN, cert, key) and signs the new cert (None →
    /// self-signed).
    fn make_cert(
        cn: &str,
        opts: &CertOpts<'_>,
        issuer: Option<(
            &str,
            &boring::x509::X509,
            &boring::pkey::PKey<boring::pkey::Private>,
        )>,
    ) -> (
        boring::x509::X509,
        boring::pkey::PKey<boring::pkey::Private>,
    ) {
        use boring::{
            asn1::{Asn1Integer, Asn1Time},
            bn::BigNum,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            nid::Nid,
            pkey::PKey,
            x509::{
                extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName},
                X509Name, X509,
            },
        };
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut name_b = X509Name::builder().unwrap();
        name_b.append_entry_by_text("CN", cn).unwrap();
        let subject = name_b.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(7).unwrap()).unwrap();
        b.set_serial_number(&serial).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_subject_name(&subject).unwrap();
        let (issuer_cn, issuer_key, issuer_cert) = match issuer {
            Some((icn, cert, k)) => (icn, k, Some(cert)),
            None => (cn, &key, None),
        };
        let mut issuer_b = X509Name::builder().unwrap();
        issuer_b.append_entry_by_text("CN", issuer_cn).unwrap();
        let issuer_name = issuer_b.build();
        b.set_issuer_name(&issuer_name).unwrap();
        if opts.is_ca {
            b.append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            b.append_extension(
                &KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        } else {
            let mut san = SubjectAlternativeName::new();
            for name in opts.dns {
                san.dns(name);
            }
            for ip in opts.ips {
                san.ip(ip);
            }
            let ctx = b.x509v3_context(issuer_cert.map(|c| &**c), None);
            b.append_extension(&san.build(&ctx).unwrap()).unwrap();
            if opts.client_auth_eku {
                b.append_extension(&ExtendedKeyUsage::new().client_auth().build().unwrap())
                    .unwrap();
            }
        }
        b.sign(issuer_key, MessageDigest::sha256()).unwrap();
        (b.build(), key)
    }

    fn chain_of(certs: Vec<boring::x509::X509>) -> boring::stack::Stack<boring::x509::X509> {
        let mut chain = boring::stack::Stack::new().unwrap();
        for c in certs {
            chain.push(c).unwrap();
        }
        chain
    }

    impl CertOpts<'_> {
        const DEFAULT: Self = CertOpts {
            is_ca: false,
            dns: &[],
            ips: &[],
            client_auth_eku: false,
        };
    }

    const CA: CertOpts<'static> = CertOpts {
        is_ca: true,
        ..CertOpts::DEFAULT
    };

    fn push_test_native_root(cert: &boring::x509::X509) {
        TEST_EXTRA_NATIVE_ROOTS
            .lock()
            .expect("test native roots poisoned")
            .push(cert.clone());
    }

    /// Distinct from the empty-curves slot cache-key tests populate, so
    /// the store is built after `push_test_native_root` rather than
    /// reused from a Mozilla+OS snapshot that lacks the private CA.
    fn system_ca_handshake_config(sni: &str) -> TlsConfig {
        TlsConfig {
            curves: Some("X25519:P-256".into()),
            ..TlsConfig::new(sni)
        }
    }

    async fn spawn_tls_once(
        leaf: boring::x509::X509,
        key: boring::pkey::PKey<boring::pkey::Private>,
    ) -> std::net::SocketAddr {
        let mut builder =
            boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls())
                .expect("acceptor");
        builder.set_certificate(&leaf).unwrap();
        builder.set_private_key(&key).unwrap();
        let acceptor = builder.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = tokio_boring::accept(&acceptor, tcp).await;
                });
            }
        });
        addr
    }

    async fn handshake(layer: &TlsLayer, addr: std::net::SocketAddr) -> Result<()> {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        layer.connect(Box::new(tcp)).await.map(|_| ())
    }

    /// An unfingerprinted client must negotiate BoringSSL's default hybrid
    /// group, and the handshake debug line must name it. `current_thread`
    /// keeps the subscriber on the task that emits the log.
    #[tokio::test(flavor = "current_thread")]
    async fn default_handshake_logs_x25519mlkem768() {
        let (leaf, leaf_key) = make_cert(
            "localhost",
            &CertOpts {
                dns: &["localhost"],
                ..CertOpts::DEFAULT
            },
            None,
        );
        let addr = spawn_tls_once(leaf, leaf_key).await;
        let layer = TlsLayer::new(&TlsConfig {
            skip_cert_verify: true,
            ..TlsConfig::new("localhost")
        })
        .expect("default client");

        // Prevent parallel test threads running without a subscriber from
        // caching `Interest::never` on the handshake `debug!` callsite before
        // this scoped subscriber is installed (same pattern as meow-config's
        // `install_global_discard_subscriber`).
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .with_ansi(false)
                .with_max_level(tracing::Level::DEBUG)
                .finish(),
        );
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let captured = Arc::clone(&buf);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || LogBuf(Arc::clone(&captured)))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        handshake(&layer, addr)
            .await
            .expect("default groups must complete against mozilla_intermediate_v5");
        drop(_guard);

        let text = String::from_utf8(buf.lock().expect("log buf").clone()).expect("utf-8 log");
        assert!(
            text.contains("boring TLS handshake complete"),
            "handshake log missing: {text}"
        );
        assert!(
            text.contains("X25519MLKEM768"),
            "negotiated group was not the hybrid default: {text}"
        );
    }

    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buf").extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Private-CA leaf: Mozilla-only rejects; system-roots (with the CA
    /// in the native extras) accepts. Both warm-up orders, plus a
    /// hostname mismatch and an untrusted CA, still fail.
    #[tokio::test]
    async fn system_roots_trust_native_ca_without_skipping_verify() {
        let (ca, ca_key) = make_cert("native-test CA", &CA, None);
        push_test_native_root(&ca);
        let (leaf, leaf_key) = make_cert(
            "localhost",
            &CertOpts {
                dns: &["localhost"],
                ..CertOpts::DEFAULT
            },
            Some(("native-test CA", &ca, &ca_key)),
        );
        let addr = spawn_tls_once(leaf, leaf_key).await;
        let cfg = system_ca_handshake_config("localhost");

        // Mozilla first, then system roots.
        let mozilla = TlsLayer::new(&cfg).expect("mozilla layer");
        let mozilla_err = handshake(&mozilla, addr).await.expect_err("mozilla-only");
        let mozilla_msg = mozilla_err.to_string();
        assert!(
            mozilla_msg.contains("tls")
                || mozilla_msg.contains("handshake")
                || mozilla_msg.contains("certificate"),
            "mozilla-only error should mention TLS: {mozilla_msg}"
        );

        let system = TlsLayer::with_system_roots(&cfg).expect("system layer");
        handshake(&system, addr)
            .await
            .expect("native CA must be trusted with system roots");

        // System-roots already warm: a fresh Mozilla layer must still reject.
        let mozilla_again = TlsLayer::new(&cfg).expect("mozilla again");
        assert!(
            handshake(&mozilla_again, addr).await.is_err(),
            "warming the system-roots slot must not poison Mozilla-only"
        );
        let system_again = TlsLayer::with_system_roots(&cfg).expect("system again");
        handshake(&system_again, addr)
            .await
            .expect("system-roots slot still trusts the native CA");

        // Wrong hostname, same CA.
        let (wrong_leaf, wrong_key) = make_cert(
            "wrong.example",
            &CertOpts {
                dns: &["wrong.example"],
                ..CertOpts::DEFAULT
            },
            Some(("native-test CA", &ca, &ca_key)),
        );
        let wrong_addr = spawn_tls_once(wrong_leaf, wrong_key).await;
        assert!(
            handshake(&system, wrong_addr).await.is_err(),
            "hostname mismatch must fail even with the native CA trusted"
        );

        // Matching hostname, untrusted CA.
        let (other_ca, other_key) = make_cert("other CA", &CA, None);
        let (untrusted, untrusted_key) = make_cert(
            "localhost",
            &CertOpts {
                dns: &["localhost"],
                ..CertOpts::DEFAULT
            },
            Some(("other CA", &other_ca, &other_key)),
        );
        let untrusted_addr = spawn_tls_once(untrusted, untrusted_key).await;
        assert!(
            handshake(&system, untrusted_addr).await.is_err(),
            "a CA absent from the native snapshot must fail"
        );
    }

    /// `FingerprintVerifier` i>0 arm: pinning a CA cert accepts a leaf
    /// that chains to it and matches the check name; a name mismatch or
    /// unrelated issuer must fail.
    #[test]
    fn cert_pin_nonleaf_verifies_leaf_under_pinned_ca() {
        let (ca, ca_key) = make_cert("Test CA", &CA, None);
        let (leaf, _leaf_key) = make_cert(
            "srv.example.com",
            &CertOpts {
                dns: &["srv.example.com"],
                ..CertOpts::DEFAULT
            },
            Some(("Test CA", &ca, &ca_key)),
        );
        let chain = chain_of(vec![leaf, ca.clone()]);

        verify_leaf_under_pinned_cert(&chain, 1, "srv.example.com")
            .expect("leaf chaining to the pinned CA must verify");
        assert!(
            verify_leaf_under_pinned_cert(&chain, 1, "other.example.com").is_err(),
            "DNS name mismatch must fail"
        );

        // A leaf not issued by the pinned CA must fail.
        let (rogue_ca, rogue_key) = make_cert("Rogue CA", &CA, None);
        let (rogue_leaf, _) = make_cert(
            "srv.example.com",
            &CertOpts {
                dns: &["srv.example.com"],
                ..CertOpts::DEFAULT
            },
            Some(("Rogue CA", &rogue_ca, &rogue_key)),
        );
        let rogue_chain = chain_of(vec![rogue_leaf, ca]);
        assert!(
            verify_leaf_under_pinned_cert(&rogue_chain, 1, "srv.example.com").is_err(),
            "leaf not issued by the pinned CA must fail"
        );
    }

    /// A pinned intermediate that is *not* self-signed must still anchor
    /// the chain (PARTIAL_CHAIN): the server sends leaf + intermediate,
    /// the real root is never on the wire.
    #[test]
    fn cert_pin_nonleaf_verifies_under_unsent_root() {
        let (root, root_key) = make_cert("Root CA", &CA, None);
        let (inter, inter_key) =
            make_cert("Intermediate CA", &CA, Some(("Root CA", &root, &root_key)));
        let (leaf, _) = make_cert(
            "srv.example.com",
            &CertOpts {
                dns: &["srv.example.com"],
                ..CertOpts::DEFAULT
            },
            Some(("Intermediate CA", &inter, &inter_key)),
        );
        let chain = chain_of(vec![leaf, inter]);
        verify_leaf_under_pinned_cert(&chain, 1, "srv.example.com")
            .expect("pinning a non-self-signed intermediate must verify via PARTIAL_CHAIN");
    }

    /// The sslserver purpose: a leaf the pinned CA minted for *client*
    /// use (clientAuth-only EKU) must not pass as a server certificate.
    #[test]
    fn cert_pin_nonleaf_rejects_client_auth_only_eku() {
        let (ca, ca_key) = make_cert("Test CA", &CA, None);
        let (leaf, _) = make_cert(
            "srv.example.com",
            &CertOpts {
                dns: &["srv.example.com"],
                client_auth_eku: true,
                ..CertOpts::DEFAULT
            },
            Some(("Test CA", &ca, &ca_key)),
        );
        let chain = chain_of(vec![leaf, ca]);
        assert!(
            verify_leaf_under_pinned_cert(&chain, 1, "srv.example.com").is_err(),
            "clientAuth-only EKU must fail the sslserver purpose check"
        );
    }

    /// IP-literal check names verify against iPAddress SANs via `set_ip`,
    /// for both v4 and v6; a mismatched IP must still fail.
    #[test]
    fn cert_pin_nonleaf_verifies_ip_san() {
        let (ca, ca_key) = make_cert("Test CA", &CA, None);
        let (leaf4, _) = make_cert(
            "v4",
            &CertOpts {
                ips: &["127.0.0.1"],
                ..CertOpts::DEFAULT
            },
            Some(("Test CA", &ca, &ca_key)),
        );
        let (leaf6, _) = make_cert(
            "v6",
            &CertOpts {
                ips: &["::1"],
                ..CertOpts::DEFAULT
            },
            Some(("Test CA", &ca, &ca_key)),
        );
        let chain4 = chain_of(vec![leaf4, ca.clone()]);
        let chain6 = chain_of(vec![leaf6, ca]);
        verify_leaf_under_pinned_cert(&chain4, 1, "127.0.0.1")
            .expect("IPv4 SAN must match an IP check_name");
        verify_leaf_under_pinned_cert(&chain6, 1, "::1")
            .expect("IPv6 SAN must match an IP check_name");
        assert!(
            verify_leaf_under_pinned_cert(&chain4, 1, "127.0.0.2").is_err(),
            "a different IP must fail"
        );
        // An iPAddress SAN does not satisfy a DNS check_name.
        assert!(
            verify_leaf_under_pinned_cert(&chain4, 1, "localhost").is_err(),
            "DNS name against an IP-only SAN must fail"
        );
    }

    /// The leaf-pin arm (`i == 0`) accepts the leaf as-pinned — no chain,
    /// name or purpose check. Keep it distinct from the CA-pin semantics
    /// above: pinning the leaf is an identity check.
    #[test]
    fn cert_pin_leaf_accepts_as_pinned() {
        let (leaf, _) = make_cert("srv.example.com", &CertOpts::DEFAULT, None);
        let pin: [u8; 32] = leaf
            .digest(boring::hash::MessageDigest::sha256())
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let chain = chain_of(vec![leaf]);
        pinned_chain_decision(&chain, &pin, "unrelated.example.com")
            .expect("pinning the leaf must accept it regardless of check_name");
        let wrong = [0u8; 32];
        assert!(
            pinned_chain_decision(&chain, &wrong, "srv.example.com").is_err(),
            "a pin matching nothing in the chain must fail"
        );
        // A one-byte-off pin must still fail — guards a prefix/truncated
        // compare in `pinned_chain_decision`.
        let mut near_miss = pin;
        near_miss[31] ^= 0xff;
        assert!(
            pinned_chain_decision(&chain, &near_miss, "srv.example.com").is_err(),
            "a pin differing only in the last byte must fail"
        );
    }

    fn sha256(cert: &boring::x509::X509) -> [u8; 32] {
        cert.digest(boring::hash::MessageDigest::sha256())
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap()
    }

    /// The non-leaf dispatch leg: a pin matching `chain[1]` must route
    /// through `verify_leaf_under_pinned_cert` — including the name check
    /// the leaf arm skips.
    #[test]
    fn cert_pin_nonleaf_dispatch_runs_full_verify() {
        let (ca, ca_key) = make_cert("Test CA", &CA, None);
        let (leaf, _) = make_cert(
            "srv.example.com",
            &CertOpts {
                dns: &["srv.example.com"],
                ..CertOpts::DEFAULT
            },
            Some(("Test CA", &ca, &ca_key)),
        );
        let pin = sha256(&ca);
        let chain = chain_of(vec![leaf, ca]);
        pinned_chain_decision(&chain, &pin, "srv.example.com")
            .expect("pinning the CA must verify the leaf under it");
        assert!(
            pinned_chain_decision(&chain, &pin, "other.example.com").is_err(),
            "non-leaf pin must still enforce the name check"
        );
    }

    /// Depth-2 pin: `leaf -> inter -> root`, pin the root. The
    /// `skip(1).take(pin_idx)` slice must hand both intermediates to the
    /// verifier as untrusted.
    #[test]
    fn cert_pin_depth2_verifies_through_intermediate() {
        let (root, root_key) = make_cert("Test Root", &CA, None);
        let (inter, inter_key) =
            make_cert("Test Inter", &CA, Some(("Test Root", &root, &root_key)));
        let (leaf, _) = make_cert(
            "srv.example.com",
            &CertOpts {
                dns: &["srv.example.com"],
                ..CertOpts::DEFAULT
            },
            Some(("Test Inter", &inter, &inter_key)),
        );
        let pin = sha256(&root);
        let chain = chain_of(vec![leaf, inter, root]);
        pinned_chain_decision(&chain, &pin, "srv.example.com")
            .expect("pinning the root at depth 2 must verify leaf via the intermediate");
    }

    /// Roots pulled from the Mozilla store after a CA compromise, by the
    /// SHA-256 of their DER. Outbound TLS never consults the OS store, so
    /// the `webpki-root-certs` floor in the workspace `Cargo.toml` is the
    /// only thing that drops them from that path; this keeps a loosened
    /// floor from quietly trusting one again. Native roots (internal HTTPS
    /// opt-in) cannot suppress the distrust callback.
    const DISTRUSTED_ROOTS: &[(&str, &str)] = &[
        // eMudhra intermediate key compromise (Mozilla bug 2083449): the
        // EM DV/OV/EV TLS CA - G3B/G3C keys are recoverable from the
        // certificates, and they chain here through emSign Root TLS CA - G3.
        (
            "emSign ECC Root CA - G3",
            "86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B",
        ),
    ];

    #[test]
    fn distrusted_roots_stay_out_of_the_store() {
        let roots: Vec<[u8; 32]> = boring_roots().iter().map(sha256).collect();
        assert!(
            !roots.is_empty(),
            "the Mozilla root store must not be empty"
        );
        for (name, hex) in DISTRUSTED_ROOTS {
            let mut fp = [0u8; 32];
            for (i, byte) in fp.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
            assert!(
                !roots.contains(&fp),
                "{name} is distrusted but still in webpki-root-certs; \
                 raise the workspace floor"
            );
        }
    }

    // ── Client session resumption ────────────────────────────────────

    /// Loopback TLS server for the resumption tests: accept on an
    /// ephemeral port with a self-signed `cn` cert, then echo bytes until
    /// EOF.  The echo is load-bearing — BoringSSL delivers TLS 1.3
    /// NewSessionTickets as post-handshake messages, so only an actual
    /// `SSL_read` on the client pumps them into the new-session callback.
    async fn spawn_tls_echo_server(cn: &str) -> std::net::SocketAddr {
        spawn_tls_echo_server_with_leaf(cn).await.0
    }

    /// [`spawn_tls_echo_server`] plus the leaf certificate — tests that
    /// pin the server's cert need it to compute the expected SHA-256.
    async fn spawn_tls_echo_server_with_leaf(
        cn: &str,
    ) -> (std::net::SocketAddr, boring::x509::X509) {
        let (leaf, leaf_key) = make_cert(cn, &CertOpts::DEFAULT, None);
        let mut builder =
            boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls())
                .expect("acceptor");
        builder.set_certificate(&leaf).unwrap();
        builder.set_private_key(&leaf_key).unwrap();
        let acceptor = builder.build();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let Ok(mut tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 256];
                    loop {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if tls.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, leaf)
    }

    /// `connect_typed` plus one echoed byte — the round trip ingests the
    /// server's NewSessionTickets on the client side.
    async fn connect_pumped(
        inner: &BoringInner,
        addr: std::net::SocketAddr,
    ) -> tokio_boring::SslStream<tokio::net::TcpStream> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut stream = inner
            .connect_typed(tcp)
            .await
            .map_err(ConnectTypedError::into_transport)
            .expect("connect_typed");
        stream.write_all(b"x").await.unwrap();
        stream.read_exact(&mut [0u8; 1]).await.unwrap();
        stream
    }

    /// A skip-verify `BoringInner` on a private SNI partition — the
    /// session store is shared process-wide by every same-key ctx, and
    /// parallel tests on one SNI would hand each other tickets minted
    /// on different servers (each reject-decrypts the other's into a
    /// spurious full handshake).
    fn skip_verify_inner(sni: &str) -> BoringInner {
        BoringInner::new(&TlsConfig {
            skip_cert_verify: true,
            ..TlsConfig::new(sni)
        })
        .unwrap()
    }

    /// Tickets queued under `inner`'s own SNI — the store is shared
    /// across every same-key ctx in this test binary, so tests pick
    /// distinct SNIs to keep their partitions private.
    fn queued_tickets(inner: &BoringInner) -> usize {
        inner
            .ctx
            .sessions
            .lock()
            .unwrap()
            .iter()
            .filter(|(name, _)| name == &inner.server_name)
            .count()
    }

    /// A second connect to the same SNI must offer the cached ticket and
    /// come back `session_reused()` — proving both halves: the ctx's
    /// new-session callback deposited it, and `set_session` offered it.
    #[tokio::test]
    async fn boring_client_session_resumption_reuses_ticket() {
        let addr = spawn_tls_echo_server("localhost").await;
        let inner = skip_verify_inner("reuse-ticket.test");

        let s1 = connect_pumped(&inner, addr).await;
        assert!(
            !s1.ssl().session_reused(),
            "first connect must run a full handshake"
        );
        drop(s1);

        let s2 = connect_pumped(&inner, addr).await;
        assert!(
            s2.ssl().session_reused(),
            "second connect to the same SNI must resume via the cached ticket"
        );
    }

    /// A failed handshake invalidates every queued ticket for that SNI:
    /// the live server would happily resume the leftover ticket, so a
    /// full handshake on the next connect proves the store was emptied.
    /// A resumed connect after that proves resumption recovered.
    #[tokio::test]
    async fn boring_client_sessions_dropped_on_handshake_failure() {
        let addr = spawn_tls_echo_server("localhost").await;
        let inner = skip_verify_inner("dropped-on-fail.test");

        // Two successful connects: the first fills the store (BoringSSL
        // sends num_tickets = 2 per handshake), the second pops one and
        // resumes, re-filling it on its own post-handshake tickets.
        drop(connect_pumped(&inner, addr).await);
        let s2 = connect_pumped(&inner, addr).await;
        assert!(s2.ssl().session_reused(), "warm store must resume");
        drop(s2);
        let queued = queued_tickets(&inner);
        assert!(queued >= 2, "fixture must queue ≥2 tickets, got {queued}");

        // Black-hole peer: accepts TCP then drops — handshake fails.
        let black_hole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bh_addr = black_hole.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = black_hole.accept().await {
                drop(tcp);
            }
        });
        let tcp = tokio::net::TcpStream::connect(bh_addr).await.unwrap();
        assert!(
            inner.connect_typed(tcp).await.is_err(),
            "handshake against a dropped connection must fail"
        );
        assert_eq!(
            queued_tickets(&inner),
            0,
            "the failed handshake must invalidate the queued tickets"
        );

        // The live server still holds the old tickets' key — if one had
        // survived, this connect would resume.  A full handshake it is.
        let s3 = connect_pumped(&inner, addr).await;
        assert!(
            !s3.ssl().session_reused(),
            "no ticket may survive invalidation"
        );
        let s4 = connect_pumped(&inner, addr).await;
        assert!(
            s4.ssl().session_reused(),
            "the next connect must resume on the freshly issued ticket"
        );
    }

    /// "Server restart": a different acceptor (new ticket key + cert) on
    /// a different port, same SNI.  The stale ticket is offered and
    /// silently ignored — TLS falls back to a full handshake, whose own
    /// tickets then resume the following connect.
    #[tokio::test]
    async fn boring_client_session_cache_recovers_server_restart() {
        let addr_a = spawn_tls_echo_server("localhost").await;
        let inner = skip_verify_inner("server-restart.test");

        let s1 = connect_pumped(&inner, addr_a).await;
        assert!(!s1.ssl().session_reused());
        drop(s1);

        let addr_b = spawn_tls_echo_server("localhost").await;
        let s2 = connect_pumped(&inner, addr_b).await;
        assert!(
            !s2.ssl().session_reused(),
            "server B cannot decrypt server A's ticket — full handshake expected"
        );
        drop(s2);

        let s3 = connect_pumped(&inner, addr_b).await;
        assert!(
            s3.ssl().session_reused(),
            "the ticket B issued during connect 2 must resume connect 3"
        );
    }

    /// `cert_pin` / `verify_name` are per-connection policy kept out of
    /// [`ConnectorKey`], so an override `BoringInner` shares its stock
    /// sibling's ctx and ticket store — but must never *offer* from it:
    /// a resumed handshake carries no Certificate for the pin/name
    /// check to inspect, silently weakening the override.  The offer
    /// step must leave the shared queue exactly as found.
    #[tokio::test]
    async fn boring_verify_overrides_never_offer_sessions() {
        // A private SNI partition — the store is keyed by sent SNI, so
        // a unique name isolates the test from the other resumption
        // tests running in parallel on the same cached ctx.
        const SNI: &str = "override-offer.test";
        let addr = spawn_tls_echo_server("localhost").await;
        let plain = BoringInner::new(&TlsConfig {
            skip_cert_verify: true,
            ..TlsConfig::new(SNI)
        })
        .expect("build plain inner");
        drop(connect_pumped(&plain, addr).await);
        let queued = queued_tickets(&plain);
        assert!(queued >= 2, "fixture must queue ≥2 tickets, got {queued}");

        for (label, cfg) in [
            (
                "cert_pin",
                TlsConfig {
                    skip_cert_verify: true,
                    cert_pin: Some([0xAB; 32]),
                    ..TlsConfig::new(SNI)
                },
            ),
            (
                "verify_name",
                TlsConfig {
                    skip_cert_verify: true,
                    verify_name: Some("localhost".into()),
                    ..TlsConfig::new(SNI)
                },
            ),
        ] {
            let inner = BoringInner::new(&cfg).expect("build override inner");
            assert!(
                same_ctx(&inner.ctx, &plain.ctx),
                "{label} stays out of the ConnectorKey, so it must share \
                 the plain ctx — otherwise an empty private store would \
                 make this check vacuous"
            );
            let mut ssl = inner
                .ctx
                .connector
                .configure()
                .expect("configure")
                .into_ssl(SNI)
                .expect("into_ssl");
            assert!(
                !inner.offer_cached_session(&mut ssl),
                "{label} must not offer a cached ticket"
            );
            assert_eq!(
                queued_tickets(&plain),
                queued,
                "{label} offer must leave the queue untouched"
            );
        }

        // Control: the stock sibling still offers — and spends — one.
        let mut ssl = plain
            .ctx
            .connector
            .configure()
            .expect("configure")
            .into_ssl(SNI)
            .expect("into_ssl");
        assert!(plain.offer_cached_session(&mut ssl));
        assert_eq!(queued_tickets(&plain), queued - 1);
    }

    /// The deposit mirror of [`boring_verify_overrides_never_offer_sessions`]:
    /// a ticket minted under an override-policy handshake must never enter
    /// the shared store — a stock sibling would offer it and complete a
    /// resumed handshake with no Certificate presented, silently skipping
    /// the override's check.  Drives real handshakes so the peer's
    /// NewSessionTickets actually arrive.
    #[tokio::test]
    async fn boring_verify_overrides_never_deposit_sessions() {
        const SNI: &str = "override-deposit.test";
        let (addr, leaf) = spawn_tls_echo_server_with_leaf("localhost").await;
        let pin: [u8; 32] = leaf
            .digest(boring::hash::MessageDigest::sha256())
            .expect("leaf digest")
            .as_ref()
            .try_into()
            .expect("sha256 is 32 bytes");

        for (label, cfg) in [
            (
                "cert_pin",
                TlsConfig {
                    skip_cert_verify: true,
                    cert_pin: Some(pin),
                    ..TlsConfig::new(SNI)
                },
            ),
            (
                "verify_name",
                TlsConfig {
                    skip_cert_verify: true,
                    verify_name: Some("localhost".into()),
                    ..TlsConfig::new(SNI)
                },
            ),
        ] {
            let inner = BoringInner::new(&cfg).expect("build override inner");
            assert!(
                same_ctx(&inner.ctx, &skip_verify_inner(SNI).ctx),
                "{label} must share the stock ctx for the check to be real"
            );
            drop(connect_pumped(&inner, addr).await);
            assert_eq!(
                queued_tickets(&inner),
                0,
                "{label} handshake must not deposit tickets"
            );
        }

        // Control: the stock sibling deposits on the same ctx partition.
        let plain = skip_verify_inner(SNI);
        drop(connect_pumped(&plain, addr).await);
        assert!(
            queued_tickets(&plain) >= 2,
            "stock control must deposit — otherwise the override checks were vacuous"
        );
    }

    /// A handshake that offered no ticket cannot fail *because* of one:
    /// a pinned connect (which never offers) dying against a black-hole
    /// peer must leave the shared store's queued tickets alone — the
    /// TCP reset implicates no ticket.  The stock sibling then still
    /// resumes on them.
    #[tokio::test]
    async fn boring_ticket_free_failure_keeps_sessions() {
        // A private SNI partition — the store is keyed by sent SNI, so
        // a unique name isolates the test from the other resumption
        // tests running in parallel on the same cached ctx.
        const SNI: &str = "ticket-free-fail.test";
        let addr = spawn_tls_echo_server("localhost").await;
        let plain = BoringInner::new(&TlsConfig {
            skip_cert_verify: true,
            ..TlsConfig::new(SNI)
        })
        .expect("build plain inner");
        drop(connect_pumped(&plain, addr).await);
        let queued = queued_tickets(&plain);
        assert!(queued >= 2, "fixture must queue ≥2 tickets, got {queued}");

        // Same ConnectorKey as `plain` — the shared store it deposited
        // into — but the pin config never offers.
        let pinned = BoringInner::new(&TlsConfig {
            skip_cert_verify: true,
            cert_pin: Some([0xAB; 32]),
            ..TlsConfig::new(SNI)
        })
        .expect("build pinned inner");

        // Black-hole peer: accepts TCP then drops — the handshake fails
        // having offered no ticket, so the sibling's tickets were never
        // implicated and must survive.
        let black_hole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bh_addr = black_hole.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = black_hole.accept().await {
                drop(tcp);
            }
        });
        let tcp = tokio::net::TcpStream::connect(bh_addr).await.unwrap();
        assert!(
            pinned.connect_typed(tcp).await.is_err(),
            "handshake against a dropped connection must fail"
        );
        assert_eq!(
            queued_tickets(&plain),
            queued,
            "a failure that offered no ticket must not invalidate the queue"
        );

        // The survivors are live: the stock sibling still resumes.
        let s = connect_pumped(&plain, addr).await;
        assert!(
            s.ssl().session_reused(),
            "the untouched tickets must still resume"
        );
    }

    #[tokio::test]
    #[ignore]
    async fn bench_bare_handshake() {
        let (leaf, leaf_key) = make_cert("localhost", &CertOpts::DEFAULT, None);
        let mut builder =
            boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls())
                .expect("acceptor");
        builder.set_certificate(&leaf).unwrap();
        builder.set_private_key(&leaf_key).unwrap();
        let acceptor = builder.build();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = tokio_boring::accept(&acceptor, tcp).await;
                });
            }
        });

        let cfg = TlsConfig {
            skip_cert_verify: true,
            ..TlsConfig::new("localhost")
        };
        let inner = BoringInner::new(&cfg).unwrap();
        const N: usize = 200;
        let mut ts = Vec::with_capacity(N);
        for _ in 0..N {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let t0 = std::time::Instant::now();
            let r = inner.connect_typed(tcp).await;
            assert!(r.is_ok());
            ts.push(t0.elapsed());
        }
        ts.sort();
        let us = |d: std::time::Duration| d.as_micros();
        eprintln!(
            "bare boring handshake: p50={}us p99={}us avg={}us",
            us(ts[N / 2]),
            us(ts[N * 99 / 100]),
            us(ts.iter().sum::<std::time::Duration>()) / N as u128
        );
    }

    fn sample_ech_list_custom(kem: u16, aead: u16, public_name: &[u8], exts: &[u8]) -> Vec<u8> {
        let mut contents = vec![0x01];
        contents.extend_from_slice(&kem.to_be_bytes());
        contents.extend_from_slice(&32u16.to_be_bytes());
        contents.extend_from_slice(&[0x11; 32]);
        contents.extend_from_slice(&4u16.to_be_bytes());
        contents.extend_from_slice(&0x0001u16.to_be_bytes());
        contents.extend_from_slice(&aead.to_be_bytes());
        contents.push(32);
        contents.push(u8::try_from(public_name.len()).unwrap());
        contents.extend_from_slice(public_name);
        contents.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
        contents.extend_from_slice(exts);
        let mut config = Vec::new();
        config.extend_from_slice(&0xfe0du16.to_be_bytes());
        config.extend_from_slice(&u16::try_from(contents.len()).unwrap().to_be_bytes());
        config.extend_from_slice(&contents);
        let mut list = Vec::new();
        list.extend_from_slice(&u16::try_from(config.len()).unwrap().to_be_bytes());
        list.extend_from_slice(&config);
        list
    }

    fn sample_ech_list(kem: u16) -> Vec<u8> {
        sample_ech_list_custom(kem, 0x0001, b"public.example", &[])
    }

    #[test]
    fn supported_ech_shape_is_accepted_and_an_unknown_kem_is_not() {
        let mut config = TlsConfig::new("example.com");
        for aead in [0x0001u16, 0x0002, 0x0003] {
            config.ech = Some(EchOpts::Config(sample_ech_list_custom(
                0x0020,
                aead,
                b"public.example",
                &[],
            )));
            BoringInner::validate(&config).unwrap_or_else(|e| {
                panic!("X25519 HKDF-SHA256 AEAD 0x{aead:04x} must be usable: {e}")
            });
        }

        // Unsupported AEAD.
        config.ech = Some(EchOpts::Config(sample_ech_list_custom(
            0x0020,
            0x0004,
            b"public.example",
            &[],
        )));
        let err = BoringInner::validate(&config).expect_err("unknown AEAD must not fall open");
        assert!(err.to_string().contains("no HPKE suite"), "{err}");

        // Unknown KEM.
        config.ech = Some(EchOpts::Config(sample_ech_list(0xffff)));
        let err = BoringInner::validate(&config).expect_err("unknown KEM must not fall open");
        assert!(err.to_string().contains("no HPKE suite"), "{err}");

        // Invalid public_name forms skipped by BoringSSL's `ssl_is_valid_ech_public_name`.
        for bad_name in [
            b"public.example.".as_slice(),
            b"bad_name.example".as_slice(),
            b"1.2.3.4".as_slice(),
            b"foo.0x1a".as_slice(),
        ] {
            config.ech = Some(EchOpts::Config(sample_ech_list_custom(
                0x0020,
                0x0001,
                bad_name,
                &[],
            )));
            BoringInner::validate(&config).expect_err(&format!(
                "invalid public_name {bad_name:?} must be rejected"
            ));
        }

        // Optional unknown extension (high bit clear) is ignored per RFC 9849;
        // mandatory unknown extension (high bit set) makes the config unusable.
        config.ech = Some(EchOpts::Config(sample_ech_list_custom(
            0x0020,
            0x0001,
            b"public.example",
            &[0x00, 0x01, 0x00, 0x00],
        )));
        BoringInner::validate(&config).expect("optional unknown extension is allowed");

        config.ech = Some(EchOpts::Config(sample_ech_list_custom(
            0x0020,
            0x0001,
            b"public.example",
            &[0x80, 0x01, 0x00, 0x00],
        )));
        BoringInner::validate(&config).expect_err("mandatory unknown extension must be rejected");

        // Truncated extension framing is malformed.
        config.ech = Some(EchOpts::Config(sample_ech_list_custom(
            0x0020,
            0x0001,
            b"public.example",
            &[0x00, 0x01, 0x00],
        )));
        let err = BoringInner::validate(&config).expect_err("truncated extension");
        assert!(err.to_string().contains("malformed"), "{err}");

        config.ech = Some(EchOpts::Config(vec![0, 1, 0xff]));
        let err = BoringInner::validate(&config).expect_err("truncated list");
        assert!(err.to_string().contains("malformed"), "{err}");

        // ech_required with max_version TLS 1.2 is rejected even without an inline list.
        let mut tls12 = TlsConfig::new("example.com");
        tls12.ech_required = true;
        tls12.max_version = Some(TlsVersion::Tls12);
        BoringInner::validate(&tls12).expect_err("ech_required conflicts with max_version TLS 1.2");
    }

    #[test]
    fn boring_inner_new_rejects_unusable_public_name_and_mandatory_ext() {
        let mut config = TlsConfig::new("example.com");
        config.skip_cert_verify = true;
        config.ech = Some(EchOpts::Config(sample_ech_list_custom(
            0x0020,
            0x0001,
            b"public.example.",
            &[],
        )));
        assert!(
            BoringInner::new(&config).is_err(),
            "trailing-dot public_name must fail construction"
        );

        config.ech = Some(EchOpts::Config(sample_ech_list_custom(
            0x0020,
            0x0001,
            b"public.example",
            &[0x80, 0x01, 0x00, 0x00],
        )));
        assert!(
            BoringInner::new(&config).is_err(),
            "mandatory unknown extension must fail construction"
        );

        config.ech = Some(EchOpts::Config(sample_ech_list_custom(
            0x0020,
            0x0002,
            b"public.example",
            &[],
        )));
        assert!(
            BoringInner::new(&config).is_ok(),
            "AES-256-GCM ECH config must succeed"
        );
    }

    #[tokio::test]
    async fn required_ech_without_config_writes_no_client_hello() {
        let mut config = TlsConfig::new("example.com");
        config.ech_required = true;
        config.skip_cert_verify = true;
        let inner = BoringInner::new(&config).expect("a missing list is a dial failure");
        let (client, mut peer) = tokio::io::duplex(32);
        let err = inner
            .connect_typed(client)
            .await
            .expect_err("dial must fail closed");
        let message = err.into_transport().to_string();
        assert!(message.contains("cleartext ClientHello"), "{message}");
        let mut buf = [0u8; 8];
        let read = tokio::io::AsyncReadExt::read(&mut peer, &mut buf).await;
        assert_eq!(
            read.unwrap(),
            0,
            "dropping the dial must not have written a hello"
        );
    }
}
