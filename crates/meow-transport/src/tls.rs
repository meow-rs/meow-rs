use std::io;

use async_trait::async_trait;
use tracing::warn;

use crate::{Result, Stream, Transport, TransportError};

pub(crate) mod boring_backend;
pub(crate) mod boring_stream;
pub mod distrust;
pub mod server;

pub fn mozilla_roots() -> &'static [boring::x509::X509] {
    boring_backend::boring_roots()
}

use boring_backend::{BoringInner, LazyBoringInner};

#[derive(Debug, Clone)]
pub enum EchOpts {
    Config(Vec<u8>),
}

pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;

#[derive(Clone)]
pub struct RealityConfig {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub support_x25519_mlkem768: bool,
    pub mldsa65_verify: Option<Box<[u8; MLDSA65_PUBLIC_KEY_LEN]>>,
    /// Bare fn avoids a meow-common dependency while forwarding NTP-adjusted time.
    pub protocol_clock: Option<fn() -> std::time::SystemTime>,
}

impl std::fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityConfig")
            .field("public_key", &self.public_key)
            .field("short_id", &self.short_id)
            .field("support_x25519_mlkem768", &self.support_x25519_mlkem768)
            .field(
                "mldsa65_verify",
                &self
                    .mldsa65_verify
                    .as_ref()
                    .map(|_| format!("<{MLDSA65_PUBLIC_KEY_LEN} bytes>")),
            )
            .field("protocol_clock", &self.protocol_clock.is_some())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub enabled: bool,

    /// Required when enabled = true (IP literals verify SANs without sending SNI).
    pub sni: Option<String>,

    pub alpn: Vec<String>,

    pub skip_cert_verify: bool,

    /// ECH forces >= TLS 1.3 regardless (RFC 9180 §6).
    pub min_version: Option<TlsVersion>,

    pub max_version: Option<TlsVersion>,

    /// Overrides `sni` for cert verification; ignored with `skip_cert_verify` or REALITY.
    pub verify_name: Option<String>,

    /// SHA-256 chain pin replacing CA verification (leaf matches outright; non-leaf acts as root + `check_name`).
    pub cert_pin: Option<[u8; 32]>,

    pub client_cert: Option<ClientCert>,

    pub fingerprint: Option<String>,

    /// Applied after and overrides any resolved fingerprint's curve list.
    pub curves: Option<String>,

    /// Strips hybrid PQ groups after fingerprint shaping (falls back to `X25519:P-256:P-384` if unshaped).
    pub strip_hybrid_pq: bool,

    pub additional_roots: Vec<Vec<u8>>,

    pub ech: Option<EchOpts>,

    /// Fails closed before ClientHello if no usable ECH config is present.
    pub ech_required: bool,

    pub reality: Option<RealityConfig>,

    /// Disables shared ticket offering and caching (required by shadow-tls).
    pub disable_session_cache: bool,
}

impl TlsConfig {
    pub fn new(sni: impl Into<String>) -> Self {
        Self {
            enabled: true,
            sni: Some(sni.into()),
            alpn: Vec::new(),
            skip_cert_verify: false,
            min_version: None,
            max_version: None,
            verify_name: None,
            cert_pin: None,
            client_cert: None,
            fingerprint: None,
            curves: None,
            strip_hybrid_pq: false,
            additional_roots: Vec::new(),
            ech: None,
            ech_required: false,
            reality: None,
            disable_session_cache: false,
        }
    }
}

pub fn is_supported_fingerprint(fp: &str) -> bool {
    boring_backend::fingerprint_is_known(fp)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

#[derive(Debug, Clone)]
pub struct ClientCert {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

enum TlsBackend {
    #[cfg(feature = "reality")]
    Reality(crate::reality_tls::RealityTlsLayer),
    Boring(Box<LazyBoringInner>),
}

pub struct TlsLayer {
    backend: TlsBackend,
    fingerprint: Option<String>,
}

impl TlsLayer {
    pub fn new(config: &TlsConfig) -> Result<Self> {
        Self::from_config(config, false, true)
    }

    /// Like [`Self::new`], adding a process-lifetime snapshot of the OS trust store.
    pub fn with_system_roots(config: &TlsConfig) -> Result<Self> {
        Self::from_config(config, true, true)
    }

    /// Companion layer sharing config with an already-built [`Self`], without
    /// repeating its configuration warnings (used for the XHTTP HTTP/1.1
    /// extra-connection layer).
    #[doc(hidden)]
    pub fn new_quiet(config: &TlsConfig) -> Result<Self> {
        Self::from_config(config, false, false)
    }

    fn from_config(
        config: &TlsConfig,
        include_system_roots: bool,
        warn_skip_verify: bool,
    ) -> Result<Self> {
        #[cfg(not(feature = "reality"))]
        if config.reality.is_some() {
            return Err(crate::TransportError::Config(
                "reality-opts requires the `reality` Cargo feature in this build; \
                 recompile with `--features reality`."
                    .into(),
            ));
        }

        // Unbracket IP literals so SNI stays unset (RFC 6066 §3) and SAN verification sees bare IPs.
        let mut config = config.clone();
        if let Some(sni) = &mut config.sni {
            *sni = boring_backend::unbracket_ip_literal(sni).to_owned();
        }

        #[cfg(feature = "reality")]
        if config.reality.is_some() {
            return Ok(Self {
                backend: TlsBackend::Reality(crate::reality_tls::RealityTlsLayer::new(&config)?),
                fingerprint: config.fingerprint.clone(),
            });
        }

        // Warn once per proxy here so cached SSL_CTX sharing does not suppress it.
        if config.skip_cert_verify && warn_skip_verify {
            warn!(
                sni = ?config.sni,
                "skip-cert-verify=true: TLS certificate verification is disabled; \
                 the connection is NOT authenticated against a trusted CA"
            );
        }

        BoringInner::validate(&config)?;
        tracing::debug!(
            fingerprint = ?config.fingerprint,
            ech = config.ech.is_some(),
            sni = ?config.sni,
            include_system_roots,
            "TLS: BoringSSL backend (lazy init)"
        );
        let fingerprint = config.fingerprint.clone();
        Ok(Self {
            backend: TlsBackend::Boring(Box::new(LazyBoringInner::new(
                config,
                include_system_roots,
            ))),
            fingerprint,
        })
    }

    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }

    /// Handshakes returning concrete `SslStream<S>` (recoverable on `HandshakeError`) for shadow-tls; unsupported on REALITY.
    pub async fn connect_typed<S>(&self, inner: S) -> TypedConnectResult<S>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        match &self.backend {
            #[cfg(feature = "reality")]
            TlsBackend::Reality(_) => {
                Err(ConnectTypedError::Transport(crate::TransportError::Config(
                    "connect_typed is not supported on the REALITY backend".into(),
                )))
            }
            TlsBackend::Boring(lazy) => lazy.connect_typed(inner).await,
        }
    }
}

pub type TypedConnectResult<S> =
    std::result::Result<tokio_boring::SslStream<S>, ConnectTypedError<S>>;

pub enum ConnectTypedError<S> {
    Transport(TransportError),
    Handshake(tokio_boring::HandshakeError<S>),
}

impl<S> ConnectTypedError<S> {
    pub fn into_transport(self) -> TransportError {
        match self {
            Self::Transport(e) => e,
            Self::Handshake(e) => {
                // Preserve raw OS errno (e.g. ENOBUFS/ENOMEM) for DialFailureTracker.
                match e.as_io_error() {
                    Some(io_err) => TransportError::Io(match io_err.raw_os_error() {
                        Some(errno) => io::Error::from_raw_os_error(errno),
                        None => io::Error::new(io_err.kind(), format!("boring TLS handshake: {e}")),
                    }),
                    None => TransportError::Tls(format!("boring TLS handshake: {e}")),
                }
            }
        }
    }
}

#[async_trait]
impl Transport for TlsLayer {
    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        match &self.backend {
            #[cfg(feature = "reality")]
            TlsBackend::Reality(r) => r.connect(inner).await,
            TlsBackend::Boring(lazy) => lazy.connect(inner).await,
        }
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}
