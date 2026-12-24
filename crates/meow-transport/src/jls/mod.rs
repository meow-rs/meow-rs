//! jls — a Shadowsocks SIP003 transport authenticating inside a real TLS
//! 1.3 handshake (upstream `metacubex/jls-tls`, used by mihomo's `jls`
//! plugin and ShadowQUIC).
//!
//! The client seals a random seed into `ClientHello.random` under
//! credentials derived from the username/password and the serialized
//! hello; a jls server decrypts it, and answers with its own sealed
//! `ServerHello.random`. The handshake is a genuine TLS 1.3 exchange — the
//! camouflage certificate is only verified when authentication fails (the
//! server then behaves as a relay to a real TLS site). After the
//! handshake the connection is a plain TLS stream — no record tagging.
//!
//! Because the auth blob lives in `random` — part of the TLS transcript —
//! a generic TLS stack cannot produce it; the handshake is driven at the
//! record level via the shared `restls::tls13::drive_tls13` driver.

pub(crate) mod auth;
pub(crate) mod conn;
pub(crate) mod tls13;

use crate::{Result, Stream, TransportError};

#[derive(Clone)]
pub struct JlsConfig {
    pub server_name: String,
    pub username: String,
    pub password: String,
    pub alpn: Vec<String>,
    pub additional_roots: Vec<Vec<u8>>,
}

impl std::fmt::Debug for JlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JlsConfig")
            .field("server_name", &self.server_name)
            .field("username", &"[redacted]")
            .field("password", &"[redacted]")
            .field("alpn", &self.alpn)
            .field("additional_roots", &self.additional_roots.len())
            .finish()
    }
}

/// Dial through `inner` and return the post-handshake stream.
///
/// `inner` must already be connected to the jls server; the TLS handshake
/// is performed in-process. Returns `Err` after a completed handshake when
/// the peer did not authenticate (upstream `ErrJLSAuthFailed`).
pub async fn dial<S>(inner: S, config: &JlsConfig) -> Result<Box<dyn Stream>>
where
    S: Stream,
{
    if config.server_name.trim().is_empty() {
        return Err(TransportError::Config(
            "jls: server name is required".into(),
        ));
    }
    if config.username.is_empty() {
        return Err(TransportError::Config("jls: username is required".into()));
    }
    if config.password.is_empty() {
        return Err(TransportError::Config("jls: password is required".into()));
    }
    Ok(Box::new(tls13::dial(inner, config).await?))
}
