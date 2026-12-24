//! restls — a Shadowsocks SIP003 transport that hides inside a real TLS
//! handshake with a cover host (upstream `restls-client-go`, used by mihomo's
//! `restls` plugin).
//!
//! The client performs a real TLS handshake with the cover: the session_id
//! carries a keyed BLAKE3 tag over the offered key shares so a restls server
//! can authenticate the client without changing anything else on the wire.
//! After the handshake the cover's first encrypted record is masked with a
//! keyed value (`maskServerAuth`); when the mask uncovers a decryptable
//! record the peer is a restls relay and application data travels in tagged
//! `application_data` records shaped by the record script. When the mask
//! does not uncover (the peer is a plain relay) the stream transparently
//! continues as the negotiated cover TLS connection.
//!
//! Because restls commits the auth tag into `session_id` — part of the TLS
//! transcript — a generic TLS stack cannot implement it faithfully; the
//! handshake is driven at the record level here (see `tls13`), reusing the
//! pattern established by `reality_tls`.
//!
//! Known divergences from the upstream Go client (which runs a full uTLS
//! parrot + TLS stack): HelloRetryRequest is rejected rather than
//! processed — X25519MLKEM768 plus X25519, P-256 and P-384 are offered up
//! front, so a peer that selects any of those does not need HRR, but a
//! cover that demands a cookie HRR (anti-DDoS) cannot complete; the
//! ClientHello is a fixed Chrome-like
//! shape rather than a selectable uTLS parrot (`client-id`);
//! `version-hint=tls13` offers only TLS 1.3 in `supported_versions`, so a
//! TLS 1.2-only cover fails where upstream's `[1.3, 1.2]` offer would
//! degrade to transparent cover TLS; and an inbound `Respond(n)` that
//! releases `<`-held writes emits `n−1` fakes — upstream passes its
//! `sent` flag into `handleRestlsCommand` for exactly this, but its
//! `Write([]byte{})` release always reports `sent=false`, making the
//! decrement dead code upstream; we implement the evident intent
//! (observable only as one fewer traffic-shaping record); and the TLS
//! 1.3 CertificateVerify scheme gate is offer-membership — upstream
//! accepts any scheme in its *default* supported list (e.g. an
//! unoffered `0x0603`), we require the scheme to have been offered per
//! RFC 8446 §4.4.3.

pub(crate) mod conn;
pub(crate) mod script;
pub(crate) mod tls12;
pub(crate) mod tls13;
pub(crate) mod wire;

use crate::{Result, Stream};

#[derive(Clone)]
pub struct RestlsConfig {
    pub server_name: String,
    pub password: String,
    pub record_script: Option<String>,
    pub version_hint: String,
    pub skip_cert_verify: bool,
    pub verify_name: Option<String>,
    pub cert_pin: Option<[u8; 32]>,
    pub additional_roots: Vec<Vec<u8>>,
}

impl std::fmt::Debug for RestlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestlsConfig")
            .field("server_name", &self.server_name)
            .field("password", &"[redacted]")
            .field("record_script", &self.record_script.is_some())
            .field("version_hint", &self.version_hint)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("verify_name", &self.verify_name)
            .field("cert_pin", &self.cert_pin.is_some())
            .field("additional_roots", &self.additional_roots.len())
            .finish()
    }
}

/// Validate a `restls-script` string — config-time check so a malformed
/// script fails at startup rather than per-dial.
pub fn check_record_script(script: &str) -> Result<()> {
    script::parse_record_script(script).map(|_| ())
}

/// Dial `server` (`host:port` of the restls server) through `inner` and
/// return the post-handshake stream.
///
/// `inner` must already be connected to the restls server; the cover
/// handshake is performed in-process.
pub async fn dial<S>(inner: S, config: &RestlsConfig) -> Result<Box<dyn Stream>>
where
    S: Stream,
{
    if config.server_name.trim().is_empty() {
        return Err(crate::TransportError::Config(
            "restls: server name is required".into(),
        ));
    }
    if config.password.is_empty() {
        return Err(crate::TransportError::Config(
            "restls: password is required".into(),
        ));
    }
    let script = match &config.record_script {
        Some(s) => script::parse_record_script(s)?,
        None => script::parse_record_script(script::DEFAULT_SCRIPT)?,
    };
    let secret = wire::derive_secret(config.password.as_bytes());
    let cert = tls13::CertPolicy {
        skip_cert_verify: config.skip_cert_verify,
        verify_name: config.verify_name.clone(),
        cert_pin: config.cert_pin,
        additional_roots: config.additional_roots.clone(),
    };
    let upgraded = match config.version_hint.to_ascii_lowercase().as_str() {
        "tls12" => {
            let cfg = tls12::Tls12Config {
                server_name: config.server_name.clone(),
                cert,
            };
            tls12::dial(inner, &cfg, &secret).await?
        }
        "tls13" => {
            let cfg = tls13::Tls13Config {
                server_name: config.server_name.clone(),
                cert,
            };
            tls13::dial(inner, &cfg, &secret).await?
        }
        other => {
            return Err(crate::TransportError::Config(format!(
                "restls: invalid version hint '{other}' — expected tls12 or tls13"
            )));
        }
    };
    Ok(Box::new(conn::RestlsStream::new(upgraded, secret, script)))
}
