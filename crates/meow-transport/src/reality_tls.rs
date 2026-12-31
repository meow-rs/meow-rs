use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
use aes_gcm::Tag;
use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce,
};
use boring::aead::{AeadCtx, Algorithm};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::Zeroizing;

// Secret-erasure contract: every caller-owned buffer that carries handshake
// secrets — private keys, ECDH/KEM shared secrets, AuthKey, the HKDF chain,
// traffic secrets and Finished intermediates — is held in `Zeroizing` so the
// bytes are erased on every exit path (success, error, cancellation-induced
// drop).  The contract covers only buffers this crate owns: copies inside
// crypto backends (BoringSSL, x25519-dalek), register/stack spill from the
// scalar multiplication itself, and allocator reuse after free are outside
// what any RAII wrapper can erase.

#[cfg(test)]
use crate::tls::MLDSA65_PUBLIC_KEY_LEN;
use crate::{
    reality_hello::{
        build_client_hello, HelloParams, HelloProfile, EXT_KEY_SHARE, GROUP_X25519,
        GROUP_X25519_MLKEM768,
    },
    tls::{RealityConfig, TlsConfig},
    Result, Stream, Transport, TransportError,
};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

pub(crate) const TLS_RECORD_HANDSHAKE: u8 = 22;
pub(crate) const TLS_RECORD_APPLICATION_DATA: u8 = 23;
pub(crate) const TLS_RECORD_ALERT: u8 = 21;
pub(crate) const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 20;

pub(crate) const HS_CLIENT_HELLO: u8 = 1;
pub(crate) const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
pub(crate) const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const HS_CERTIFICATE: u8 = 11;
pub(crate) const HS_CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const HS_FINISHED: u8 = 20;

pub(crate) const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub(crate) const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
pub(crate) const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const MLKEM768_CIPHERTEXT_BYTES: usize = 1088;
/// REALITY ClientVer sent in the auth payload: the Xray-core release an
/// up-to-date Xray client reports (checked against Xray
/// 26.10.31 with `minClientVer`). Was sing-box's `1.8.1`, which servers
/// with `minClientVer: 1.8.2` (needed by mihomo clients) reject.
/// Bump it with Xray releases: servers raise `minClientVer` over time.
const REALITY_CLIENT_VERSION: [u8; 3] = [26, 10, 31];

// ─── Pre-authentication server-flight bounds (issue #430) ─────────────────
//
// Everything the loop below accepts before `Finished` is unauthenticated:
// the REALITY HMAC check (`verify_reality_certificate`) only runs after the
// loop exits. Without a cap, a peer that merely echoes the ClientHello
// `session_id` — which is enough to get past `read_plain_handshake` and
// derive valid handshake keys, but says nothing about who they are — could
// stream EncryptedExtensions/Certificate/CertificateVerify messages forever
// and grow `transcript` without bound. A real TLS 1.3 server flight is a
// few KB; `read_record` already caps a single record at 18 KiB, so a
// legitimate flight cannot come close to either limit below. Mirrors
// `MAX_GUN_FRAME_LEN` in `grpc.rs` and the size caps in `ws.rs`.
//
// The two constants below are not equally load-bearing, and it matters
// which is which when the size math changes.
//
// `ServerFlightGuard`'s flight-ordering check admits at most 3 messages
// (EncryptedExtensions / Certificate / CertificateVerify, each exactly once,
// in order), each at most ~36 KiB — a message must complete within one
// 18 KiB record plus whatever partial tail the previous record left
// buffered, or `pop_handshake_message` fails the loop.
//
// `MAX_PRE_AUTH_HS_MESSAGES` (32) is therefore pure defense-in-depth: the
// ordering guard caps the count at 3, so 32 is unreachable while that guard
// holds.
//
// `MAX_PRE_AUTH_TRANSCRIPT_LEN` (64 KiB) is *not* — it is the binding limit
// on a large flight. At ~36 KiB per message, two messages already exceed
// 64 KiB, so the transcript check in `ServerFlightGuard::admit` is what
// actually rejects an oversized Certificate flight, before the message
// count ever reaches 3. Treat it as a real bound: raising the per-message
// size or the record cap without revisiting it changes what this code
// accepts pre-authentication.
const MAX_PRE_AUTH_HS_MESSAGES: usize = 32;
const MAX_PRE_AUTH_TRANSCRIPT_LEN: usize = 64 * 1024;

/// Upper bound on the whole REALITY handshake (ClientHello write through the
/// authenticated Finished exchange). Independent of the size cap above: a
/// peer that stays within the caps but drips messages slowly, or simply
/// never sends `Finished`, would otherwise pin the dial task (and its
/// buffers) open indefinitely.
const REALITY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct RealityTlsLayer {
    server_name: String,
    alpn: Vec<String>,
    reality: RealityConfig,
    /// Pre-parsed ML-DSA-65 public key when `reality.mldsa65_verify` is set,
    /// avoiding per-handshake SHAKE256 + NTT matrix expansion and heap
    /// allocation inside `verify_reality_certificate`.
    mldsa65_key: Option<Arc<boring::mldsa::MlDsaPublicKey>>,
    /// Browser the ClientHello imitates (`client-fingerprint`), resolved
    /// once so a `random` pick stays stable for this proxy.
    profile: HelloProfile,
}

impl RealityTlsLayer {
    pub(crate) fn new(config: &TlsConfig) -> Result<Self> {
        let server_name = config.sni.clone().ok_or_else(|| {
            TransportError::Config(
                "Reality TLS requires sni to be Some; set `servername` or `server`.".into(),
            )
        })?;
        let reality = config.reality.clone().ok_or_else(|| {
            TransportError::Config("RealityTlsLayer requires TlsConfig.reality".into())
        })?;

        if config.ech.is_some() {
            return Err(TransportError::Config(
                "reality-opts cannot be combined with ech-opts on the same TLS layer".into(),
            ));
        }
        if config.client_cert.is_some() {
            return Err(TransportError::Config(
                "Reality TLS client certificates are not supported".into(),
            ));
        }
        if config.skip_cert_verify {
            tracing::warn!(
                "skip-cert-verify=true is ignored for Reality TLS; Reality HMAC authentication is still required"
            );
        }
        if config.verify_name.is_some() {
            tracing::warn!(
                "verify_name is ignored for Reality TLS; the server name comes from reality-opts"
            );
        }
        if config.cert_pin.is_some() {
            tracing::warn!(
                "cert_pin is ignored for Reality TLS; the Reality handshake owns authentication"
            );
        }

        let mldsa65_key = reality
            .mldsa65_verify
            .as_deref()
            .map(|raw| {
                boring::mldsa::MlDsaPublicKey::from_slice(boring::mldsa::Algorithm::MlDsa65, raw)
                    .map(Arc::new)
                    .map_err(|e| {
                        TransportError::Config(format!("Reality ML-DSA-65 public key: {e}"))
                    })
            })
            .transpose()?;

        Ok(Self {
            server_name,
            alpn: config.alpn.clone(),
            reality,
            mldsa65_key,
            profile: HelloProfile::resolve(config.fingerprint.as_deref()),
        })
    }
}

#[async_trait::async_trait]
impl Transport for RealityTlsLayer {
    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        let state = tokio::time::timeout(
            REALITY_HANDSHAKE_TIMEOUT,
            reality_handshake(
                inner,
                &self.server_name,
                &self.alpn,
                &self.reality,
                self.mldsa65_key.as_deref(),
                self.profile,
            ),
        )
        .await
        .map_err(|_| {
            TransportError::Tls(format!(
                "Reality TLS: handshake did not complete within {REALITY_HANDSHAKE_TIMEOUT:?}"
            ))
        })??;
        Ok(spawn_reality_stream(state))
    }
}

pub(crate) struct RealityConnected {
    inner: Box<dyn Stream>,
    read_key: RecordKey,
    write_key: RecordKey,
}

/// Key material for the X25519MLKEM768 hybrid key share: the ML-KEM-768
/// key pair plus the hybrid's own X25519 pair — uTLS keeps `Ecdhe` and
/// `MlkemEcdhe` apart, so reusing the REALITY auth key in the hybrid
/// share is a keyless "not Xray" tell. Named fields, not a tuple: a
/// reorder is a compile error.
///
/// The struct must outlive the ClientHello write and the ServerHello
/// read (the shares are sent before the peer picks a group), so the
/// private halves unavoidably span those awaits — but `Drop` runs as
/// soon as the struct is dropped right after the shared secret is
/// extracted, before the encrypted-flight loop's awaits. `x_private`
/// is erased here; boring's own `Drop` cleanses `pq_private`'s seed and
/// expanded key (`OPENSSL_cleanse` in boring's `mlkem.rs`), so dropping
/// early is what bounds its exposure.
struct HybridKeyMaterial {
    pq_public: boring::mlkem::MlKemPublicKey,
    pq_private: boring::mlkem::MlKemPrivateKey,
    x_private: Zeroizing<[u8; 32]>,
    x_public: [u8; 32],
}

/// TLS 1.3 key-exchange shared secret: a fixed-size X25519 secret, or
/// the hybrid's ML-KEM-768 || X25519 concat (32 + 32 bytes). Both halves
/// live on the stack, so neither handshake path allocates for the
/// secret. `Drop` erases whichever half holds secret bytes — volatile
/// writes the compiler may not elide, unlike the fill they replace.
enum SharedSecret {
    X25519(Zeroizing<[u8; 32]>),
    Hybrid(Zeroizing<[u8; 64]>),
}

impl SharedSecret {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::X25519(secret) => &secret[..],
            Self::Hybrid(secret) => &secret[..],
        }
    }
}

fn reality_group_name(group: u16) -> &'static str {
    match group {
        GROUP_X25519 => "X25519",
        GROUP_X25519_MLKEM768 => "X25519MLKEM768",
        _ => "other",
    }
}

async fn reality_handshake(
    mut inner: Box<dyn Stream>,
    server_name: &str,
    alpn: &[String],
    reality: &RealityConfig,
    mldsa65_key: Option<&boring::mldsa::MlDsaPublicKey>,
    profile: HelloProfile,
) -> Result<RealityConnected> {
    let mut client_private = Zeroizing::new(rand::random::<[u8; 32]>());
    clamp_x25519_private(&mut client_private);
    let client_public = x25519_public_from_private(&client_private);
    let auth_key = x25519(&client_private, &reality.public_key)?;
    // `support-x25519mlkem768`: offer the hybrid share (current Xray REALITY
    // servers reject a ClientHello without it). The REALITY auth stays on
    // the standalone X25519 key.
    let hybrid = if reality.support_x25519_mlkem768 {
        let (pq_public, pq_private) =
            boring::mlkem::MlKemPrivateKey::generate(boring::mlkem::Algorithm::MlKem768)
                .map_err(|e| TransportError::Tls(format!("ML-KEM-768 keygen: {e}")))?;
        let mut x_private = Zeroizing::new(rand::random::<[u8; 32]>());
        clamp_x25519_private(&mut x_private);
        let x_public = x25519_public_from_private(&x_private);
        Some(HybridKeyMaterial {
            pq_public,
            pq_private,
            x_private,
            x_public,
        })
    } else {
        None
    };

    let client_random = rand::random::<[u8; 32]>();
    let (client_hello, reality_auth_key) = build_reality_client_hello(
        server_name,
        alpn,
        &client_random,
        &client_public,
        hybrid
            .as_ref()
            .map(|h| (h.pq_public.as_bytes(), &h.x_public)),
        &auth_key,
        reality,
        profile,
    )?;
    inner
        .write_all(&wrap_plain_record(TLS_RECORD_HANDSHAKE, &client_hello)?)
        .await?;
    inner.flush().await?;

    // CH + SH is ~1 KiB with a plain X25519 share, ~3.1 KiB with the
    // hybrid — 4 KiB covers both plus the head of the server flight
    // before the first growth.
    let mut transcript = Vec::with_capacity(4096);
    transcript.extend_from_slice(&client_hello);

    let server_hello = read_plain_handshake(&mut inner, HS_SERVER_HELLO).await?;
    let parsed_server_hello = parse_server_hello(&server_hello)?;
    tracing::debug!(
        cipher_suite = format_args!("0x{:04x}", parsed_server_hello.cipher_suite),
        session_id_len = parsed_server_hello.session_id.len(),
        "Reality TLS received ServerHello"
    );
    if parsed_server_hello.session_id != &client_hello[39..71] {
        return Err(TransportError::Tls(
            "Reality TLS: server did not echo ClientHello session_id".into(),
        ));
    }
    let negotiated_group = parsed_server_hello.group;
    let shared_secret =
        match negotiated_group {
            GROUP_X25519 => {
                let mut share = [0u8; 32];
                share.copy_from_slice(parsed_server_hello.key_share);
                SharedSecret::X25519(x25519(&client_private, &share)?)
            }
            // X25519MLKEM768: server share = ML-KEM ciphertext || X25519;
            // shared secret = ML-KEM secret || X25519 secret.
            GROUP_X25519_MLKEM768 => {
                let Some(hybrid) = hybrid.as_ref() else {
                    return Err(TransportError::Tls(
                        "Reality TLS: server picked X25519MLKEM768, which was not offered".into(),
                    ));
                };
                let (ct, x_pub) = parsed_server_hello
                    .key_share
                    .split_at_checked(MLKEM768_CIPHERTEXT_BYTES)
                    .filter(|(_, x)| x.len() == 32)
                    .ok_or_else(|| {
                        TransportError::Tls("Reality TLS: malformed X25519MLKEM768 share".into())
                    })?;
                let mut share = [0u8; 32];
                share.copy_from_slice(x_pub);
                let pq =
                    Zeroizing::new(hybrid.pq_private.decapsulate(ct).map_err(|e| {
                        TransportError::Tls(format!("ML-KEM-768 decapsulation: {e}"))
                    })?);
                // Construct the secret before the fallible X25519 exchange:
                // if the peer's share is a low-order point, `?` returns with
                // the object live and `Drop` still erases the ML-KEM half —
                // a bare buffer built up in pieces would leak it unwiped.
                let mut secret = SharedSecret::Hybrid(Zeroizing::new([0u8; 64]));
                let SharedSecret::Hybrid(bytes) = &mut secret else {
                    unreachable!("just constructed as Hybrid")
                };
                bytes[..32].copy_from_slice(&pq[..]);
                drop(pq);
                let x_shared = x25519(&hybrid.x_private, &share)?;
                bytes[32..].copy_from_slice(&x_shared[..]);
                secret
            }
            other => {
                return Err(TransportError::Tls(format!(
                    "Reality TLS: server key-share group 0x{other:04x} was not offered"
                )))
            }
        };
    // Key exchange is done: drop the hybrid private material now — its
    // `Drop` erases the X25519 half and boring cleanses the ML-KEM half —
    // instead of keeping it alive across the flight loop's awaits.
    drop(hybrid);
    transcript.extend_from_slice(&server_hello);

    let cipher = CipherSuite::try_from(parsed_server_hello.cipher_suite)?;
    let hs = HandshakeKeys::derive(cipher, shared_secret.as_bytes(), &transcript);
    drop(shared_secret);
    let mut server_hs = hs.server;
    let mut client_hs = hs.client;

    let mut handshake_buf = VecDeque::new();
    let mut leaf_cert = None;
    let mut certificate_verify = None;
    let mut flight = ServerFlightGuard::default();
    let server_finished;

    loop {
        // A record may carry several handshake messages (RFC 8446 §5.1), so
        // drain what is buffered before reading the next record.
        // TLS records fragment handshake messages arbitrarily (RFC 8446
        // §5.1); a mirrored flight may carry a message in 1-byte heads, so
        // keep filling until a whole message is buffered.  The pre-auth
        // transcript bound caps the buffer: a valid flight never needs more.
        let msg = loop {
            if let Some(msg) = pop_handshake_message(&mut handshake_buf) {
                break msg;
            }
            validate_handshake_reassembly_budget(
                transcript.len(),
                &handshake_buf,
                cipher.hash().len() + 4,
            )?;
            fill_decrypted_handshake(
                &mut inner,
                &mut server_hs,
                &mut handshake_buf,
                transcript.len(),
                cipher.hash().len() + 4,
            )
            .await?;
        };
        match msg.typ {
            HS_ENCRYPTED_EXTENSIONS | HS_CERTIFICATE | HS_CERTIFICATE_VERIFY => {
                // CertificateVerify signs the transcript through Certificate;
                // capture that hash before the CV itself enters the transcript.
                let cv_transcript_hash =
                    (msg.typ == HS_CERTIFICATE_VERIFY).then(|| cipher.hash().digest(&transcript));
                flight.admit(&mut transcript, &msg)?;
                if msg.typ == HS_CERTIFICATE {
                    leaf_cert = Some(parse_leaf_certificate(&msg.body)?);
                }
                if msg.typ == HS_CERTIFICATE_VERIFY {
                    certificate_verify = Some(parse_certificate_verify(
                        &msg.body,
                        cv_transcript_hash.expect("captured above"),
                    )?);
                }
            }
            HS_FINISHED => {
                if !flight.complete() {
                    return Err(TransportError::Tls(
                        "Reality TLS: incomplete server handshake".into(),
                    ));
                }
                server_finished = msg.raw;
                verify_finished(cipher.hash(), &hs.server_secret, &transcript, &msg.body)?;
                break;
            }
            HS_NEW_SESSION_TICKET => {
                // NewSessionTicket is a TLS 1.3 *post*-handshake message; a
                // compliant server never sends it before Finished. Treating
                // it as ignorable (as the old code did) let an attacker
                // spin the loop forever without ever touching the transcript
                // caps below — reject it outright instead (issue #430).
                return Err(TransportError::Tls(
                    "Reality TLS: NewSessionTicket before Finished".into(),
                ));
            }
            other => {
                return Err(TransportError::Tls(format!(
                    "Reality TLS: unexpected handshake message {other}"
                )));
            }
        }
    }

    let leaf_cert =
        leaf_cert.ok_or_else(|| TransportError::Tls("Reality TLS: missing certificate".into()))?;
    let ed25519_pubkey = verify_reality_certificate(
        &leaf_cert,
        &reality_auth_key,
        &client_hello,
        &server_hello,
        mldsa65_key,
    )?;
    let certificate_verify = certificate_verify
        .ok_or_else(|| TransportError::Tls("Reality TLS: missing CertificateVerify".into()))?;
    verify_certificate_verify_ed25519(
        &ed25519_pubkey,
        &certificate_verify.transcript_hash,
        &certificate_verify.signature,
    )?;

    transcript.extend_from_slice(&server_finished);
    let app = ApplicationKeys::derive(cipher, &hs.master_secret, &transcript);

    let client_finished_body = finished_verify_data(cipher.hash(), &hs.client_secret, &transcript);
    let mut client_finished = Vec::with_capacity(4 + client_finished_body.len());
    client_finished.push(HS_FINISHED);
    put_u24(client_finished_body.len(), &mut client_finished);
    client_finished.extend_from_slice(&client_finished_body);
    let encrypted_finished = client_hs.seal(TLS_RECORD_HANDSHAKE, &client_finished)?;
    inner.write_all(&encrypted_finished).await?;
    inner.flush().await?;

    tracing::debug!(
        kex = reality_group_name(negotiated_group),
        "Reality TLS handshake complete"
    );
    Ok(RealityConnected {
        inner,
        read_key: app.server,
        write_key: app.client,
    })
}

const REALITY_MAX_RECORD_WIRE: usize = 5 + 16 * 1024 + 17;
const REALITY_INITIAL_READ_AHEAD: usize = 18 * 1024 + 512;
const REALITY_BULK_READ_AHEAD: usize = 68 * 1024;
const REALITY_MAX_USELESS_RECORDS: u8 = 32;

struct RealityReadState {
    read_key: RecordKey,
    read_raw_passthrough: bool,
    bulk_read: bool,
    eof_alert: bool,
    read_failed: bool,
    useless_records: u8,
    pending_read_err: Option<io::Error>,
    /// Unmodified wire bytes live in `wire_buf[wire_pos..wire_end]`; leftover
    /// decrypted plaintext from an opened record whose length exceeded the
    /// caller's `ReadBuf` lives in place at `wire_buf[plain_pos..plain_end]`
    /// (disjoint from `wire_pos..wire_end` and drained before any `poll_fill_wire`
    /// mutates `wire_buf`).
    wire_buf: Vec<u8>,
    wire_pos: usize,
    wire_end: usize,
    grow_wire_buf: bool,
    plain_pos: usize,
    plain_end: usize,
}

impl RealityReadState {
    fn new(read_key: RecordKey) -> Self {
        Self {
            read_key,
            read_raw_passthrough: false,
            bulk_read: false,
            eof_alert: false,
            read_failed: false,
            useless_records: 0,
            pending_read_err: None,
            wire_buf: Vec::new(),
            wire_pos: 0,
            wire_end: 0,
            grow_wire_buf: false,
            plain_pos: 0,
            plain_end: 0,
        }
    }

    fn enable_bulk_read(&mut self) -> bool {
        if self.read_raw_passthrough {
            return false;
        }
        self.bulk_read = true;
        true
    }

    fn enable_raw_read_passthrough(&mut self) -> bool {
        if self.bulk_read || self.read_failed {
            tracing::warn!(
                "Reality TLS raw read switch refused: bulk read enabled or read stream poisoned"
            );
            return false;
        }
        self.read_raw_passthrough = true;
        self.release_drained_wire_buf_for_raw();
        tracing::debug!("Reality TLS raw read passthrough enabled");
        true
    }

    fn release_drained_wire_buf_for_raw(&mut self) {
        if self.read_raw_passthrough
            && self.plain_pos == self.plain_end
            && self.wire_pos == self.wire_end
        {
            self.plain_pos = 0;
            self.plain_end = 0;
            self.wire_pos = 0;
            self.wire_end = 0;
            self.wire_buf = Vec::new();
        }
    }

    fn drain_read_plain(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        if self.plain_pos == self.plain_end {
            return false;
        }
        let n = buf.remaining().min(self.plain_end - self.plain_pos);
        buf.put_slice(&self.wire_buf[self.plain_pos..self.plain_pos + n]);
        self.plain_pos += n;
        if self.plain_pos == self.plain_end {
            self.plain_pos = 0;
            self.plain_end = 0;
            self.release_drained_wire_buf_for_raw();
        }
        true
    }

    fn drain_wire_raw(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let avail = self.wire_end - self.wire_pos;
        if avail == 0 {
            return false;
        }
        let n = buf.remaining().min(avail);
        buf.put_slice(&self.wire_buf[self.wire_pos..self.wire_pos + n]);
        self.wire_pos += n;
        if self.wire_pos == self.wire_end {
            self.release_drained_wire_buf_for_raw();
        }
        true
    }

    fn poison_read(&mut self) {
        debug_assert_eq!(self.plain_pos, self.plain_end);
        self.read_failed = true;
        self.wire_pos = 0;
        self.wire_end = 0;
        self.plain_pos = 0;
        self.plain_end = 0;
        self.wire_buf = Vec::new();
    }

    fn finish_or_stash_read_err(
        &mut self,
        already_filled: bool,
        err: io::Error,
    ) -> Poll<io::Result<()>> {
        self.poison_read();
        if already_filled {
            self.pending_read_err = Some(err);
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(err))
        }
    }

    fn tick_useless_record(&mut self) -> Option<io::Error> {
        self.useless_records = self.useless_records.saturating_add(1);
        (self.useless_records > REALITY_MAX_USELESS_RECORDS).then(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Reality TLS: too many consecutive empty or control records",
            )
        })
    }

    fn poll_fill_wire<R: AsyncRead + Unpin>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        min_total: usize,
    ) -> Poll<io::Result<usize>> {
        debug_assert_eq!(self.plain_pos, self.plain_end);
        if self.wire_pos == self.wire_end {
            self.wire_pos = 0;
            self.wire_end = 0;
        } else if self.wire_pos > 0
            && (self.wire_buf.len() - self.wire_pos < min_total.max(REALITY_MAX_RECORD_WIRE)
                || self.wire_end == self.wire_buf.len()
                || self.wire_pos >= self.wire_buf.len() / 2)
        {
            self.wire_buf.copy_within(self.wire_pos..self.wire_end, 0);
            self.wire_end -= self.wire_pos;
            self.wire_pos = 0;
        }

        if self.wire_buf.is_empty() {
            self.wire_buf
                .resize(REALITY_INITIAL_READ_AHEAD.max(min_total), 0);
        } else if self.grow_wire_buf && self.wire_buf.len() < REALITY_BULK_READ_AHEAD {
            self.wire_buf
                .resize(REALITY_BULK_READ_AHEAD.max(min_total), 0);
            self.grow_wire_buf = false;
        } else if self.wire_buf.len() < min_total {
            self.wire_buf.resize(min_total, 0);
        }

        let mut rb = ReadBuf::new(&mut self.wire_buf[self.wire_end..]);
        ready!(Pin::new(inner).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        self.wire_end += n;
        if self.wire_end == self.wire_buf.len() && self.wire_buf.len() < REALITY_BULK_READ_AHEAD {
            self.grow_wire_buf = true;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_read<R: AsyncRead + Unpin>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let filled_before = buf.filled().len();
        if self.drain_read_plain(buf)
            && (!self.bulk_read || self.read_raw_passthrough || buf.remaining() == 0)
        {
            return Poll::Ready(Ok(()));
        }
        if buf.filled().len() > filled_before {
            if self.pending_read_err.is_some() || self.read_failed || self.eof_alert {
                return Poll::Ready(Ok(()));
            }
        } else {
            if let Some(err) = self.pending_read_err.take() {
                return Poll::Ready(Err(err));
            }
            if self.read_failed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Reality TLS: read stream poisoned by prior fatal error",
                )));
            }
            if self.eof_alert {
                return Poll::Ready(Ok(()));
            }
            if self.read_raw_passthrough {
                if self.drain_wire_raw(buf) {
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(inner).poll_read(cx, buf);
            }
        }

        loop {
            let have_plain = buf.filled().len() > filled_before;
            let avail = self.wire_end - self.wire_pos;
            if avail < 5 {
                if have_plain {
                    return Poll::Ready(Ok(()));
                }
                let n = ready!(self.poll_fill_wire(inner, cx, 5))?;
                if n == 0 {
                    if self.wire_pos == self.wire_end {
                        return Poll::Ready(Ok(()));
                    }
                    self.poison_read();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Reality TLS: EOF mid record header",
                    )));
                }
                continue;
            }

            let header = [
                self.wire_buf[self.wire_pos],
                self.wire_buf[self.wire_pos + 1],
                self.wire_buf[self.wire_pos + 2],
                self.wire_buf[self.wire_pos + 3],
                self.wire_buf[self.wire_pos + 4],
            ];
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if len > 18 * 1024 {
                return self.finish_or_stash_read_err(
                    have_plain,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS record too large: {len}"),
                    ),
                );
            }
            let record_total = 5 + len;
            if avail < record_total {
                if have_plain {
                    return Poll::Ready(Ok(()));
                }
                let n = ready!(self.poll_fill_wire(inner, cx, record_total))?;
                if n == 0 {
                    self.poison_read();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Reality TLS: EOF mid record body",
                    )));
                }
                continue;
            }

            let body_start = self.wire_pos + 5;
            let body_end = self.wire_pos + record_total;
            self.wire_pos = body_end;
            if header[0] == TLS_RECORD_CHANGE_CIPHER_SPEC {
                if len != 1 || self.wire_buf[body_start] != 1 {
                    return self.finish_or_stash_read_err(
                        have_plain,
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Reality TLS: malformed post-handshake CCS record",
                        ),
                    );
                }
                if let Some(err) = self.tick_useless_record() {
                    return self.finish_or_stash_read_err(have_plain, err);
                }
                continue;
            }
            if header[0] != TLS_RECORD_APPLICATION_DATA {
                return self.finish_or_stash_read_err(
                    have_plain,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Reality TLS: unexpected post-handshake record type {}",
                            header[0]
                        ),
                    ),
                );
            }

            let (inner_type, plain_len) = match self
                .read_key
                .open_in_place(&header, &mut self.wire_buf[body_start..body_end])
            {
                Ok(opened) => opened,
                Err(e) => return self.finish_or_stash_read_err(have_plain, transport_io_error(e)),
            };
            match inner_type {
                TLS_RECORD_APPLICATION_DATA => {
                    if plain_len == 0 {
                        if let Some(err) = self.tick_useless_record() {
                            return self.finish_or_stash_read_err(have_plain, err);
                        }
                        continue;
                    }
                    self.useless_records = 0;
                    let plain = &self.wire_buf[body_start..body_start + plain_len];
                    let direct = plain_len.min(buf.remaining());
                    buf.put_slice(&plain[..direct]);
                    if direct < plain_len {
                        self.plain_pos = body_start + direct;
                        self.plain_end = body_start + plain_len;
                        return Poll::Ready(Ok(()));
                    }
                    if !self.bulk_read || buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                TLS_RECORD_ALERT => {
                    let alert = &self.wire_buf[body_start..body_start + plain_len];
                    if alert.len() == 2 && alert[1] == 0 {
                        self.eof_alert = true;
                        return Poll::Ready(Ok(()));
                    }
                    if alert.len() == 2 && alert[1] == 90 {
                        if let Some(err) = self.tick_useless_record() {
                            return self.finish_or_stash_read_err(have_plain, err);
                        }
                        continue;
                    }
                    return self.finish_or_stash_read_err(
                        have_plain,
                        io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("Reality TLS: peer alert {alert:?}"),
                        ),
                    );
                }
                TLS_RECORD_HANDSHAKE => {
                    if let Some(err) = self.tick_useless_record() {
                        return self.finish_or_stash_read_err(have_plain, err);
                    }
                }
                other => {
                    return self.finish_or_stash_read_err(
                        have_plain,
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("Reality TLS: unexpected inner record type {other}"),
                        ),
                    );
                }
            }
        }
    }
}

struct RealityWriteState {
    write_key: RecordKey,
    write_raw_passthrough: bool,
    /// Sealed ciphertext of the in-flight write batch; the bytes not yet
    /// handed to the inner transport are `write_frame[write_pos..]`.
    /// The buffer survives a completed drain — it is cleared in place and
    /// its capacity reused by the next batch — so after the first write
    /// the steady state seals without allocating. Invariant: the buffer
    /// is empty exactly when no write is pending.
    write_frame: Vec<u8>,
    write_pos: usize,
}

impl RealityWriteState {
    fn new(write_key: RecordKey) -> Self {
        Self {
            write_key,
            write_raw_passthrough: false,
            write_frame: Vec::new(),
            write_pos: 0,
        }
    }

    fn enable_raw_write_passthrough(&mut self) -> bool {
        // Undrained ciphertext does not block the switch: poll_write,
        // poll_flush and poll_shutdown all drain the pending frame before
        // any further byte reaches the transport, and the pending bytes
        // are already-sealed records, so the wire order — the final TLS
        // ciphertext first, the raw bytes after it — holds structurally
        // (issue #974).
        self.write_raw_passthrough = true;
        if self.write_frame.is_empty() && self.write_frame.capacity() > 0 {
            // Nothing left to drain: no drain will ever run again, so the
            // scratch release in `drain_pending_write` cannot fire — drop
            // the capacity here instead. With ciphertext still pending
            // the release happens when that drain completes.
            self.write_frame = Vec::new();
        }
        tracing::debug!("Reality TLS raw write passthrough enabled");
        true
    }

    fn drain_pending_write<W: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.write_frame.is_empty() {
            return Poll::Ready(Ok(()));
        }

        while self.write_pos < self.write_frame.len() {
            match Pin::new(&mut *inner).poll_write(cx, &self.write_frame[self.write_pos..])? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "reality tls: zero write",
                    )));
                }
                Poll::Ready(n) => self.write_pos += n,
            }
        }

        self.write_pos = 0;
        if self.write_raw_passthrough {
            // DIRECT never seals again, so the scratch capacity is dead
            // weight for the rest of the connection — release it rather
            // than hold one batch-sized allocation per raw stream.
            self.write_frame = Vec::new();
        } else {
            // Cleared in place, the batch-sized capacity is reused by the
            // next seal: the non-DIRECT steady state allocates the frame
            // buffer once after the handshake, not once per write.
            self.write_frame.clear();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_write<W: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut W,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Drain any in-flight record first. If the drain is still
        // Pending, nothing from the incoming `buf` has been consumed —
        // return Pending so the caller retries with the same buffer.
        // If the drain completes, fall through to seal the new buffer
        // rather than reporting the *old* record's length against the
        // new buffer (AsyncWrite does not guarantee the same buffer is
        // presented after a Pending).
        if !self.write_frame.is_empty() {
            match self.drain_pending_write(inner, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if self.write_raw_passthrough {
            return Pin::new(inner).poll_write(cx, buf);
        }

        // TLS records carry a u16 length: chunk large writes into
        // standard 16 KiB records instead of letting the length field
        // wrap (which would desynchronise the peer's TLS reader). Up to
        // `MAX_WRITE_BATCH` of plaintext is sealed into one buffer.
        let chunk_len = buf.len().min(MAX_WRITE_BATCH);
        let records = chunk_len.div_ceil(MAX_RECORD_PLAINTEXT);
        // The frame is empty here (drained above), so this reserve only
        // grows the scratch when a batch is the largest seen so far;
        // same-size-or-smaller later writes seal into the existing
        // capacity without allocating.
        self.write_frame
            .reserve(chunk_len + records * RECORD_OVERHEAD);
        for record in buf[..chunk_len].chunks(MAX_RECORD_PLAINTEXT) {
            self.write_key
                .seal_into(&mut self.write_frame, TLS_RECORD_APPLICATION_DATA, record)
                .map_err(transport_io_error)?;
        }
        debug_assert_eq!(self.write_pos, 0, "drained frame restarts at zero");
        // The records are buffered; report chunk_len immediately whether
        // or not the drain completes now. The next poll_write /
        // poll_flush / poll_shutdown drains them. Returning Pending here
        // would be unsafe: the sealed plaintext length would be reported
        // against whatever buffer arrives on the next poll.
        match self.drain_pending_write(inner, cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(chunk_len)),
        }
    }

    fn poll_write_vectored<W: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut W,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if !self.write_frame.is_empty() {
            ready!(self.drain_pending_write(inner, cx))?;
        }
        if self.write_raw_passthrough {
            return Pin::new(inner).poll_write_vectored(cx, bufs);
        }

        let mut non_empty = 0usize;
        let mut first_slice: &[u8] = &[];
        let mut total = 0usize;
        for b in bufs {
            if !b.is_empty() {
                if non_empty == 0 {
                    first_slice = b;
                }
                non_empty += 1;
                total = total.saturating_add(b.len());
            }
        }
        if non_empty == 0 {
            return Poll::Ready(Ok(0));
        }
        if non_empty == 1 {
            return self.poll_write(inner, cx, first_slice);
        }

        let chunk_len = total.min(MAX_WRITE_BATCH);
        let records = chunk_len.div_ceil(MAX_RECORD_PLAINTEXT);
        self.write_frame
            .reserve(chunk_len + records * RECORD_OVERHEAD);

        let mut stage = [0u8; MAX_RECORD_PLAINTEXT];
        let mut stage_len = 0usize;
        let mut remaining = chunk_len;
        let mut sealed = 0usize;
        let mut seal_err = None;

        'outer: for b in bufs {
            if remaining == 0 {
                break;
            }
            let take_total = b.len().min(remaining);
            let mut slice = &b[..take_total];
            remaining -= take_total;

            while !slice.is_empty() {
                if stage_len == 0 && slice.len() >= MAX_RECORD_PLAINTEXT {
                    if let Err(e) = self.write_key.seal_into(
                        &mut self.write_frame,
                        TLS_RECORD_APPLICATION_DATA,
                        &slice[..MAX_RECORD_PLAINTEXT],
                    ) {
                        seal_err = Some(e);
                        break 'outer;
                    }
                    sealed += MAX_RECORD_PLAINTEXT;
                    slice = &slice[MAX_RECORD_PLAINTEXT..];
                } else {
                    let copy_n = (MAX_RECORD_PLAINTEXT - stage_len).min(slice.len());
                    stage[stage_len..stage_len + copy_n].copy_from_slice(&slice[..copy_n]);
                    stage_len += copy_n;
                    slice = &slice[copy_n..];
                    if stage_len == MAX_RECORD_PLAINTEXT {
                        if let Err(e) = self.write_key.seal_into(
                            &mut self.write_frame,
                            TLS_RECORD_APPLICATION_DATA,
                            &stage,
                        ) {
                            stage_len = 0;
                            seal_err = Some(e);
                            break 'outer;
                        }
                        sealed += MAX_RECORD_PLAINTEXT;
                        stage_len = 0;
                    }
                }
            }
        }

        if stage_len > 0 && seal_err.is_none() {
            match self.write_key.seal_into(
                &mut self.write_frame,
                TLS_RECORD_APPLICATION_DATA,
                &stage[..stage_len],
            ) {
                Ok(()) => sealed += stage_len,
                Err(e) => seal_err = Some(e),
            }
        }
        if sealed == 0 {
            return Poll::Ready(Err(transport_io_error(
                seal_err.expect("non-empty vectored write sealed zero bytes without error"),
            )));
        }
        debug_assert_eq!(self.write_pos, 0, "drained frame restarts at zero");
        match self.drain_pending_write(inner, cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(sealed)),
        }
    }

    fn poll_flush<W: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Poll::Ready(done) = self.drain_pending_write(inner, cx) {
            done?;
        } else {
            return Poll::Pending;
        }
        Pin::new(inner).poll_flush(cx)
    }

    fn poll_shutdown<W: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Poll::Ready(done) = self.drain_pending_write(inner, cx) {
            done?;
        } else {
            return Poll::Pending;
        }
        Pin::new(inner).poll_shutdown(cx)
    }
}

pub(crate) struct RealityTlsStream {
    inner: Box<dyn Stream>,
    read: RealityReadState,
    write: RealityWriteState,
}

pub(crate) struct RealityTlsReadHalf<R> {
    inner: R,
    state: RealityReadState,
}

pub(crate) struct RealityTlsWriteHalf<W> {
    inner: W,
    state: RealityWriteState,
}

impl RealityTlsStream {
    pub(crate) fn new(inner: Box<dyn Stream>, read_key: RecordKey, write_key: RecordKey) -> Self {
        Self {
            inner,
            read: RealityReadState::new(read_key),
            write: RealityWriteState::new(write_key),
        }
    }

    pub(crate) fn enable_bulk_read(&mut self) -> bool {
        self.read.enable_bulk_read()
    }

    pub(crate) fn enable_raw_read_passthrough(&mut self) -> bool {
        self.read.enable_raw_read_passthrough()
    }

    pub(crate) fn enable_raw_write_passthrough(&mut self) -> bool {
        self.write.enable_raw_write_passthrough()
    }

    pub(crate) fn can_split(&self) -> bool {
        crate::can_split_stream(&*self.inner)
    }

    pub(crate) fn into_split(self) -> std::result::Result<crate::SplitStream, Box<dyn Stream>> {
        match crate::try_split_stream(self.inner) {
            Ok((r, w)) => Ok((
                Box::new(RealityTlsReadHalf {
                    inner: r,
                    state: self.read,
                }),
                Box::new(RealityTlsWriteHalf {
                    inner: w,
                    state: self.write,
                }),
            )),
            Err(inner) => Err(Box::new(Self {
                inner,
                read: self.read,
                write: self.write,
            })),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for RealityTlsReadHalf<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.state.poll_read(&mut this.inner, cx, buf)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for RealityTlsWriteHalf<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.state.poll_write(&mut this.inner, cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.state.poll_write_vectored(&mut this.inner, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        !self.state.write_raw_passthrough || self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.state.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.state.poll_shutdown(&mut this.inner, cx)
    }
}

impl<W: AsyncWrite + Unpin + Send> crate::SplitStreamWrite for RealityTlsWriteHalf<W> {}

impl AsyncRead for RealityTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.read.poll_read(&mut this.inner, cx, buf)
    }
}

impl AsyncWrite for RealityTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.write.poll_write(&mut this.inner, cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.write.poll_write_vectored(&mut this.inner, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        !self.write.write_raw_passthrough || self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_shutdown(&mut this.inner, cx)
    }
}

pub(crate) fn spawn_reality_stream(state: RealityConnected) -> Box<dyn Stream> {
    Box::new(RealityTlsStream::new(
        state.inner,
        state.read_key,
        state.write_key,
    ))
}

fn transport_io_error(e: TransportError) -> io::Error {
    // Keep `Io` payloads verbatim — `raw_os_error` feeds downstream
    // local-resource classification (issue #680).
    match e {
        TransportError::Io(io) => io,
        e => io::Error::other(e),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent handshake input (SNI, ALPN, random, both key shares, auth key, config, profile)"
)]
pub(crate) fn build_reality_client_hello(
    server_name: &str,
    alpn: &[String],
    random: &[u8; 32],
    key_share: &[u8; 32],
    x25519_mlkem768: Option<(&[u8], &[u8; 32])>,
    auth_key: &[u8; 32],
    reality: &RealityConfig,
    profile: HelloProfile,
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    // The hello comes back with a zeroed 32-byte session_id at [39..71];
    // the seal below authenticates those exact bytes as AAD, so nothing
    // but the session_id may change after this point.
    let mut hello = build_client_hello(
        profile,
        &HelloParams {
            server_name,
            alpn,
            random,
            x25519_public: key_share,
            x25519_mlkem768,
        },
    )?;

    let auth_key = hkdf_sha256(auth_key, &hello[4 + 2..4 + 2 + 20], b"REALITY", 32);
    let mut aead_key = Zeroizing::new([0u8; 32]);
    aead_key.copy_from_slice(&auth_key);

    let mut reality_plain = Zeroizing::new([0u8; 16]);
    // Protocol timestamp: the injected protocol clock when present
    // (`ntp:` offset per issue #974), else the OS clock.
    let unix = reality.protocol_clock.unwrap_or(SystemTime::now)()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| TransportError::Tls(format!("system clock before UNIX_EPOCH: {e}")))?
        .as_secs() as u32;
    // Auth payload layout must match the server's expectation.  The first
    // three bytes are the REALITY ClientVer triple, which Xray servers DO
    // validate against `minClientVer` / `maxClientVer` when configured
    // (common on 3x-ui setups, e.g. `minClientVer: 1.8.2`); a client below
    // the minimum is treated as a prober and proxied to `dest`.  Send the
    // version an up-to-date Xray client sends (its own core version).
    reality_plain[..3].copy_from_slice(&REALITY_CLIENT_VERSION);
    reality_plain[3] = 0;
    reality_plain[4..8].copy_from_slice(&unix.to_be_bytes());
    reality_plain[8..16].copy_from_slice(&reality.short_id);

    let cipher = Aes256Gcm::new_from_slice(&*aead_key)
        .map_err(|e| TransportError::Tls(format!("Reality AES-GCM key: {e}")))?;
    let nonce = Nonce::from_slice(&random[20..32]);
    let mut session_id = Zeroizing::new(reality_plain.to_vec());
    let tag = cipher
        .encrypt_in_place_detached(nonce, &hello, &mut session_id)
        .map_err(|e| TransportError::Tls(format!("Reality session_id seal: {e}")))?;
    session_id.extend_from_slice(&tag);
    if session_id.len() != 32 {
        return Err(TransportError::Tls(
            "Reality session_id must be exactly 32 bytes".into(),
        ));
    }
    hello[39..71].copy_from_slice(&session_id);
    Ok((hello, aead_key))
}

fn wrap_plain_record_version(typ: u8, payload: &[u8], version: [u8; 2]) -> Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(TransportError::Tls("TLS record payload too large".into()));
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(typ);
    out.extend_from_slice(&version);
    put_u16(payload.len() as u16, &mut out);
    out.extend_from_slice(payload);
    Ok(out)
}

/// TLS 1.3 permits 0x0301 on the first ClientHello record for middlebox
/// compatibility, so the client-side writer keeps that legacy shape.
pub(crate) fn wrap_plain_record(typ: u8, payload: &[u8]) -> Result<Vec<u8>> {
    wrap_plain_record_version(typ, payload, [0x03, 0x01])
}

/// Server responses use the TLS 1.3 record version. uTLS clients reject a
/// ServerHello flight wrapped as 0x0301 even though they accept that version
/// on an inbound ClientHello.
pub(crate) fn wrap_plain_record_tls13(typ: u8, payload: &[u8]) -> Result<Vec<u8>> {
    wrap_plain_record_version(typ, payload, [0x03, 0x03])
}

async fn read_plain_handshake<R: AsyncRead + Unpin>(r: &mut R, expected: u8) -> Result<Vec<u8>> {
    loop {
        let record = read_record(r).await?.ok_or_else(|| {
            TransportError::Tls("Reality TLS: EOF while reading ServerHello".into())
        })?;
        if record.typ == TLS_RECORD_CHANGE_CIPHER_SPEC {
            continue;
        }
        if record.typ != TLS_RECORD_HANDSHAKE {
            return Err(TransportError::Tls(format!(
                "Reality TLS: expected handshake record, got {}",
                record.typ
            )));
        }
        if record.payload.len() < 4 || record.payload[0] != expected {
            return Err(TransportError::Tls(
                "Reality TLS: unexpected plaintext handshake".into(),
            ));
        }
        let len = read_u24(&record.payload[1..4]);
        if record.payload.len() != 4 + len {
            return Err(TransportError::Tls(
                "Reality TLS: fragmented plaintext ServerHello is not supported".into(),
            ));
        }
        return Ok(record.payload);
    }
}

fn validate_handshake_reassembly_budget(
    transcript_len: usize,
    out: &VecDeque<u8>,
    finished_len: usize,
) -> Result<()> {
    // The pre-auth cap is a cap on CertificateVerify's transcript inputs.
    // Finished is authenticated independently of that cap, so reassembly has
    // exactly one suite-sized Finished frame of additional room.  This keeps
    // the v1 boundary where EE+C+CV may occupy the full 64 KiB and Finished
    // still completes, without allowing an over-large non-Finished message.
    let hard_remaining = MAX_PRE_AUTH_TRANSCRIPT_LEN
        .saturating_add(finished_len)
        .saturating_sub(transcript_len);
    if out.len() > hard_remaining {
        return Err(TransportError::ResourceLimit(format!(
            "Reality TLS: fragmented handshake reassembly exceeded {MAX_PRE_AUTH_TRANSCRIPT_LEN} bytes"
        )));
    }
    if out.len() >= 4 {
        let header = out.iter().copied().take(4).collect::<Vec<_>>();
        let declared = 4 + read_u24(&header[1..4]);
        let remaining = if header[0] == HS_FINISHED {
            hard_remaining
        } else {
            MAX_PRE_AUTH_TRANSCRIPT_LEN.saturating_sub(transcript_len)
        };
        if declared > remaining {
            return Err(TransportError::ResourceLimit(format!(
                "Reality TLS: fragmented handshake message of {declared} bytes exceeds the remaining pre-auth budget {remaining}"
            )));
        }
    }
    Ok(())
}

async fn fill_decrypted_handshake<R: AsyncRead + Unpin>(
    r: &mut R,
    key: &mut RecordKey,
    out: &mut VecDeque<u8>,
    transcript_len: usize,
    finished_len: usize,
) -> Result<()> {
    loop {
        let record = read_record(r).await?.ok_or_else(|| {
            TransportError::Tls("Reality TLS: EOF during encrypted handshake".into())
        })?;
        if record.typ == TLS_RECORD_CHANGE_CIPHER_SPEC {
            continue;
        }
        if record.typ != TLS_RECORD_APPLICATION_DATA {
            return Err(TransportError::Tls(format!(
                "Reality TLS: expected encrypted record, got {}",
                record.typ
            )));
        }
        tracing::debug!(
            record_version = format_args!("{:02x}{:02x}", record.header[1], record.header[2]),
            record_len = record.payload.len(),
            "Reality TLS decrypting encrypted handshake record"
        );
        let (inner_type, plaintext) = key.open(&record.header, &record.payload)?;
        match inner_type {
            TLS_RECORD_HANDSHAKE => {
                let remaining = MAX_PRE_AUTH_TRANSCRIPT_LEN
                    .saturating_add(finished_len)
                    .saturating_sub(transcript_len)
                    .saturating_sub(out.len());
                if plaintext.len() > remaining {
                    return Err(TransportError::ResourceLimit(format!(
                        "Reality TLS: encrypted handshake fragment exceeds the remaining pre-auth budget {remaining}"
                    )));
                }
                out.extend(plaintext);
                validate_handshake_reassembly_budget(transcript_len, out, finished_len)?;
                return Ok(());
            }
            TLS_RECORD_ALERT => {
                return Err(TransportError::Tls("Reality TLS: server alert".into()));
            }
            _ => {}
        }
    }
}

pub(crate) struct TlsRecord {
    pub(crate) header: [u8; 5],
    pub(crate) typ: u8,
    pub(crate) payload: Vec<u8>,
}

pub(crate) async fn read_record<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<TlsRecord>> {
    let mut header = [0u8; 5];
    match r.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 18 * 1024 {
        return Err(TransportError::Tls(format!("TLS record too large: {len}")));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some(TlsRecord {
        header,
        typ: header[0],
        payload,
    }))
}

/// All fields borrow the raw ServerHello: parsing allocates nothing.
struct ParsedServerHello<'a> {
    cipher_suite: u16,
    session_id: &'a [u8],
    /// `GROUP_X25519` (32-byte share) or `GROUP_X25519_MLKEM768`
    /// (ML-KEM-768 ciphertext || X25519 share).
    group: u16,
    key_share: &'a [u8],
}

pub(crate) const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn parse_server_hello(raw: &[u8]) -> Result<ParsedServerHello<'_>> {
    if raw.len() < 42 || raw[0] != HS_SERVER_HELLO {
        return Err(TransportError::Tls("invalid ServerHello".into()));
    }
    let body_len = read_u24(&raw[1..4]);
    if raw.len() != 4 + body_len {
        return Err(TransportError::Tls("truncated ServerHello".into()));
    }
    let body = &raw[4..];
    if body[0..2] != [0x03, 0x03] {
        return Err(TransportError::Tls(
            "Reality TLS: server selected a non-TLS1.3 legacy version".into(),
        ));
    }
    if body[2..34] == HRR_RANDOM {
        return Err(TransportError::Tls(
            "Reality TLS: HelloRetryRequest is not supported".into(),
        ));
    }
    let mut pos = 34;
    let sid_len = take_u8(body, &mut pos)? as usize;
    let session_id = take(body, &mut pos, sid_len)?;
    let cipher_suite = take_u16(body, &mut pos)?;
    let compression = take_u8(body, &mut pos)?;
    if compression != 0 {
        return Err(TransportError::Tls(
            "Reality TLS: invalid ServerHello compression".into(),
        ));
    }
    let ext_len = take_u16(body, &mut pos)? as usize;
    let exts = take(body, &mut pos, ext_len)?;
    let mut key_share = None;
    let mut tls13 = false;
    let mut epos = 0;
    while epos < exts.len() {
        let typ = take_u16(exts, &mut epos)?;
        let len = take_u16(exts, &mut epos)? as usize;
        let data = take(exts, &mut epos, len)?;
        match typ {
            43 => tls13 = data == [0x03, 0x04],
            EXT_KEY_SHARE => {
                let mut p = 0;
                let group = take_u16(data, &mut p)?;
                let klen = take_u16(data, &mut p)? as usize;
                let bytes = take(data, &mut p, klen)?;
                // The ServerHello KeyShareEntry is the whole extension
                // body; a trailing byte means the peer's framing is off.
                if p != data.len() {
                    return Err(TransportError::Tls(
                        "Reality TLS: trailing bytes in server key_share".into(),
                    ));
                }
                tracing::debug!(
                    group = format_args!("0x{group:04x}"),
                    kex = reality_group_name(group),
                    key_len = bytes.len(),
                    "Reality TLS ServerHello key_share"
                );
                // The browser profiles advertise more groups than the
                // handshake can complete; a peer that picks one of them
                // must fail loudly, not degrade.
                let expected = match group {
                    GROUP_X25519 => Some(32),
                    GROUP_X25519_MLKEM768 => Some(MLKEM768_CIPHERTEXT_BYTES + 32),
                    _ => None,
                };
                let Some(expected) = expected else {
                    return Err(TransportError::Tls(format!(
                        "Reality TLS: server selected key-share group 0x{group:04x}; \
                         only X25519 and X25519MLKEM768 are supported"
                    )));
                };
                if bytes.len() != expected {
                    return Err(TransportError::Tls(format!(
                        "Reality TLS: server key-share group 0x{group:04x} carried \
                         {} bytes, expected {expected}",
                        bytes.len()
                    )));
                }
                key_share = Some((group, bytes));
            }
            _ => {}
        }
    }
    if !tls13 {
        return Err(TransportError::Tls(
            "Reality TLS: server did not negotiate TLS 1.3".into(),
        ));
    }
    let (group, key_share) =
        key_share.ok_or_else(|| TransportError::Tls("Reality TLS: missing key share".into()))?;
    Ok(ParsedServerHello {
        cipher_suite,
        session_id,
        group,
        key_share,
    })
}

struct HandshakeMessage {
    typ: u8,
    body: Vec<u8>,
    raw: Vec<u8>,
}

/// Enforces the pre-authentication server-flight bounds from issue #430:
/// `EncryptedExtensions`, `Certificate` and `CertificateVerify` must each
/// appear at most once, in that order, and the running transcript may not
/// exceed [`MAX_PRE_AUTH_HS_MESSAGES`] messages / [`MAX_PRE_AUTH_TRANSCRIPT_LEN`]
/// bytes. `admit` is the only way `transcript` grows during the loop in
/// [`reality_handshake`], so every accepted message is checked before it is
/// appended.
#[derive(Default)]
struct ServerFlightGuard {
    message_count: usize,
    saw_encrypted_extensions: bool,
    saw_certificate: bool,
    saw_certificate_verify: bool,
}

impl ServerFlightGuard {
    /// Validate and, if accepted, append `msg.raw` to `transcript`. Only
    /// called for `EncryptedExtensions` / `Certificate` / `CertificateVerify`
    /// — `Finished` and `NewSessionTicket` are handled by the caller.
    fn admit(&mut self, transcript: &mut Vec<u8>, msg: &HandshakeMessage) -> Result<()> {
        self.message_count += 1;
        if self.message_count > MAX_PRE_AUTH_HS_MESSAGES {
            return Err(TransportError::Tls(format!(
                "Reality TLS: server flight exceeded {MAX_PRE_AUTH_HS_MESSAGES} pre-authentication handshake messages"
            )));
        }
        if transcript.len() + msg.raw.len() > MAX_PRE_AUTH_TRANSCRIPT_LEN {
            return Err(TransportError::Tls(format!(
                "Reality TLS: server flight transcript exceeded {MAX_PRE_AUTH_TRANSCRIPT_LEN} bytes"
            )));
        }
        match msg.typ {
            HS_ENCRYPTED_EXTENSIONS => {
                if self.saw_encrypted_extensions || self.saw_certificate || self.saw_certificate_verify
                {
                    return Err(TransportError::Tls(
                        "Reality TLS: unexpected EncryptedExtensions in server flight".into(),
                    ));
                }
                self.saw_encrypted_extensions = true;
            }
            HS_CERTIFICATE => {
                if !self.saw_encrypted_extensions || self.saw_certificate || self.saw_certificate_verify
                {
                    return Err(TransportError::Tls(
                        "Reality TLS: unexpected Certificate in server flight".into(),
                    ));
                }
                self.saw_certificate = true;
            }
            HS_CERTIFICATE_VERIFY => {
                if !self.saw_certificate || self.saw_certificate_verify {
                    return Err(TransportError::Tls(
                        "Reality TLS: unexpected CertificateVerify in server flight".into(),
                    ));
                }
                self.saw_certificate_verify = true;
            }
            other => unreachable!(
                "ServerFlightGuard::admit called for handshake type {other}, which is not part of the pre-Finished flight"
            ),
        }
        transcript.extend_from_slice(&msg.raw);
        Ok(())
    }

    /// True once all three mandatory pre-`Finished` flight messages have
    /// been seen exactly once, in order.
    fn complete(&self) -> bool {
        self.saw_encrypted_extensions && self.saw_certificate && self.saw_certificate_verify
    }
}

fn pop_handshake_message(buf: &mut VecDeque<u8>) -> Option<HandshakeMessage> {
    if buf.len() < 4 {
        return None;
    }
    let header: Vec<u8> = buf.iter().copied().take(4).collect();
    let len = read_u24(&header[1..4]);
    if buf.len() < 4 + len {
        return None;
    }
    let raw = buf.drain(..4 + len).collect::<Vec<_>>();
    let body = raw[4..].to_vec();
    Some(HandshakeMessage {
        typ: raw[0],
        body,
        raw,
    })
}

fn parse_leaf_certificate(body: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;
    let ctx_len = take_u8(body, &mut pos)? as usize;
    take(body, &mut pos, ctx_len)?;
    let list_len = take_u24(body, &mut pos)?;
    let list = take(body, &mut pos, list_len)?;
    let mut list_pos = 0;
    let cert_len = take_u24(list, &mut list_pos)?;
    let cert = take(list, &mut list_pos, cert_len)?.to_vec();
    Ok(cert)
}

fn verify_reality_certificate(
    cert_der: &[u8],
    auth_key: &[u8; 32],
    client_hello: &[u8],
    server_hello: &[u8],
    mldsa65_key: Option<&boring::mldsa::MlDsaPublicKey>,
) -> Result<[u8; 32]> {
    let Some(parts) = extract_ed25519_cert_parts(cert_der) else {
        return Err(TransportError::Tls(
            "Reality authentication failed: leaf certificate is not Ed25519".into(),
        ));
    };
    let ed25519_pubkey = parts.pubkey;
    // Xray's `VerifyPeerCertificate` sums the Ed25519 HMAC without resetting,
    // then writes the raw ClientHello and ServerHello into the same HMAC
    // when `Mldsa65Verify` is set. `Sum` does not clear that state.
    let mut h = <HmacSha512 as Mac>::new_from_slice(auth_key)
        .map_err(|e| TransportError::Tls(format!("Reality HMAC-SHA512 init: {e}")))?;
    h.update(&ed25519_pubkey);
    let expected = h.clone().finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(parts.signature)) {
        return Err(TransportError::Tls(
            "Reality authentication failed: certificate signature HMAC mismatch".into(),
        ));
    }
    let Some(key) = mldsa65_key else {
        return Ok(ed25519_pubkey);
    };
    let Some(extension) = parts.first_extension else {
        return Err(TransportError::Tls(
            "Reality authentication failed: ML-DSA-65 signature extension is missing".into(),
        ));
    };
    h.update(client_hello);
    h.update(server_hello);
    let digest = h.finalize().into_bytes();
    key.verify(digest.as_slice(), extension).map_err(|_| {
        TransportError::Tls("Reality authentication failed: ML-DSA-65 signature mismatch".into())
    })?;
    Ok(ed25519_pubkey)
}

struct ParsedCertificateVerify {
    transcript_hash: Vec<u8>,
    signature: Vec<u8>,
}

fn parse_certificate_verify(
    body: &[u8],
    transcript_hash: Vec<u8>,
) -> Result<ParsedCertificateVerify> {
    let mut pos = 0;
    let scheme = take_u16(body, &mut pos)?;
    let sig_len = take_u16(body, &mut pos)? as usize;
    let signature = take(body, &mut pos, sig_len)?.to_vec();
    if pos != body.len() || scheme != 0x0807 || signature.len() != 64 {
        return Err(TransportError::Tls(
            "Reality TLS: CertificateVerify is not a canonical Ed25519 signature".into(),
        ));
    }
    Ok(ParsedCertificateVerify {
        transcript_hash,
        signature,
    })
}

fn verify_certificate_verify_ed25519(
    public_key: &[u8; 32],
    transcript_hash: &[u8],
    signature: &[u8],
) -> Result<()> {
    // SubjectPublicKeyInfo for Ed25519: SEQ(SEQ(OID 1.3.101.112), BITSTRING key).
    let mut spki = Vec::with_capacity(44);
    spki.extend_from_slice(&[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    spki.extend_from_slice(public_key);
    let key = boring::pkey::PKey::public_key_from_der(&spki)
        .map_err(|e| TransportError::Tls(format!("Reality Ed25519 public key: {e}")))?;
    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(transcript_hash);
    let mut verifier = boring::sign::Verifier::new_without_digest(&key)
        .map_err(|e| TransportError::Tls(format!("Reality CertificateVerify verifier: {e}")))?;
    let valid = verifier
        .verify_oneshot(signature, &signed)
        .map_err(|e| TransportError::Tls(format!("Reality CertificateVerify verification: {e}")))?;
    if valid {
        Ok(())
    } else {
        Err(TransportError::Tls(
            "Reality TLS: CertificateVerify Ed25519 signature mismatch".into(),
        ))
    }
}

struct Ed25519CertParts<'a> {
    pubkey: [u8; 32],
    signature: &'a [u8],
    first_extension: Option<&'a [u8]>,
}

/// Single-pass DER extraction returning the Ed25519 subject public key,
/// borrowed certificate signature bytes, and the borrowed value of the first
/// X.509 extension (`x509.Extensions[0].Value`, where Xray REALITY places the
/// optional ML-DSA-65 signature).
fn extract_ed25519_cert_parts(cert: &[u8]) -> Option<Ed25519CertParts<'_>> {
    let mut pos = 0;
    let cert_seq = der_read(cert, &mut pos)?;
    if cert_seq.tag != 0x30 {
        return None;
    }
    let mut cpos = 0;
    let tbs = der_read(cert_seq.value, &mut cpos)?;
    let _sig_alg = der_read(cert_seq.value, &mut cpos)?;
    let sig = der_read(cert_seq.value, &mut cpos)?;
    if tbs.tag != 0x30 || sig.tag != 0x03 || sig.value.first().copied()? != 0 {
        return None;
    }

    let mut tpos = 0;
    let mut idx = 0usize;
    let mut spki_idx = 5usize;
    let mut pubkey = None;
    let mut first_extension = None;
    while tpos < tbs.value.len() {
        let child = der_read(tbs.value, &mut tpos)?;
        if idx == 0 && child.tag == 0xa0 {
            spki_idx = 6;
        } else if idx == spki_idx {
            pubkey = extract_ed25519_spki(child.value);
        } else if child.tag == 0xa3 && first_extension.is_none() {
            first_extension = parse_first_extension_octet_value(child.value);
        }
        idx += 1;
    }
    Some(Ed25519CertParts {
        pubkey: pubkey?,
        signature: &sig.value[1..],
        first_extension,
    })
}

fn parse_first_extension_octet_value(explicit_ext: &[u8]) -> Option<&[u8]> {
    let mut epos = 0;
    let extensions = der_read(explicit_ext, &mut epos)?;
    if extensions.tag != 0x30 || epos != explicit_ext.len() {
        return None;
    }
    let mut xpos = 0;
    let first = der_read(extensions.value, &mut xpos)?;
    if first.tag != 0x30 {
        return None;
    }
    let mut pos = 0;
    let oid = der_read(first.value, &mut pos)?;
    if oid.tag != 0x06 {
        return None;
    }
    let next = der_read(first.value, &mut pos)?;
    let octet = if next.tag == 0x01 {
        der_read(first.value, &mut pos)?
    } else {
        next
    };
    if octet.tag != 0x04 || pos != first.value.len() {
        return None;
    }
    Some(octet.value)
}

fn extract_ed25519_spki(spki_value: &[u8]) -> Option<[u8; 32]> {
    let mut pos = 0;
    let alg = der_read(spki_value, &mut pos)?;
    let bit_string = der_read(spki_value, &mut pos)?;
    if alg.tag != 0x30 || bit_string.tag != 0x03 {
        return None;
    }
    let mut alg_pos = 0;
    let oid = der_read(alg.value, &mut alg_pos)?;
    if oid.tag != 0x06 || oid.value != [0x2b, 0x65, 0x70] {
        return None;
    }
    if bit_string.value.len() != 33 || bit_string.value[0] != 0 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bit_string.value[1..]);
    Some(out)
}

#[derive(Clone, Copy)]
struct DerNode<'a> {
    tag: u8,
    value: &'a [u8],
}

fn der_read<'a>(input: &'a [u8], pos: &mut usize) -> Option<DerNode<'a>> {
    let tag = *input.get(*pos)?;
    *pos += 1;
    let first_len = *input.get(*pos)?;
    *pos += 1;
    let len = if first_len & 0x80 == 0 {
        first_len as usize
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | (*input.get(*pos)? as usize);
            *pos += 1;
        }
        len
    };
    let end = pos.checked_add(len)?;
    let value = input.get(*pos..end)?;
    *pos = end;
    Some(DerNode { tag, value })
}

/// Transcript hash / HKDF hash of a TLS 1.3 cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashAlg {
    Sha256,
    Sha384,
}

/// Incremental TLS transcript hash.  The mirrored server path hashes a
/// ClientHello once, then carries only the small hash state through the local
/// flight instead of retaining a second copy of the whole transcript.
#[derive(Clone)]
pub(crate) enum TranscriptHasher {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl TranscriptHasher {
    pub(crate) fn new(hash: HashAlg) -> Self {
        match hash {
            HashAlg::Sha256 => Self::Sha256(Sha256::new()),
            HashAlg::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(state) => state.update(bytes),
            Self::Sha384(state) => state.update(bytes),
        }
    }

    pub(crate) fn finalize_clone(&self) -> Vec<u8> {
        match self {
            Self::Sha256(state) => state.clone().finalize().to_vec(),
            Self::Sha384(state) => state.clone().finalize().to_vec(),
        }
    }
}

impl HashAlg {
    pub(crate) fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    pub(crate) fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut h =
                    <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
                for part in parts {
                    h.update(part);
                }
                h.finalize().into_bytes().to_vec()
            }
            Self::Sha384 => {
                let mut h =
                    <HmacSha384 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
                for part in parts {
                    h.update(part);
                }
                h.finalize().into_bytes().to_vec()
            }
        }
    }
}

/// The three TLS 1.3 suites every browser profile offers; the server
/// picks, so all of them have to complete (a Go peer without AES
/// hardware prefers ChaCha20-Poly1305).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    pub(crate) fn try_from(value: u16) -> Result<Self> {
        match value {
            TLS_AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            TLS_AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            TLS_CHACHA20_POLY1305_SHA256 => Ok(Self::ChaCha20Poly1305Sha256),
            other => Err(TransportError::Tls(format!(
                "Reality TLS: unsupported cipher suite 0x{other:04x}"
            ))),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub(crate) fn hash(self) -> HashAlg {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HashAlg::Sha256,
            Self::Aes256GcmSha384 => HashAlg::Sha384,
        }
    }
}

pub(crate) struct HandshakeKeys {
    pub(crate) client: RecordKey,
    pub(crate) server: RecordKey,
    pub(crate) client_secret: Zeroizing<Vec<u8>>,
    pub(crate) server_secret: Zeroizing<Vec<u8>>,
    pub(crate) master_secret: Zeroizing<Vec<u8>>,
}

impl HandshakeKeys {
    pub(crate) fn derive(cipher: CipherSuite, shared_secret: &[u8], transcript: &[u8]) -> Self {
        let transcript_hash = cipher.hash().digest(transcript);
        Self::derive_with_transcript_hash(cipher, shared_secret, &transcript_hash)
    }

    pub(crate) fn derive_with_transcript_hash(
        cipher: CipherSuite,
        shared_secret: &[u8],
        transcript_hash: &[u8],
    ) -> Self {
        let hash = cipher.hash();
        debug_assert_eq!(transcript_hash.len(), hash.len());
        let zero = vec![0u8; hash.len()];
        let empty_hash = hash.digest(&[]);
        // The early/derived/handshake chain is only needed to produce the
        // traffic secrets; each intermediate is erased at the end of its
        // scope instead of surviving in the allocator until reuse.
        let early_secret = hkdf_extract(hash, &zero, &zero);
        let handshake_secret = {
            let derived = derive_secret(hash, &early_secret, b"derived", &empty_hash);
            hkdf_extract(hash, &derived, shared_secret)
        };
        let client_secret =
            derive_secret(hash, &handshake_secret, b"c hs traffic", transcript_hash);
        let server_secret =
            derive_secret(hash, &handshake_secret, b"s hs traffic", transcript_hash);
        let master_secret = {
            let derived = derive_secret(hash, &handshake_secret, b"derived", &empty_hash);
            hkdf_extract(hash, &derived, &zero)
        };
        Self {
            client: RecordKey::new(cipher, &client_secret),
            server: RecordKey::new(cipher, &server_secret),
            client_secret,
            server_secret,
            master_secret,
        }
    }
}

pub(crate) struct ApplicationKeys {
    pub(crate) client: RecordKey,
    pub(crate) server: RecordKey,
}

impl ApplicationKeys {
    pub(crate) fn derive(cipher: CipherSuite, master_secret: &[u8], transcript: &[u8]) -> Self {
        let transcript_hash = cipher.hash().digest(transcript);
        Self::derive_with_transcript_hash(cipher, master_secret, &transcript_hash)
    }

    pub(crate) fn derive_with_transcript_hash(
        cipher: CipherSuite,
        master_secret: &[u8],
        transcript_hash: &[u8],
    ) -> Self {
        let hash = cipher.hash();
        debug_assert_eq!(transcript_hash.len(), hash.len());
        let client_secret = derive_secret(hash, master_secret, b"c ap traffic", transcript_hash);
        let server_secret = derive_secret(hash, master_secret, b"s ap traffic", transcript_hash);
        Self {
            client: RecordKey::new(cipher, &client_secret),
            server: RecordKey::new(cipher, &server_secret),
        }
    }
}

/// TLS 1.3 AEAD tag length (all three suites).
const RECORD_TAG_LEN: usize = 16;
/// Bytes a sealed record adds to its plaintext: header, inner type, tag.
const RECORD_OVERHEAD: usize = 5 + 1 + RECORD_TAG_LEN;
/// Largest plaintext sealed into one record (the TLS maximum, 2^14).
const MAX_RECORD_PLAINTEXT: usize = 16 * 1024;
/// Five full TLS records (`80 KiB`) so a 64 KiB bulk write plus transport
/// framing seals and flushes in one batch without a trailing runt syscall.
const MAX_WRITE_BATCH: usize = 5 * MAX_RECORD_PLAINTEXT;

/// One direction's TLS 1.3 record protection.  The AEAD is BoringSSL's: every
/// byte relayed over REALITY passes through here, and generic Rust cipher
/// code compiled at the release profile's `opt-level = "z"` runs an order of
/// magnitude behind BoringSSL's assembly (see `meow-proxy`'s `aead` module).
pub(crate) struct RecordKey {
    aead: AeadCtx,
    iv: Zeroizing<[u8; 12]>,
    seq: u64,
}

impl RecordKey {
    /// `secret` is a traffic secret of the suite's hash length.
    pub(crate) fn new(cipher_suite: CipherSuite, secret: &[u8]) -> Self {
        let hash = cipher_suite.hash();
        // The expanded key bytes are handed to the backend AEAD; both
        // expansion outputs stay in erasing locals rather than plain Vecs.
        let key = hkdf_expand_label(hash, secret, b"key", &[], cipher_suite.key_len());
        let iv = hkdf_expand_label(hash, secret, b"iv", &[], 12);
        let mut iv_arr = Zeroizing::new([0u8; 12]);
        iv_arr.copy_from_slice(&iv);
        let algorithm = match cipher_suite {
            CipherSuite::Aes128GcmSha256 => Algorithm::aes_128_gcm(),
            CipherSuite::Aes256GcmSha384 => Algorithm::aes_256_gcm(),
            CipherSuite::ChaCha20Poly1305Sha256 => Algorithm::chacha20_poly1305(),
        };
        Self {
            aead: AeadCtx::new_default_tag(&algorithm, &key)
                .expect("TLS 1.3 key length matches the suite"),
            iv: iv_arr,
            seq: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_key_iv(cipher_suite: CipherSuite, key: &[u8], iv: &[u8; 12]) -> Self {
        let algorithm = match cipher_suite {
            CipherSuite::Aes128GcmSha256 => Algorithm::aes_128_gcm(),
            CipherSuite::Aes256GcmSha384 => Algorithm::aes_256_gcm(),
            CipherSuite::ChaCha20Poly1305Sha256 => Algorithm::chacha20_poly1305(),
        };
        Self {
            aead: AeadCtx::new_default_tag(&algorithm, key)
                .expect("TLS 1.3 key length matches the suite"),
            iv: Zeroizing::new(*iv),
            seq: 0,
        }
    }

    /// Seal `plaintext` as one TLS 1.3 record: header, ciphertext, tag.
    pub(crate) fn seal(&mut self, inner_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seal_with_padding(inner_type, plaintext, 0)
    }

    /// Seal `plaintext` with zero padding after the inner content type, as
    /// required for shaped handshake records.
    pub(crate) fn seal_with_padding(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
        pad_len: usize,
    ) -> Result<Vec<u8>> {
        let capacity = plaintext
            .len()
            .checked_add(pad_len)
            .and_then(|len| len.checked_add(RECORD_OVERHEAD))
            .ok_or_else(|| TransportError::Tls("TLS record length overflow".into()))?;
        let mut out = Vec::with_capacity(capacity);
        self.seal_with_padding_into(&mut out, inner_type, plaintext, pad_len)?;
        Ok(out)
    }

    fn seal_into(&mut self, out: &mut Vec<u8>, inner_type: u8, plaintext: &[u8]) -> Result<()> {
        self.seal_with_padding_into(out, inner_type, plaintext, 0)
    }

    /// Append `plaintext`, sealed as one padded TLS 1.3 record, to `out`.
    pub(crate) fn seal_with_padding_into(
        &mut self,
        out: &mut Vec<u8>,
        inner_type: u8,
        plaintext: &[u8],
        pad_len: usize,
    ) -> Result<()> {
        let content_plus_padding = plaintext
            .len()
            .checked_add(pad_len)
            .ok_or_else(|| TransportError::Tls("TLS record length overflow".into()))?;
        let body_len = content_plus_padding + 1;
        let record_len = body_len + RECORD_TAG_LEN;
        let Ok(record_len16) = u16::try_from(record_len) else {
            return Err(TransportError::Tls(format!(
                "TLS record exceeds u16 length: {record_len}"
            )));
        };
        // The nonce is consumed before `out` is mutated: a failure here
        // (sequence exhaustion is fatal) must not leave unencrypted
        // plaintext appended to the frame.
        let nonce = self.next_nonce()?;
        let start = out.len();
        out.extend_from_slice(&[TLS_RECORD_APPLICATION_DATA, 0x03, 0x03]);
        out.extend_from_slice(&record_len16.to_be_bytes());
        out.extend_from_slice(plaintext);
        out.push(inner_type);
        out.resize(start + 5 + record_len, 0);
        let (header, body) = out[start..].split_at_mut(5);
        let (data, tag) = body.split_at_mut(body_len);
        self.aead
            .seal_in_place(&nonce, data, tag, header)
            .map(|_| ())
            .map_err(|e| TransportError::Tls(format!("TLS record encrypt: {e}")))
    }

    /// Open a record's `ciphertext || tag` into a fresh plaintext buffer.
    pub(crate) fn open(&mut self, header: &[u8; 5], ciphertext: &[u8]) -> Result<(u8, Vec<u8>)> {
        let mut body = ciphertext.to_vec();
        let (inner_type, len) = self.open_in_place(header, &mut body)?;
        body.truncate(len);
        Ok((inner_type, body))
    }

    /// Open a record's `ciphertext || tag` in place.  Returns the inner
    /// content type and the plaintext length; the plaintext is
    /// `payload[..len]`.
    pub(crate) fn open_in_place(
        &mut self,
        header: &[u8; 5],
        payload: &mut [u8],
    ) -> Result<(u8, usize)> {
        let Some(split) = payload.len().checked_sub(RECORD_TAG_LEN) else {
            return Err(TransportError::Tls("TLS ciphertext too short".into()));
        };
        let nonce = self.next_nonce()?;
        let (data, tag) = payload.split_at_mut(split);
        self.aead
            .open_in_place(&nonce, data, tag, header)
            .map_err(|e| TransportError::Tls(format!("TLS record decrypt: {e}")))?;

        let Some(pos) = data.iter().rposition(|b| *b != 0) else {
            return Err(TransportError::Tls(
                "TLS inner plaintext missing type".into(),
            ));
        };
        Ok((data[pos], pos))
    }

    fn next_nonce(&mut self) -> Result<[u8; 12]> {
        // RFC 8446 §5.3: the sequence number must not wrap.  Without rekey
        // support the only compliant end of the keystream is a fatal
        // error, taken before `u64::MAX` is ever used as a sequence value.
        if self.seq == u64::MAX {
            return Err(TransportError::Tls(
                "TLS record sequence number exhausted".into(),
            ));
        }
        let mut nonce = *self.iv;
        let seq = self.seq.to_be_bytes();
        for (dst, src) in nonce[4..].iter_mut().zip(seq) {
            *dst ^= src;
        }
        self.seq += 1;
        Ok(nonce)
    }
}

pub(crate) fn verify_finished(
    hash: HashAlg,
    secret: &[u8],
    transcript: &[u8],
    received: &[u8],
) -> Result<()> {
    let expected = finished_verify_data(hash, secret, transcript);
    // verify_data authenticates the peer's key material, so the comparison
    // is constant-time.  The length is public — fixed by the suite's hash —
    // and is checked first: `ct_eq` on uneven slices would still return
    // unequal, but only after timing that depends on the mismatch shape.
    if expected.len() == received.len() && bool::from(expected.as_slice().ct_eq(received)) {
        Ok(())
    } else {
        Err(TransportError::Tls(
            "Reality TLS: Finished verify_data mismatch".into(),
        ))
    }
}

pub(crate) fn finished_verify_data(
    hash: HashAlg,
    secret: &[u8],
    transcript: &[u8],
) -> Zeroizing<Vec<u8>> {
    finished_verify_data_with_hash(hash, secret, &hash.digest(transcript))
}

pub(crate) fn finished_verify_data_with_hash(
    hash: HashAlg,
    secret: &[u8],
    transcript_hash: &[u8],
) -> Zeroizing<Vec<u8>> {
    let finished_key = hkdf_expand_label(hash, secret, b"finished", &[], hash.len());
    Zeroizing::new(hash.hmac(&finished_key, &[transcript_hash]))
}

fn derive_secret(
    hash: HashAlg,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Zeroizing<Vec<u8>> {
    hkdf_expand_label(hash, secret, label, transcript_hash, hash.len())
}

fn hkdf_expand_label(
    hash: HashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    put_u16(len as u16, &mut info);
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(hash, secret, &info, len)
}

pub(crate) fn hkdf_sha256(
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let prk = hkdf_extract(HashAlg::Sha256, salt, secret);
    hkdf_expand(HashAlg::Sha256, &prk, info, len)
}

fn hkdf_extract(hash: HashAlg, salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(hash.hmac(salt, &[ikm]))
}

fn hkdf_expand(hash: HashAlg, prk: &[u8], info: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let mut okm = Vec::with_capacity(len);
    // Every intermediate block is key material of the same strength as the
    // final output, so the chaining value is erased rather than abandoned.
    let mut previous = Zeroizing::new(Vec::new());
    let mut counter = 1u8;
    while okm.len() < len {
        *previous = hash.hmac(prk, &[&previous, info, &[counter]]);
        okm.extend_from_slice(&previous);
        counter = counter.checked_add(1).expect("HKDF output too long");
    }
    okm.truncate(len);
    Zeroizing::new(okm)
}

pub(crate) fn clamp_x25519_private(private: &mut [u8; 32]) {
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
}

pub(crate) fn x25519_public_from_private(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*private, x25519_dalek::X25519_BASEPOINT_BYTES)
}

pub(crate) fn x25519(private: &[u8; 32], peer_public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let out = Zeroizing::new(x25519_dalek::x25519(*private, *peer_public));
    // An all-zero shared secret means the peer sent a low-order point; BoringSSL's
    // `X25519` reports that as a failure and RFC 7748 §6.1 requires rejecting it.
    if bool::from(out.ct_eq(&[0u8; 32])) {
        return Err(TransportError::Tls("X25519 ECDH failed".into()));
    }
    Ok(out)
}

pub(crate) fn take<'a>(input: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| TransportError::Tls("TLS parser offset overflow".into()))?;
    let out = input
        .get(*pos..end)
        .ok_or_else(|| TransportError::Tls("TLS parser truncated input".into()))?;
    *pos = end;
    Ok(out)
}

pub(crate) fn take_u8(input: &[u8], pos: &mut usize) -> Result<u8> {
    Ok(take(input, pos, 1)?[0])
}

pub(crate) fn take_u16(input: &[u8], pos: &mut usize) -> Result<u16> {
    let b = take(input, pos, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

pub(crate) fn take_u24(input: &[u8], pos: &mut usize) -> Result<usize> {
    let b = take(input, pos, 3)?;
    Ok(read_u24(b))
}

pub(crate) fn read_u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize
}

pub(crate) fn put_u16(value: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn put_u24(value: usize, out: &mut Vec<u8>) {
    out.push(((value >> 16) & 0xff) as u8);
    out.push(((value >> 8) & 0xff) as u8);
    out.push((value & 0xff) as u8);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_io_error_preserves_io_payload() {
        let io = transport_io_error(TransportError::Io(io::Error::from_raw_os_error(105)));
        assert_eq!(io.raw_os_error(), Some(105));
        let io = transport_io_error(TransportError::Tls("verdict".into()));
        assert_eq!(io.raw_os_error(), None);
    }

    #[test]
    fn reality_client_hello_writes_32_byte_session_id() {
        let reality = RealityConfig {
            public_key: [9u8; 32],
            short_id: [1, 2, 3, 4, 5, 6, 7, 8],
            support_x25519_mlkem768: false,
            protocol_clock: None,
            mldsa65_verify: None,
        };
        let random = [7u8; 32];
        let client_public = [3u8; 32];
        let auth_key = [5u8; 32];
        let (hello, _) = build_reality_client_hello(
            "example.com",
            &[],
            &random,
            &client_public,
            None,
            &auth_key,
            &reality,
            HelloProfile::Chrome,
        )
        .expect("client hello");
        assert_eq!(hello[0], HS_CLIENT_HELLO);
        assert_eq!(hello[38], 32);
        assert_ne!(&hello[39..71], &[0u8; 32]);
    }

    #[test]
    fn hkdf_expand_label_finished_len() {
        let secret = [1u8; 32];
        let out = hkdf_expand_label(HashAlg::Sha256, &secret, b"finished", &[], 32);
        assert_eq!(out.len(), 32);
    }

    // ─── AEAD record layer ───────────────────────────────────────────────────

    /// Two `RecordKey`s derived from the same secret model the matched
    /// write/read pair on the two ends of a connection. Sealing then opening
    /// must round-trip, and the per-record nonce sequence must advance in
    /// lockstep so the second record also decrypts.
    #[test]
    fn record_key_padded_seal_places_inner_type_before_zero_padding() {
        let secret = [7u8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut receiver = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let sealed = sender
            .seal_with_padding(TLS_RECORD_HANDSHAKE, b"abc", 5)
            .expect("padded seal");
        let len = u16::from_be_bytes([sealed[3], sealed[4]]) as usize;
        assert_eq!(len, 3 + 1 + 5 + 16);
        assert_eq!(sealed.len(), 5 + len);
        let mut payload = sealed[5..].to_vec();
        let header: [u8; 5] = sealed[..5].try_into().unwrap();
        let (inner_type, plaintext_len) = receiver
            .open_in_place(&header, &mut payload)
            .expect("padded open");
        assert_eq!(inner_type, TLS_RECORD_HANDSHAKE);
        assert_eq!(&payload[..plaintext_len], b"abc");
    }

    #[test]
    fn record_key_seal_open_round_trips_and_sequences() {
        let secret = [0x2bu8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut receiver = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);

        for payload in [b"first record".as_slice(), b"second record".as_slice()] {
            let record = sender
                .seal(TLS_RECORD_APPLICATION_DATA, payload)
                .expect("seal");
            let header: [u8; 5] = record[..5].try_into().unwrap();
            let (inner_type, plaintext) = receiver.open(&header, &record[5..]).expect("open");
            assert_eq!(inner_type, TLS_RECORD_APPLICATION_DATA);
            assert_eq!(plaintext, payload);
        }
        // Both counters advanced once per record.
        assert_eq!(sender.seq, 2);
        assert_eq!(receiver.seq, 2);
    }

    /// A flipped authentication-tag byte must make `open` fail rather than
    /// return forged plaintext.
    #[test]
    fn record_key_open_rejects_tampered_ciphertext() {
        let secret = [0x42u8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut receiver = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);

        let mut record = sender
            .seal(TLS_RECORD_APPLICATION_DATA, b"authentic")
            .expect("seal");
        let header: [u8; 5] = record[..5].try_into().unwrap();
        let last = record.len() - 1;
        record[last] ^= 0xff;
        assert!(receiver.open(&header, &record[5..]).is_err());
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// RFC 8448 §3 (TLS_AES_128_GCM_SHA256): the application-data record
    /// each side sends, from its traffic secret. The server's is its second
    /// record under that key (the NewSessionTicket went first). Pins key and
    /// IV derivation, the per-record nonce, the header as AAD and the inner
    /// content type against an independent trace.
    #[test]
    fn record_key_matches_rfc8448_application_data() {
        let payload: Vec<u8> = (0u8..50).collect();
        let cases = [
            (
                "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5",
                0,
                "1703030043a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f2b\
                 9819a8a5b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae63aee\
                 bb21694915e4",
            ),
            (
                "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643",
                1,
                "17030300432e937e11ef4ac740e538ad36005fc4a46932fc3225d05f82aa1b36e3\
                 0efaf97d90e6dffc602dcb501a59a8fcc49c4bf2e5f0a21c0047c2abf332540dd0\
                 32e167c2955d",
            ),
        ];
        for (secret, seq, record) in cases {
            let secret = unhex(secret);
            let record = unhex(record);
            let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
            sender.seq = seq;
            let sealed = sender
                .seal(TLS_RECORD_APPLICATION_DATA, &payload)
                .expect("seal");
            assert_eq!(sealed, record);

            let mut receiver = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
            receiver.seq = seq;
            let header: [u8; 5] = record[..5].try_into().unwrap();
            let (inner_type, plaintext) = receiver.open(&header, &record[5..]).expect("open");
            assert_eq!(inner_type, TLS_RECORD_APPLICATION_DATA);
            assert_eq!(plaintext, payload);
        }
    }

    /// Seal with `RecordKey` and open with an independent AEAD holding the
    /// same derived key and IV, then the other way round, for two records.
    fn assert_record_key_interoperates<A: KeyInit + AeadInPlace>(suite: CipherSuite) {
        let secret = vec![0x5au8; suite.hash().len()];
        let key = hkdf_expand_label(suite.hash(), &secret, b"key", &[], suite.key_len());
        let iv = hkdf_expand_label(suite.hash(), &secret, b"iv", &[], 12);
        let reference = A::new_from_slice(&key).expect("key length");
        let mut sender = RecordKey::new(suite, &secret);
        let mut receiver = RecordKey::new(suite, &secret);
        for seq in 0u8..2 {
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&iv);
            nonce[11] ^= seq;
            let nonce = aes_gcm::aead::Nonce::<A>::from_slice(&nonce);

            let record = sender
                .seal(TLS_RECORD_APPLICATION_DATA, b"to the reference")
                .expect("seal");
            let mut body = record[5..].to_vec();
            reference
                .decrypt_in_place(nonce, &record[..5], &mut body)
                .expect("reference opens the record");
            assert_eq!(body, b"to the reference\x17");

            let mut body = b"from the reference\x17".to_vec();
            let mut header = [TLS_RECORD_APPLICATION_DATA, 0x03, 0x03, 0, 0];
            header[3..].copy_from_slice(&u16::try_from(body.len() + 16).unwrap().to_be_bytes());
            reference
                .encrypt_in_place(nonce, &header, &mut body)
                .expect("reference seals");
            let (inner_type, plaintext) = receiver.open(&header, &body).expect("open");
            assert_eq!(inner_type, TLS_RECORD_APPLICATION_DATA);
            assert_eq!(plaintext, b"from the reference");
        }
    }

    /// AES-256-GCM and ChaCha20-Poly1305 both take 32-byte keys, so a
    /// swapped algorithm would still round-trip against itself; checking
    /// each suite against RustCrypto pins it to its cipher.
    #[test]
    fn record_key_interoperates_for_every_suite() {
        assert_record_key_interoperates::<aes_gcm::Aes128Gcm>(CipherSuite::Aes128GcmSha256);
        assert_record_key_interoperates::<Aes256Gcm>(CipherSuite::Aes256GcmSha384);
        assert_record_key_interoperates::<chacha20poly1305::ChaCha20Poly1305>(
            CipherSuite::ChaCha20Poly1305Sha256,
        );
    }

    // ─── Reality certificate authentication (anti-MITM gate) ──────────────────

    /// Minimal DER TLV writer (definite length, short or long form).
    fn der(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let first = bytes.iter().position(|&b| b != 0).unwrap();
            let trimmed = &bytes[first..];
            out.push(0x80 | trimmed.len() as u8);
            out.extend_from_slice(trimmed);
        }
        out.extend_from_slice(value);
        out
    }

    /// Build a minimal X.509 cert carrying an Ed25519 SPKI and a signature
    /// `BIT STRING` containing `signature`, just enough for
    /// `extract_ed25519_cert_parts` / `verify_reality_certificate`.
    fn build_test_ed25519_cert(pubkey: &[u8; 32], signature: &[u8]) -> Vec<u8> {
        build_test_ed25519_cert_ext(pubkey, signature, None)
    }

    fn build_test_ed25519_cert_ext(
        pubkey: &[u8; 32],
        signature: &[u8],
        extension_value: Option<&[u8]>,
    ) -> Vec<u8> {
        let oid = der(0x06, &[0x2b, 0x65, 0x70]); // 1.3.101.112 (Ed25519)
        let alg = der(0x30, &oid);
        let mut spki_bits = vec![0u8]; // unused-bits count
        spki_bits.extend_from_slice(pubkey);
        let spki_bitstring = der(0x03, &spki_bits);
        let mut spki_body = alg;
        spki_body.extend_from_slice(&spki_bitstring);
        let spki = der(0x30, &spki_body);

        // tbsCertificate children: version[0], serial, sigAlg, issuer, validity,
        // subject, subjectPublicKeyInfo — SPKI at index 6 (base 1 + 5).
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der(0xa0, &der(0x02, &[0x00]))); // version
        tbs_body.extend_from_slice(&der(0x02, &[0x01])); // serial
        tbs_body.extend_from_slice(&der(0x30, &[])); // sigAlg
        tbs_body.extend_from_slice(&der(0x30, &[])); // issuer
        tbs_body.extend_from_slice(&der(0x30, &[])); // validity
        tbs_body.extend_from_slice(&der(0x30, &[])); // subject
        tbs_body.extend_from_slice(&spki);
        if let Some(extension) = extension_value {
            // [3] EXPLICIT Extensions, one Extension whose OCTET STRING is
            // the ML-DSA-65 signature. OID is unused; Xray checks slot 0.
            let mut ext_body = der(0x06, &[0x2a, 0x03]);
            ext_body.extend_from_slice(&der(0x04, extension));
            let extensions = der(0x30, &der(0x30, &ext_body));
            tbs_body.extend_from_slice(&der(0xa3, &extensions));
        }
        let tbs = der(0x30, &tbs_body);

        let mut sig_bits = vec![0u8]; // unused-bits count
        sig_bits.extend_from_slice(signature);
        let sig_bitstring = der(0x03, &sig_bits);

        let mut cert_body = tbs;
        cert_body.extend_from_slice(&der(0x30, &[])); // outer signatureAlgorithm
        cert_body.extend_from_slice(&sig_bitstring);
        der(0x30, &cert_body)
    }

    fn reality_cert_hmac(auth_key: &[u8], pubkey: &[u8; 32]) -> Vec<u8> {
        let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key).unwrap();
        mac.update(pubkey);
        mac.finalize().into_bytes().to_vec()
    }

    #[test]
    fn verify_reality_certificate_accepts_matching_hmac() {
        let auth_key = [0x11u8; 32];
        let pubkey = [0x22u8; 32];
        let sig = reality_cert_hmac(&auth_key, &pubkey);
        let cert = build_test_ed25519_cert(&pubkey, &sig);
        verify_reality_certificate(&cert, &auth_key, &[], &[], None)
            .expect("authentic Reality cert must verify");
    }

    #[test]
    fn verify_reality_certificate_rejects_wrong_hmac() {
        let auth_key = [0x11u8; 32];
        let pubkey = [0x22u8; 32];

        // Garbage signature is rejected.
        let cert = build_test_ed25519_cert(&pubkey, &[0u8; 64]);
        assert!(verify_reality_certificate(&cert, &auth_key, &[], &[], None).is_err());

        // A correctly-formed cert verified against the wrong auth key is
        // rejected — this is the anti-MITM property.
        let sig = reality_cert_hmac(&auth_key, &pubkey);
        let cert_ok = build_test_ed25519_cert(&pubkey, &sig);
        assert!(verify_reality_certificate(&cert_ok, &[0x99u8; 32], &[], &[], None).is_err());
    }

    #[test]
    fn verify_reality_certificate_checks_mldsa65_when_pinned() {
        assert_eq!(
            MLDSA65_PUBLIC_KEY_LEN,
            boring::mldsa::Algorithm::MlDsa65.public_key_bytes()
        );
        let auth_key = [0x11u8; 32];
        let pubkey = [0x22u8; 32];
        let client_hello = [0x01u8, 0, 0, 1, 0xab];
        let server_hello = [0x02u8, 0, 0, 1, 0xcd];
        let (public, private) =
            boring::mldsa::MlDsaPrivateKey::generate(boring::mldsa::Algorithm::MlDsa65)
                .expect("ML-DSA-65 key");
        let encoded = public.to_bytes().expect("encode public key");
        assert_eq!(encoded.len(), MLDSA65_PUBLIC_KEY_LEN);
        let pinned =
            boring::mldsa::MlDsaPublicKey::from_slice(boring::mldsa::Algorithm::MlDsa65, &encoded)
                .expect("parse ML-DSA-65 public key");

        let mut mac = <HmacSha512 as Mac>::new_from_slice(&auth_key).unwrap();
        mac.update(&pubkey);
        mac.update(&client_hello);
        mac.update(&server_hello);
        let digest = mac.finalize().into_bytes();
        let signature = private.sign(digest.as_slice()).expect("sign");
        let hmac_sig = reality_cert_hmac(&auth_key, &pubkey);
        let cert = build_test_ed25519_cert_ext(&pubkey, &hmac_sig, Some(&signature));
        verify_reality_certificate(
            &cert,
            &auth_key,
            &client_hello,
            &server_hello,
            Some(&pinned),
        )
        .expect("pinned ML-DSA-65 signature must verify");

        let truncated = build_test_ed25519_cert_ext(&pubkey, &hmac_sig, Some(&[0u8; 8]));
        let err = verify_reality_certificate(
            &truncated,
            &auth_key,
            &client_hello,
            &server_hello,
            Some(&pinned),
        )
        .expect_err("truncated signature");
        assert!(err.to_string().contains("ML-DSA-65"), "{err}");

        let missing = build_test_ed25519_cert(&pubkey, &hmac_sig);
        let err = verify_reality_certificate(
            &missing,
            &auth_key,
            &client_hello,
            &server_hello,
            Some(&pinned),
        )
        .expect_err("missing extension");
        assert!(err.to_string().contains("extension is missing"), "{err}");

        verify_reality_certificate(&missing, &auth_key, &client_hello, &server_hello, None)
            .expect("an unset pin keeps the HMAC-only path");

        let (other, _) =
            boring::mldsa::MlDsaPrivateKey::generate(boring::mldsa::Algorithm::MlDsa65)
                .expect("second key");
        let err = verify_reality_certificate(
            &cert,
            &auth_key,
            &client_hello,
            &server_hello,
            Some(&other),
        )
        .expect_err("wrong public key");
        assert!(err.to_string().contains("signature mismatch"), "{err}");
    }

    #[test]
    fn verify_reality_certificate_rejects_non_ed25519_leaf() {
        // RSA-ish OID instead of Ed25519: parser must refuse the leaf.
        let oid = der(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
        );
        let alg = der(0x30, &oid);
        let mut bits = vec![0u8];
        bits.extend_from_slice(&[1u8; 32]);
        let spki = der(0x30, &{
            let mut b = alg;
            b.extend_from_slice(&der(0x03, &bits));
            b
        });
        assert!(extract_ed25519_spki(&spki[2..]).is_none());
    }

    // ─── Split + concurrent direction polling (mux regression) ───────────────

    /// Deterministic chunk bytes for a (seq, len) pair.
    fn chunk(seq: u32, len: usize) -> Vec<u8> {
        let mut state = seq.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            out.push((state >> 24) as u8);
        }
        out
    }

    /// Invariant test backing the mux corruption investigation: the REALITY
    /// record layer, driven through tokio split (read and write halves
    /// polled from two tasks concurrently), must preserve data byte-exact.
    /// The stress-era corruption was traced to the mux layer's stored-future
    /// write (a Pending re-poll re-framed the same chunk, duplicating it),
    /// NOT to this layer — this test locks that conclusion in: if split
    /// driving ever corrupts here, the layer needs its own fix.
    /// (see proxy-mux.md §6)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn split_concurrent_read_write_preserves_data() {
        let (client_io, server_io) = tokio::io::duplex(512 * 1024);
        let secret = [0x5Au8; 32];

        let client_stream = RealityTlsStream::new(
            Box::new(client_io),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        let server_stream = RealityTlsStream::new(
            Box::new(server_io),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );

        // Server: read [u32 LE len][data] plaintext frames, echo them back.
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut s = server_stream;
            loop {
                let mut len_b = [0u8; 4];
                if s.read_exact(&mut len_b).await.is_err() {
                    return;
                }
                let len = u32::from_le_bytes(len_b) as usize;
                if len == 0 {
                    return;
                }
                let mut data = vec![0u8; len];
                if s.read_exact(&mut data).await.is_err() {
                    return;
                }
                if s.write_all(&len_b).await.is_err()
                    || s.write_all(&data).await.is_err()
                    || s.flush().await.is_err()
                {
                    return;
                }
            }
        });

        let (rd, wr) = tokio::io::split(Box::new(client_stream) as Box<dyn Stream>);

        // Reader task: verify every echoed chunk against the deterministic
        // generator — any corruption shows up as a mismatch.
        let reader = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut rd = rd;
            let mut seq = 0u32;
            let mut bad = 0u32;
            let mut count = 0u32;
            loop {
                let mut len_b = [0u8; 4];
                if rd.read_exact(&mut len_b).await.is_err() {
                    return (count, bad);
                }
                let len = u32::from_le_bytes(len_b) as usize;
                if len == 0 {
                    return (count, bad);
                }
                let mut data = vec![0u8; len];
                if rd.read_exact(&mut data).await.is_err() {
                    return (count, bad);
                }
                if data != chunk(seq, len) {
                    bad += 1;
                }
                count += 1;
                seq += 1;
            }
        });

        // Writer task: full-duplex pressure against the parked reader.
        let write_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut wr = wr;
            for seq in 0..2000u32 {
                let len = 1 + ((seq.wrapping_mul(2_654_435_761)) % 8192) as usize;
                let data = chunk(seq, len);
                let mut frame = Vec::with_capacity(4 + len);
                frame.extend_from_slice(&(len as u32).to_le_bytes());
                frame.extend_from_slice(&data);
                if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                    return;
                }
            }
            let _ = wr.write_all(&[0u8; 4]).await;
            let _ = wr.flush().await;
        });
        write_task.await.unwrap();

        let (count, bad) = reader.await.unwrap();
        assert_eq!(bad, 0, "corrupted echoes under concurrent split polling");
        assert_eq!(count, 2000, "all chunks must be echoed");
    }

    // ─── Reality ClientHello session_id seal ──────────────────────────────────

    /// The 32-byte session_id must decrypt, under the key/nonce/AAD a real
    /// Reality server reconstructs, to the authentication payload
    /// (`REALITY_CLIENT_VERSION || 0 || timestamp || short_id`). Asserting
    /// the plaintext — not just the length — is what proves the server
    /// could authenticate us.
    #[test]
    fn reality_client_hello_session_id_decrypts_to_auth_payload() {
        let reality = RealityConfig {
            public_key: [9u8; 32],
            short_id: [1, 2, 3, 4, 5, 6, 7, 8],
            support_x25519_mlkem768: false,
            protocol_clock: None,
            mldsa65_verify: None,
        };
        let random = [7u8; 32];
        let client_public = [3u8; 32];
        let auth_key = [5u8; 32];
        let (hello, returned_key) = build_reality_client_hello(
            "example.com",
            &[],
            &random,
            &client_public,
            None,
            &auth_key,
            &reality,
            HelloProfile::Chrome,
        )
        .expect("client hello");

        // Key the server derives: HKDF(auth_key, salt = random[0..20], "REALITY").
        let aead_key = hkdf_sha256(&auth_key, &random[..20], b"REALITY", 32);
        assert_eq!(returned_key.as_slice(), aead_key.as_slice());

        // AAD is the ClientHello with the session_id field zeroed (its state at
        // seal time); nonce is the trailing 12 bytes of client_random.
        let mut aad = hello.clone();
        for b in &mut aad[39..71] {
            *b = 0;
        }
        let (ciphertext, tag) = hello[39..71].split_at(16);
        let cipher = Aes256Gcm::new_from_slice(&aead_key).unwrap();
        let nonce = Nonce::from_slice(&random[20..32]);
        let mut buf = ciphertext.to_vec();
        cipher
            .decrypt_in_place_detached(nonce, &aad, &mut buf, Tag::from_slice(tag))
            .expect("session_id must decrypt under the server-derived key");

        // ClientVer triple: what a current Xray client sends; Xray servers
        // check it against `minClientVer` / `maxClientVer`.
        assert_eq!(
            &buf[0..3],
            &REALITY_CLIENT_VERSION,
            "reality client version"
        );
        assert_eq!(buf[3], 0, "reality auth header");
        assert_eq!(&buf[8..16], &reality.short_id, "short_id echoed");
    }

    // ─── Adversarial parser inputs ────────────────────────────────────────────

    #[test]
    fn der_read_rejects_truncated_and_overlong_length() {
        // Claims 4 content bytes, only 1 present.
        let mut pos = 0;
        assert!(der_read(&[0x04, 0x04, 0xaa], &mut pos).is_none());
        // Length-of-length > 4 is refused.
        let mut pos = 0;
        assert!(der_read(&[0x04, 0x85, 0, 0, 0, 0, 0], &mut pos).is_none());
    }

    #[test]
    fn parse_server_hello_rejects_malformed_input() {
        assert!(parse_server_hello(&[]).is_err());
        assert!(parse_server_hello(&[HS_SERVER_HELLO; 10]).is_err()); // < 42 bytes
        let mut buf = vec![0u8; 50];
        buf[0] = HS_CLIENT_HELLO; // wrong handshake type
        assert!(parse_server_hello(&buf).is_err());
    }

    /// The ServerHello KeyShareEntry is the whole extension body: one
    /// byte past it is a framing error, not a longer share.
    #[test]
    fn parse_server_hello_rejects_key_share_trailing_byte() {
        let mut share_ext = Vec::new();
        put_u16(GROUP_X25519, &mut share_ext);
        put_u16(32, &mut share_ext);
        share_ext.extend_from_slice(&[0xBBu8; 32]);
        share_ext.push(0);
        let hello =
            build_fake_server_hello_key_share(&[0xAAu8; 32], &share_ext, TLS_AES_128_GCM_SHA256);
        let Err(err) = parse_server_hello(&hello) else {
            panic!("a key_share trailing byte must be rejected");
        };
        assert!(
            matches!(&err, TransportError::Tls(msg) if msg.contains("trailing")),
            "unexpected error: {err:?}"
        );
    }

    /// A known group whose share is not the group's size is rejected on
    /// length, for plain X25519 and the hybrid alike.
    #[test]
    fn parse_server_hello_rejects_wrong_key_share_len() {
        for (group, share_len) in [
            (GROUP_X25519, 31),
            (GROUP_X25519_MLKEM768, MLKEM768_CIPHERTEXT_BYTES + 31),
        ] {
            let hello = build_fake_server_hello_group(
                &[0xAAu8; 32],
                group,
                &vec![0xBBu8; share_len],
                TLS_AES_128_GCM_SHA256,
            );
            let Err(err) = parse_server_hello(&hello) else {
                panic!("group 0x{group:04x}: a short share must be rejected");
            };
            assert!(
                matches!(&err, TransportError::Tls(msg)
                    if msg.contains("carried") && msg.contains("expected")),
                "group 0x{group:04x}: unexpected error: {err:?}"
            );
        }
    }

    // ─── poll_write changed-buffer safety ─────────────────────────────────────

    /// A mock inner stream whose first `poll_write` returns `Pending`
    /// (after self-waking) so that `drain_pending_write` can't complete
    /// on the initial seal.  Subsequent calls accept all bytes.
    struct PendingOnce {
        pending: bool,
        written: Vec<u8>,
    }

    impl AsyncRead for PendingOnce {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for PendingOnce {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pending {
                self.pending = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Unpin for PendingOnce {}

    /// After `poll_write` seals a record and the inner stream returns
    /// `Pending`, the caller is told `Ok(chunk_len)` immediately (the
    /// record is buffered).  A *second* `poll_write` with a different
    /// buffer must drain the pending record first, then seal and report
    /// the *new* buffer's length — never the old record's length.
    ///
    /// This is the changed-buffer hazard from the #413 review: before
    /// the fix the top path returned `Ok(consumed)` (the old record's
    /// plaintext length) against whatever buffer arrived, sending stale
    /// bytes while claiming the new buffer was consumed.
    #[test]
    fn poll_write_reports_new_chunk_len_after_pending_drain() {
        let secret = [0x5Au8; 32];
        let mut stream = RealityTlsStream::new(
            Box::new(PendingOnce {
                pending: true,
                written: Vec::new(),
            }),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );

        use tokio::io::AsyncWriteExt;

        // First write: 10 bytes.  Inner returns Pending → drain returns
        // Pending → poll_write returns Ok(10) with the record buffered.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let n = stream.write(&[0xAA; 10]).await.unwrap();
            assert_eq!(n, 10, "first write: chunk_len reported immediately");
        });

        // The pending record is buffered (not fully drained).
        assert!(
            !stream.write.write_frame.is_empty(),
            "record buffered after Pending drain"
        );

        // Second write: 5 different bytes.  The top path drains the
        // pending record (inner now accepts), then seals the new buffer.
        // Must report 5 (the new chunk_len), NOT 10 (the old record).
        rt.block_on(async {
            let n = stream.write(&[0xBB; 5]).await.unwrap();
            assert_eq!(n, 5, "second write: new chunk_len, not old record's length");
        });

        // The pending record from the second write should also be
        // drainable (inner accepts everything now).
        assert!(
            stream.write.write_frame.is_empty(),
            "second record drained on this call"
        );
    }

    // ─── Raw write passthrough ordering and write-scratch reuse (issue #974) ──

    use std::sync::{Arc, Mutex};

    /// Inner stream scripting a backpressure interleaving: the first
    /// `poll_write` accepts only `accept_first` bytes, the second returns
    /// `Pending` once (self-waking), and everything after that is accepted
    /// in full.  Every accepted byte lands in `written` in wire order.
    struct BackpressuredWriter {
        written: Arc<Mutex<Vec<u8>>>,
        accept_first: usize,
        writes: usize,
    }

    impl AsyncRead for BackpressuredWriter {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for BackpressuredWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            match self.writes {
                1 => {
                    let n = self.accept_first.min(buf.len());
                    self.written.lock().unwrap().extend_from_slice(&buf[..n]);
                    Poll::Ready(Ok(n))
                }
                2 => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                _ => {
                    self.written.lock().unwrap().extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                }
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Unpin for BackpressuredWriter {}

    /// A4: with ciphertext still pending at the TLS layer — the state a
    /// vision DIRECT frame leaves behind whenever the transport applies
    /// backpressure — the raw write switch must succeed, and the bytes
    /// that later reach the wire must be the rest of the sealed record
    /// first, the raw bytes after it.
    #[test]
    fn raw_write_switch_with_pending_ciphertext_preserves_wire_order() {
        let secret = [0x5Au8; 32];
        let written = Arc::new(Mutex::new(Vec::new()));
        let mut stream = RealityTlsStream::new(
            Box::new(BackpressuredWriter {
                written: Arc::clone(&written),
                accept_first: 3,
                writes: 0,
            }),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );

        use tokio::io::AsyncWriteExt;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // 27 bytes of plaintext seal into one 49-byte record
        // (5 header + 27 + 1 inner type + 16 tag); the scripted
        // backpressure leaves most of it pending.
        let tls_plaintext = b"vision DIRECT frame payload";
        assert_eq!(tls_plaintext.len(), 27);
        rt.block_on(async {
            let n = stream.write(tls_plaintext).await.unwrap();
            assert_eq!(n, tls_plaintext.len());
        });
        assert!(
            !stream.write.write_frame.is_empty(),
            "ciphertext must still be pending after the partial drain"
        );
        assert_eq!(
            written.lock().unwrap().len(),
            3,
            "only the first write landed"
        );

        // The switch must not be refused over the pending ciphertext.
        assert!(
            stream.enable_raw_write_passthrough(),
            "raw write switch must accept pending ciphertext (A4)"
        );

        let raw_bytes = b"raw application bytes after the DIRECT switch";
        rt.block_on(async {
            stream.write_all(raw_bytes).await.unwrap();
            stream.flush().await.unwrap();
        });

        let wire = written.lock().unwrap().clone();
        // One application-data record: `17 03 03` + u16 length, then the
        // ciphertext body.  The plaintext fit a single record.
        let record_len = tls_plaintext.len() + 1 + 16;
        let ciphertext_len = 5 + record_len;
        assert!(
            wire.len() >= ciphertext_len + raw_bytes.len(),
            "wire holds ciphertext then raw bytes"
        );
        assert_eq!(&wire[..3], &[0x17, 0x03, 0x03], "TLS appdata record header");
        assert_eq!(
            u16::from_be_bytes([wire[3], wire[4]]) as usize,
            record_len,
            "sealed record length"
        );
        // The sealed record decrypts, under a fresh key at sequence zero,
        // to exactly the pre-switch plaintext — proving the ciphertext on
        // the wire is the DIRECT frame, not a re-framed duplicate.
        let mut receiver = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let header: [u8; 5] = wire[..5].try_into().unwrap();
        let (inner_type, plaintext) = receiver
            .open(&header, &wire[5..ciphertext_len])
            .expect("wire ciphertext must open under the write key");
        assert_eq!(inner_type, TLS_RECORD_APPLICATION_DATA);
        assert_eq!(plaintext, tls_plaintext);
        // And after the final ciphertext byte the raw bytes follow
        // verbatim — no TLS byte is ordered behind them.
        assert_eq!(
            &wire[ciphertext_len..ciphertext_len + raw_bytes.len()],
            raw_bytes,
            "raw bytes must follow the drained ciphertext in wire order"
        );
        assert_eq!(wire.len(), ciphertext_len + raw_bytes.len());
    }

    /// A7: the sealed-frame scratch is cleared in place when a drain
    /// completes, so same-size-or-smaller later writes reuse its capacity
    /// instead of allocating a fresh Vec per batch — and after the DIRECT
    /// switch the buffer is released entirely, since no record is ever
    /// sealed again.
    #[test]
    fn write_frame_capacity_is_reused_and_released_after_direct() {
        let secret = [0x5Au8; 32];
        let mut stream = RealityTlsStream::new(
            Box::new(BackpressuredWriter {
                written: Arc::new(Mutex::new(Vec::new())),
                accept_first: usize::MAX,
                writes: 0,
            }),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );

        use tokio::io::AsyncWriteExt;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            stream.write_all(&[0xAA; 1000]).await.unwrap();
            stream.flush().await.unwrap();
        });
        assert!(
            stream.write.write_frame.is_empty(),
            "drain clears the frame"
        );
        let capacity = stream.write.write_frame.capacity();
        let ptr = stream.write.write_frame.as_ptr();
        assert!(
            capacity >= 1000 + RECORD_OVERHEAD,
            "scratch keeps batch capacity"
        );

        // A smaller write must reuse the allocation: same pointer, same
        // capacity.
        rt.block_on(async {
            stream.write_all(&[0xBB; 100]).await.unwrap();
            stream.flush().await.unwrap();
        });
        assert_eq!(
            stream.write.write_frame.capacity(),
            capacity,
            "capacity unchanged"
        );
        assert_eq!(
            stream.write.write_frame.as_ptr(),
            ptr,
            "same allocation reused"
        );

        // After the DIRECT switch and the final drain the scratch is
        // released — a raw stream must not pin batch-sized capacity.
        assert!(stream.enable_raw_write_passthrough());
        rt.block_on(async {
            stream.write_all(b"raw").await.unwrap();
            stream.flush().await.unwrap();
        });
        assert_eq!(
            stream.write.write_frame.capacity(),
            0,
            "DIRECT releases the write scratch"
        );
    }

    /// Read-side DIRECT keeps the already opened plaintext ahead of raw
    /// bytes, but once that plaintext has been delivered the record buffer
    /// is dead weight for the rest of the raw stream.
    #[tokio::test]
    async fn raw_read_switch_releases_record_buffer_after_plaintext_drains() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let secret = [0x5Au8; 32];
        let plaintext = b"abcdef";
        let raw_bytes = b"RAW";
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let record = sender
            .seal(TLS_RECORD_APPLICATION_DATA, plaintext)
            .expect("seal plaintext record");
        let (mut wire_peer, inner) = tokio::io::duplex(1024);
        wire_peer.write_all(&record).await.unwrap();
        wire_peer.write_all(raw_bytes).await.unwrap();
        drop(wire_peer);

        let mut stream = RealityTlsStream::new(
            Box::new(inner),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        let mut first = [0u8; 2];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"ab");
        assert!(
            stream.read.wire_buf.capacity() > 0,
            "the opened record must keep leftover plaintext in wire_buf"
        );

        assert!(stream.enable_raw_read_passthrough());
        let mut remaining = [0u8; 4];
        stream.read_exact(&mut remaining).await.unwrap();
        assert_eq!(&remaining, b"cdef");

        let mut raw = [0u8; 3];
        stream.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, raw_bytes);
        assert_eq!(
            stream.read.wire_buf.capacity(),
            0,
            "raw read mode must release wire_buf once plaintext and raw bytes drain"
        );
    }

    #[tokio::test]
    async fn reality_bulk_read_continues_after_small_prefix_without_extra_inner_read() {
        use std::collections::VecDeque;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::AsyncReadExt;

        struct CountedSource {
            chunks: VecDeque<Vec<u8>>,
            calls: Arc<AtomicUsize>,
        }
        impl AsyncRead for CountedSource {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                if let Some(mut c) = self.chunks.pop_front() {
                    let take = c.len().min(buf.remaining());
                    buf.put_slice(&c[..take]);
                    if take < c.len() {
                        self.chunks.push_front(c.split_off(take));
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for CountedSource {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let secret = [0x44u8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut wire = sender
            .seal(TLS_RECORD_APPLICATION_DATA, &vec![0x11u8; 4096])
            .unwrap();
        wire.extend_from_slice(
            &sender
                .seal(TLS_RECORD_APPLICATION_DATA, &vec![0x22u8; 4096])
                .unwrap(),
        );

        let calls = Arc::new(AtomicUsize::new(0));
        let mut stream = RealityTlsStream::new(
            Box::new(CountedSource {
                chunks: VecDeque::from([wire]),
                calls: Arc::clone(&calls),
            }),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        assert!(stream.enable_bulk_read());

        let mut hdr = [0u8; 18];
        let n0 = stream.read(&mut hdr).await.unwrap();
        assert_eq!(n0, 18);
        assert!(hdr.iter().all(|&b| b == 0x11));

        let mut rest = vec![0u8; 8192];
        let n1 = stream.read(&mut rest).await.unwrap();
        assert_eq!(n1, 8192 - 18);
        assert!(rest[..4096 - 18].iter().all(|&b| b == 0x11));
        assert!(rest[4096 - 18..n1].iter().all(|&b| b == 0x22));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn reality_read_ahead_opens_multiple_records_in_bulk_mode_only() {
        use std::collections::VecDeque;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::AsyncReadExt;

        struct CountedSource {
            chunks: VecDeque<Vec<u8>>,
            calls: Arc<AtomicUsize>,
        }

        impl AsyncRead for CountedSource {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                if let Some(mut c) = self.chunks.pop_front() {
                    let take = c.len().min(buf.remaining());
                    buf.put_slice(&c[..take]);
                    if take < c.len() {
                        self.chunks.push_front(c.split_off(take));
                    }
                }
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for CountedSource {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let secret = [0x33u8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut wire = Vec::new();
        for i in 0u8..4 {
            let payload = vec![0xA0 + i; 4096];
            wire.extend_from_slice(&sender.seal(TLS_RECORD_APPLICATION_DATA, &payload).unwrap());
        }

        let calls_default = Arc::new(AtomicUsize::new(0));
        let mut stream_default = RealityTlsStream::new(
            Box::new(CountedSource {
                chunks: VecDeque::from([wire.clone()]),
                calls: Arc::clone(&calls_default),
            }),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        let mut out = vec![0u8; 32 * 1024];
        let n1 = stream_default.read(&mut out).await.unwrap();
        assert_eq!(n1, 4096, "default mode must stop at record boundary");
        assert_eq!(calls_default.load(Ordering::Relaxed), 1);

        let calls_bulk = Arc::new(AtomicUsize::new(0));
        let mut stream_bulk = RealityTlsStream::new(
            Box::new(CountedSource {
                chunks: VecDeque::from([wire]),
                calls: Arc::clone(&calls_bulk),
            }),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        assert!(stream_bulk.enable_bulk_read());
        assert!(!stream_bulk.enable_raw_read_passthrough());
        let n_bulk = stream_bulk.read(&mut out).await.unwrap();
        assert_eq!(n_bulk, 16 * 1024);
        assert_eq!(calls_bulk.load(Ordering::Relaxed), 1);
        for i in 0..4 {
            assert!(out[i * 4096..(i + 1) * 4096]
                .iter()
                .all(|&b| b == 0xA0 + i as u8));
        }

        let mut sender2 = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut wire2 = sender2.seal(TLS_RECORD_APPLICATION_DATA, b"last").unwrap();
        wire2.extend_from_slice(&sender2.seal(TLS_RECORD_ALERT, &[1, 0]).unwrap());
        let (mut tx, rx) = tokio::io::duplex(1024);
        tokio::io::AsyncWriteExt::write_all(&mut tx, &wire2)
            .await
            .unwrap();
        let mut alert_stream = RealityTlsStream::new(
            Box::new(rx),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        assert!(alert_stream.enable_bulk_read());
        let mut buf = [0u8; 64];
        let n = alert_stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"last");
        // `tx` is still open (no TCP FIN), yet close_notify must yield EOF.
        let eof = tokio::time::timeout(Duration::from_millis(200), alert_stream.read(&mut buf))
            .await
            .expect("eof_alert must not block waiting for TCP FIN")
            .unwrap();
        assert_eq!(eof, 0);
        drop(tx);
    }

    /// C7: the record sequence number must never wrap — at `u64::MAX`
    /// both directions fail fatally instead of reusing a nonce.
    #[test]
    fn record_key_sequence_exhaustion_is_fatal() {
        let secret = [0x2bu8; 32];

        // u64::MAX - 1 is the last usable sequence value; the next seal
        // hits the guard.
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        sender.seq = u64::MAX - 1;
        sender
            .seal(TLS_RECORD_APPLICATION_DATA, b"last")
            .expect("u64::MAX - 1 still seals");
        assert_eq!(sender.seq, u64::MAX);
        let err = sender
            .seal(TLS_RECORD_APPLICATION_DATA, b"one too far")
            .expect_err("u64::MAX must be refused, not wrapped");
        assert!(
            matches!(&err, TransportError::Tls(msg) if msg.contains("sequence")),
            "unexpected error: {err:?}"
        );

        let mut receiver = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        receiver.seq = u64::MAX;
        let mut payload = vec![0u8; 32];
        let header = [0x17, 0x03, 0x03, 0, 32];
        assert!(
            receiver.open_in_place(&header, &mut payload).is_err(),
            "open at u64::MAX must fail rather than wrap the nonce"
        );
    }

    /// C1: `verify_finished` accepts only the exact verify_data — a
    /// flipped bit or a truncated value fails, through the same path the
    /// client and server share.
    #[test]
    fn verify_finished_rejects_mismatch_and_wrong_length() {
        let secret = b"test-secret";
        let transcript = b"test-transcript";
        let expected = finished_verify_data(HashAlg::Sha256, secret, transcript);
        verify_finished(HashAlg::Sha256, secret, transcript, &expected)
            .expect("exact verify_data passes");

        let mut flipped = expected.clone();
        flipped[0] ^= 1;
        assert!(verify_finished(HashAlg::Sha256, secret, transcript, &flipped).is_err());
        assert!(
            verify_finished(
                HashAlg::Sha256,
                secret,
                transcript,
                &expected[..expected.len() - 1]
            )
            .is_err(),
            "truncated verify_data must fail, not prefix-compare"
        );
    }

    // ─── Pre-auth server-flight caps (issue #430) ─────────────────────────────

    fn handshake_message(typ: u8, body: Vec<u8>) -> HandshakeMessage {
        let mut raw = vec![typ];
        put_u24(body.len(), &mut raw);
        raw.extend_from_slice(&body);
        HandshakeMessage { typ, body, raw }
    }

    #[test]
    fn server_flight_guard_accepts_well_formed_flight() {
        let mut transcript = Vec::new();
        let mut flight = ServerFlightGuard::default();
        flight
            .admit(
                &mut transcript,
                &handshake_message(HS_ENCRYPTED_EXTENSIONS, vec![1, 2, 3]),
            )
            .expect("EncryptedExtensions accepted");
        flight
            .admit(
                &mut transcript,
                &handshake_message(HS_CERTIFICATE, vec![4, 5]),
            )
            .expect("Certificate accepted");
        flight
            .admit(
                &mut transcript,
                &handshake_message(HS_CERTIFICATE_VERIFY, vec![6]),
            )
            .expect("CertificateVerify accepted");
        assert!(flight.complete());
        // transcript accumulated exactly the three framed messages, in order.
        let expected: Vec<u8> = [
            handshake_message(HS_ENCRYPTED_EXTENSIONS, vec![1, 2, 3]).raw,
            handshake_message(HS_CERTIFICATE, vec![4, 5]).raw,
            handshake_message(HS_CERTIFICATE_VERIFY, vec![6]).raw,
        ]
        .concat();
        assert_eq!(transcript, expected);
    }

    #[test]
    fn server_flight_guard_rejects_duplicate_encrypted_extensions() {
        let mut transcript = Vec::new();
        let mut flight = ServerFlightGuard::default();
        flight
            .admit(
                &mut transcript,
                &handshake_message(HS_ENCRYPTED_EXTENSIONS, vec![]),
            )
            .expect("first EncryptedExtensions accepted");
        let err = flight
            .admit(
                &mut transcript,
                &handshake_message(HS_ENCRYPTED_EXTENSIONS, vec![]),
            )
            .expect_err("second EncryptedExtensions must be rejected");
        assert!(matches!(err, TransportError::Tls(msg) if msg.contains("EncryptedExtensions")));
    }

    #[test]
    fn server_flight_guard_rejects_certificate_before_encrypted_extensions() {
        let mut transcript = Vec::new();
        let mut flight = ServerFlightGuard::default();
        let err = flight
            .admit(&mut transcript, &handshake_message(HS_CERTIFICATE, vec![]))
            .expect_err("Certificate before EncryptedExtensions must be rejected");
        assert!(matches!(err, TransportError::Tls(msg) if msg.contains("Certificate")));
    }

    #[test]
    fn server_flight_guard_rejects_certificate_verify_before_certificate() {
        let mut transcript = Vec::new();
        let mut flight = ServerFlightGuard::default();
        flight
            .admit(
                &mut transcript,
                &handshake_message(HS_ENCRYPTED_EXTENSIONS, vec![]),
            )
            .expect("EncryptedExtensions accepted");
        let err = flight
            .admit(
                &mut transcript,
                &handshake_message(HS_CERTIFICATE_VERIFY, vec![]),
            )
            .expect_err("CertificateVerify before Certificate must be rejected");
        assert!(matches!(err, TransportError::Tls(msg) if msg.contains("CertificateVerify")));
    }

    /// Pins the fix's message-count cap: a peer that keeps sending
    /// (distinct-looking, but never-completing) flight messages must be cut
    /// off at `MAX_PRE_AUTH_HS_MESSAGES`, not accumulate forever. We drive
    /// this directly against `ServerFlightGuard` — the real state machine
    /// would reject a duplicate `EncryptedExtensions` long before the count
    /// cap fires (see the duplicate test above), so this isolates the cap
    /// itself rather than the ordering check.
    #[test]
    fn server_flight_guard_enforces_message_count_cap() {
        let mut transcript = Vec::new();
        let mut flight = ServerFlightGuard {
            message_count: MAX_PRE_AUTH_HS_MESSAGES,
            ..Default::default()
        };
        let err = flight
            .admit(
                &mut transcript,
                &handshake_message(HS_ENCRYPTED_EXTENSIONS, vec![]),
            )
            .expect_err("message beyond the count cap must be rejected");
        assert!(
            matches!(err, TransportError::Tls(msg) if msg.contains("pre-authentication handshake messages"))
        );
    }

    /// Pins the fix's cumulative-byte cap.
    #[test]
    fn server_flight_guard_enforces_transcript_byte_cap() {
        let mut transcript = vec![0u8; MAX_PRE_AUTH_TRANSCRIPT_LEN - 4];
        let mut flight = ServerFlightGuard::default();
        // A 5-byte message (the minimum non-empty framed message) pushes the
        // transcript one byte past the cap.
        let err = flight
            .admit(
                &mut transcript,
                &handshake_message(HS_ENCRYPTED_EXTENSIONS, vec![0]),
            )
            .expect_err("message pushing transcript past the byte cap must be rejected");
        assert!(matches!(err, TransportError::Tls(msg) if msg.contains("bytes")));
    }

    // ─── Full handshake: unbounded pre-auth flood is rejected (issue #430) ────

    /// `(type, data)` of every extension in a framed ClientHello, in wire
    /// order. Every read is checked (`take`/`take_u16`), so a malformed
    /// hello fails the test on a parse error instead of panicking inside
    /// the helper on a stray index.
    fn client_extensions(client_hello: &[u8]) -> Result<Vec<(u16, &[u8])>> {
        let mut pos = 0;
        if take_u8(client_hello, &mut pos)? != HS_CLIENT_HELLO {
            return Err(TransportError::Tls("test: not a ClientHello".into()));
        }
        take_u24(client_hello, &mut pos)?; // handshake length
        take(client_hello, &mut pos, 2 + 32)?; // legacy_version + random
        let sid_len = take_u8(client_hello, &mut pos)? as usize;
        take(client_hello, &mut pos, sid_len)?;
        let cs_len = take_u16(client_hello, &mut pos)? as usize;
        take(client_hello, &mut pos, cs_len)?;
        let cm_len = take_u8(client_hello, &mut pos)? as usize;
        take(client_hello, &mut pos, cm_len)?;
        let exts_len = take_u16(client_hello, &mut pos)? as usize;
        let exts = take(client_hello, &mut pos, exts_len)?;
        let mut out = Vec::new();
        let mut epos = 0;
        while epos < exts.len() {
            let typ = take_u16(exts, &mut epos)?;
            let len = take_u16(exts, &mut epos)? as usize;
            out.push((typ, take(exts, &mut epos, len)?));
        }
        Ok(out)
    }

    /// The body of extension `typ` in a framed ClientHello.
    fn client_extension(client_hello: &[u8], typ: u16) -> Result<Option<Vec<u8>>> {
        Ok(client_extensions(client_hello)?
            .into_iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, data)| data.to_vec()))
    }

    /// Key-share entries of a ClientHello, in order: (group, key bytes).
    fn client_key_shares(client_hello: &[u8]) -> Result<Vec<(u16, Vec<u8>)>> {
        let mut out = Vec::new();
        for (typ, data) in client_extensions(client_hello)? {
            if typ != EXT_KEY_SHARE {
                continue;
            }
            // ClientHello key_share is a u16-length-prefixed list of
            // KeyShareEntry items (group u16, len u16, key bytes); a
            // browser profile may put a GREASE entry ahead of X25519.
            let mut p = 0;
            let list_len = take_u16(data, &mut p)? as usize;
            let list = take(data, &mut p, list_len)?;
            if p != data.len() {
                return Err(TransportError::Tls(
                    "test: trailing bytes after key_share list".into(),
                ));
            }
            let mut q = 0;
            while q < list.len() {
                let group = take_u16(list, &mut q)?;
                let klen = take_u16(list, &mut q)? as usize;
                out.push((group, take(list, &mut q, klen)?.to_vec()));
            }
        }
        Ok(out)
    }

    /// Extract the client's X25519 key share from a raw (framed) ClientHello,
    /// so the fake server below can complete the ECDH and derive matching
    /// handshake keys.
    fn extract_client_key_share(client_hello: &[u8]) -> Result<[u8; 32]> {
        let shares = client_key_shares(client_hello)?;
        let Some((_, key)) = shares.iter().find(|(g, _)| *g == GROUP_X25519) else {
            return Err(TransportError::Tls(
                "test: key_share carried no X25519 entry".into(),
            ));
        };
        let key: &[u8; 32] = key
            .as_slice()
            .try_into()
            .map_err(|_| TransportError::Tls("test: X25519 share is not 32 bytes".into()))?;
        Ok(*key)
    }

    /// Build a minimal, well-formed plaintext ServerHello: TLS 1.3, echoes
    /// `session_id`, negotiates `TLS_AES_128_GCM_SHA256`, and carries an
    /// unwrapped (server-style) X25519 `key_share`. Matches what
    /// `parse_server_hello` expects.
    fn push_ext(out: &mut Vec<u8>, typ: u16, data: &[u8]) {
        put_u16(typ, out);
        put_u16(data.len() as u16, out);
        out.extend_from_slice(data);
    }

    fn build_fake_server_hello(session_id: &[u8], server_public: &[u8; 32]) -> Vec<u8> {
        build_fake_server_hello_with(session_id, server_public, TLS_AES_128_GCM_SHA256)
    }

    fn build_fake_server_hello_with(
        session_id: &[u8],
        server_public: &[u8; 32],
        cipher_suite: u16,
    ) -> Vec<u8> {
        build_fake_server_hello_group(session_id, GROUP_X25519, server_public, cipher_suite)
    }

    fn build_fake_server_hello_group(
        session_id: &[u8],
        group: u16,
        server_public: &[u8],
        cipher_suite: u16,
    ) -> Vec<u8> {
        let mut key_share_entry = Vec::new();
        put_u16(group, &mut key_share_entry);
        put_u16(server_public.len() as u16, &mut key_share_entry);
        key_share_entry.extend_from_slice(server_public);
        build_fake_server_hello_key_share(session_id, &key_share_entry, cipher_suite)
    }

    /// `key_share_ext` is the key_share extension body verbatim, so a
    /// test can corrupt the KeyShareEntry framing itself (trailing
    /// bytes) rather than only the group or share it carries.
    fn build_fake_server_hello_key_share(
        session_id: &[u8],
        key_share_ext: &[u8],
        cipher_suite: u16,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xAAu8; 32]); // random; must not be the HRR magic
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        put_u16(cipher_suite, &mut body);
        body.push(0); // compression

        let mut exts = Vec::new();
        push_ext(&mut exts, 43, &[0x03, 0x04]); // supported_versions: TLS 1.3
        push_ext(&mut exts, EXT_KEY_SHARE, key_share_ext);

        put_u16(exts.len() as u16, &mut body);
        body.extend_from_slice(&exts);

        let mut hello = vec![HS_SERVER_HELLO];
        put_u24(body.len(), &mut hello);
        hello.extend_from_slice(&body);
        hello
    }

    fn sealed_handshake_fragments(fragments: &[&[u8]]) -> (Vec<u8>, RecordKey) {
        let secret = vec![0x31; 32];
        let mut seal_key = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let open_key = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut wire = Vec::new();
        for fragment in fragments {
            wire.extend_from_slice(
                &seal_key
                    .seal(TLS_RECORD_HANDSHAKE, fragment)
                    .expect("seal fragment"),
            );
        }
        (wire, open_key)
    }

    #[tokio::test]
    async fn encrypted_handshake_reassembly_accepts_legitimate_multi_record_fragmentation() {
        let mut message = vec![HS_CERTIFICATE, 0, 0, 20];
        message.extend_from_slice(&[0xa5; 20]);
        let pieces = [
            &message[..1],
            &message[1..4],
            &message[4..11],
            &message[11..],
        ];
        let (wire, mut open_key) = sealed_handshake_fragments(&pieces);
        let mut input = &wire[..];
        let mut out = VecDeque::new();
        for _ in pieces {
            fill_decrypted_handshake(&mut input, &mut open_key, &mut out, 100, 36)
                .await
                .expect("legitimate fragmented message fits the remaining budget");
        }
        let popped = pop_handshake_message(&mut out).expect("complete fragmented message");
        assert_eq!(popped.raw, message);
    }

    #[tokio::test]
    async fn encrypted_handshake_reassembly_accepts_exact_remaining_budget_across_records() {
        let transcript_len = 100usize;
        let message_len = MAX_PRE_AUTH_TRANSCRIPT_LEN - transcript_len;
        let body_len = message_len - 4;
        let mut message = vec![HS_CERTIFICATE];
        message.extend_from_slice(&(body_len as u32).to_be_bytes()[1..4]);
        message.resize(message_len, 0x5a);
        let mut fragments = Vec::new();
        let mut pos = 0usize;
        while pos < message.len() {
            let end = (pos + 16_384).min(message.len());
            fragments.push(&message[pos..end]);
            pos = end;
        }
        let (wire, mut open_key) = sealed_handshake_fragments(&fragments);
        let mut input = &wire[..];
        let mut out = VecDeque::new();
        for _ in &fragments {
            fill_decrypted_handshake(&mut input, &mut open_key, &mut out, transcript_len, 36)
                .await
                .expect("exact remaining budget must stay legal across record fragments");
        }
        assert_eq!(out.len(), message_len);
    }

    #[tokio::test]
    async fn encrypted_handshake_reassembly_rejects_oversize_declaration_once_header_is_known() {
        let transcript_len = 100usize;
        let remaining = MAX_PRE_AUTH_TRANSCRIPT_LEN - transcript_len;
        let body_len = remaining - 4 + 1;
        let mut header = vec![HS_CERTIFICATE];
        header.extend_from_slice(&(body_len as u32).to_be_bytes()[1..4]);
        let (wire, mut open_key) = sealed_handshake_fragments(&[&header]);
        let mut input = &wire[..];
        let mut out = VecDeque::new();
        let error =
            fill_decrypted_handshake(&mut input, &mut open_key, &mut out, transcript_len, 36)
                .await
                .expect_err("declared message is larger than the remaining budget");
        assert!(
            error
                .to_string()
                .contains("exceeds the remaining pre-auth budget"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn encrypted_handshake_reassembly_exact_pre_finished_boundary_still_accepts_finished() {
        let transcript_len = MAX_PRE_AUTH_TRANSCRIPT_LEN;
        let body_len = 32usize;
        let mut finished = vec![HS_FINISHED];
        finished.extend_from_slice(&(body_len as u32).to_be_bytes()[1..4]);
        finished.extend_from_slice(&[0x42; 32]);
        let pieces = [&finished[..2], &finished[2..17], &finished[17..]];
        let (wire, mut open_key) = sealed_handshake_fragments(&pieces);
        let mut input = &wire[..];
        let mut out = VecDeque::new();
        for _ in pieces {
            fill_decrypted_handshake(&mut input, &mut open_key, &mut out, transcript_len, 36)
                .await
                .expect(
                    "Finished is independently bounded after the exact v1 pre-Finished boundary",
                );
        }
        assert_eq!(
            pop_handshake_message(&mut out).expect("finished").raw,
            finished
        );
    }

    #[tokio::test]
    async fn encrypted_handshake_reassembly_rejects_non_finished_beyond_v1_transcript_cap() {
        let transcript_len = MAX_PRE_AUTH_TRANSCRIPT_LEN - 10;
        let mut plaintext = vec![HS_CERTIFICATE, 0, 0, 7];
        plaintext.extend_from_slice(&[0xaa; 7]);
        let (wire, mut open_key) = sealed_handshake_fragments(&[&plaintext]);
        let mut input = &wire[..];
        let mut out = VecDeque::new();
        let error =
            fill_decrypted_handshake(&mut input, &mut open_key, &mut out, transcript_len, 36)
                .await
                .expect_err(
                    "eleven-byte Certificate does not fit the ten-byte pre-Finished budget",
                );
        assert!(
            error
                .to_string()
                .contains("exceeds the remaining pre-auth budget"),
            "unexpected error: {error}"
        );
    }

    /// Drives `reality_handshake` against an in-memory duplex peer that
    /// completes the ServerHello key exchange like a real (or on-path
    /// attacker) peer would, then floods oversized `EncryptedExtensions`
    /// messages instead of ever sending `Finished`. Before the fix this grew
    /// `transcript` without bound; asserts it now errors out immediately
    /// after the state-machine's duplicate check rejects the second message,
    /// rather than after accumulating any of the flood.
    #[tokio::test]
    async fn reality_handshake_rejects_unbounded_encrypted_extensions_flood() {
        let (client_io, server_io): (tokio::io::DuplexStream, tokio::io::DuplexStream) =
            tokio::io::duplex(1024 * 1024);

        let reality = RealityConfig {
            public_key: [0x11u8; 32],
            short_id: [1, 2, 3, 4, 5, 6, 7, 8],
            support_x25519_mlkem768: false,
            protocol_clock: None,
            mldsa65_verify: None,
        };

        let server_task = tokio::spawn(async move {
            let mut server_io = server_io;

            let client_hello_record = read_record(&mut server_io)
                .await
                .expect("read ClientHello")
                .expect("ClientHello present");
            let client_hello = client_hello_record.payload;
            let client_public =
                extract_client_key_share(&client_hello).expect("client X25519 key share");
            let session_id = client_hello[39..71].to_vec();

            let mut server_eph_private = rand::random::<[u8; 32]>();
            clamp_x25519_private(&mut server_eph_private);
            let server_eph_public = x25519_public_from_private(&server_eph_private);
            let shared_secret =
                x25519(&server_eph_private, &client_public).expect("ECDH with client key share");

            let server_hello = build_fake_server_hello(&session_id, &server_eph_public);
            server_io
                .write_all(&wrap_plain_record(TLS_RECORD_HANDSHAKE, &server_hello).unwrap())
                .await
                .expect("write ServerHello");
            server_io.flush().await.expect("flush ServerHello");

            let mut transcript = client_hello.clone();
            transcript.extend_from_slice(&server_hello);
            let hs = HandshakeKeys::derive(
                CipherSuite::Aes128GcmSha256,
                &shared_secret[..],
                &transcript,
            );
            let mut server_hs = hs.server;

            // Every EncryptedExtensions below is the largest that fits in a
            // single TLS record (`read_record`'s 18 KiB cap), so — pre-fix —
            // a handful of these alone would already push `transcript` past
            // a hundred KiB with no end in sight.
            let oversized_ee =
                handshake_message(HS_ENCRYPTED_EXTENSIONS, vec![0xABu8; 16 * 1024]).raw;

            // First one is legitimate and must be accepted by the client.
            server_io
                .write_all(&server_hs.seal(TLS_RECORD_HANDSHAKE, &oversized_ee).unwrap())
                .await
                .expect("write first EncryptedExtensions");
            server_io
                .flush()
                .await
                .expect("flush first EncryptedExtensions");

            // Keep flooding; the client must stop reading well before this
            // loop's nominal end. Ignore write errors once the client has
            // hung up (it errors out and drops its side of the duplex).
            for _ in 0..64 {
                let record = server_hs.seal(TLS_RECORD_HANDSHAKE, &oversized_ee).unwrap();
                if server_io.write_all(&record).await.is_err() {
                    break;
                }
                if server_io.flush().await.is_err() {
                    break;
                }
            }
        });

        let result = tokio::time::timeout(
            Duration::from_secs(10),
            reality_handshake(
                Box::new(client_io),
                "example.com",
                &[],
                &reality,
                None,
                HelloProfile::Chrome,
            ),
        )
        .await
        .expect("handshake must not hang while the flood is rejected");

        let Err(err) = result else {
            panic!("flooded EncryptedExtensions must be rejected, not accepted");
        };
        assert!(
            matches!(&err, TransportError::Tls(msg) if msg.contains("unexpected EncryptedExtensions")),
            "unexpected error: {err:?}"
        );

        server_task.await.expect("server task must not panic");
    }

    /// A complete REALITY handshake against an in-memory server, once per
    /// (browser profile, TLS 1.3 suite) pair.  The server authenticates the
    /// client the way Xray does — opening the `session_id` with the whole
    /// shaped hello as AAD — negotiates the given suite, and sends its
    /// flight as **one** record (RFC 8446 §5.1 lets handshake messages
    /// share a record), then both sides exchange application data.
    ///
    /// Covers what a real peer on this host cannot: a browser hello offers
    /// AES-256-GCM-SHA384 and ChaCha20-Poly1305 too, and which one a
    /// server picks depends on its hardware, so each must complete.
    #[tokio::test]
    async fn reality_handshake_completes_for_every_profile_and_suite() {
        let profiles = [
            HelloProfile::Chrome,
            HelloProfile::Firefox,
            HelloProfile::Safari,
            HelloProfile::Ios,
            HelloProfile::Edge,
        ];
        let suites = [
            TLS_AES_128_GCM_SHA256,
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
        ];
        for profile in profiles {
            for suite in suites {
                full_handshake_round_trip(profile, suite, false, false).await;
                full_handshake_round_trip(profile, suite, true, true).await;
                // An older server: offered the hybrid, picks X25519.
                full_handshake_round_trip(profile, suite, true, false).await;
            }
        }
    }

    /// `hybrid`: the client offers X25519MLKEM768 and the server picks it
    /// (an Xray REALITY server mirroring a PQ-capable dest).
    async fn full_handshake_round_trip(
        profile: HelloProfile,
        suite: u16,
        hybrid: bool,
        pick_hybrid: bool,
    ) {
        let (client_io, mut server_io) = tokio::io::duplex(1024 * 1024);

        let mut reality_private = [0x5au8; 32];
        clamp_x25519_private(&mut reality_private);
        let short_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let reality = RealityConfig {
            public_key: x25519_public_from_private(&reality_private),
            short_id,
            support_x25519_mlkem768: hybrid,
            protocol_clock: None,
            mldsa65_verify: None,
        };

        let server_task = tokio::spawn(async move {
            let client_hello = read_record(&mut server_io)
                .await
                .expect("read ClientHello")
                .expect("ClientHello present")
                .payload;
            let client_public =
                extract_client_key_share(&client_hello).expect("client X25519 key share");

            // Authenticate like a REALITY server: AuthKey from the static
            // key and the client's share, session_id opened with the hello
            // (session_id zeroed) as AAD.
            let shared = x25519(&reality_private, &client_public).expect("auth ECDH");
            let auth_key = hkdf_sha256(&shared[..], &client_hello[6..26], b"REALITY", 32);
            let mut aad = client_hello.clone();
            aad[39..71].fill(0);
            let (sealed, tag) = client_hello[39..71].split_at(16);
            let mut plain = sealed.to_vec();
            Aes256Gcm::new_from_slice(&auth_key)
                .unwrap()
                .decrypt_in_place_detached(
                    Nonce::from_slice(&client_hello[26..38]),
                    &aad,
                    &mut plain,
                    Tag::from_slice(tag),
                )
                .expect("session_id must open with the shaped hello as AAD");
            assert_eq!(&plain[8..16], &short_id);

            let mut eph_private = rand::random::<[u8; 32]>();
            clamp_x25519_private(&mut eph_private);
            let x_secret = x25519(&eph_private, &client_public).expect("ECDH");
            let eph_public = x25519_public_from_private(&eph_private);
            let shares = client_key_shares(&client_hello).expect("parse ClientHello key shares");
            let hybrid_at = shares.iter().position(|(g, _)| *g == GROUP_X25519_MLKEM768);
            let x25519_at = shares.iter().position(|(g, _)| *g == GROUP_X25519);
            if hybrid {
                let groups = client_extension(&client_hello, 10)
                    .expect("parse ClientHello extensions")
                    .expect("supported_groups");
                let groups: Vec<u16> = groups[2..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c))
                    .filter(|g| g & 0x0f0f != 0x0a0a)
                    .collect();
                assert_eq!(
                    &groups[..2],
                    &[GROUP_X25519_MLKEM768, GROUP_X25519],
                    "hybrid group first, then X25519"
                );
            }
            let (shared_secret, server_hello) = if pick_hybrid {
                // Xray REALITY rejects a hello without the hybrid share
                // ahead of X25519.
                let hybrid_at = hybrid_at.expect("hybrid key share offered");
                assert!(hybrid_at < x25519_at.unwrap(), "hybrid share before X25519");
                let data = &shares[hybrid_at].1;
                assert_eq!(data.len(), 1184 + 32, "ML-KEM-768 ek || X25519");
                assert_ne!(
                    &data[data.len() - 32..],
                    &client_public,
                    "the hybrid has an X25519 key of its own"
                );
                let ek = boring::mlkem::MlKemPublicKey::from_slice(
                    boring::mlkem::Algorithm::MlKem768,
                    &data[..data.len() - 32],
                )
                .expect("ML-KEM-768 encapsulation key");
                let (ct, pq_secret) = ek.encapsulate().expect("encapsulate");
                let mut share = ct;
                share.extend_from_slice(&eph_public);
                let mut secret = pq_secret.to_vec();
                let mut hybrid_x = [0u8; 32];
                hybrid_x.copy_from_slice(&data[data.len() - 32..]);
                secret.extend_from_slice(&x25519(&eph_private, &hybrid_x).expect("ECDH")[..]);
                (
                    secret,
                    build_fake_server_hello_group(
                        &client_hello[39..71],
                        GROUP_X25519_MLKEM768,
                        &share,
                        suite,
                    ),
                )
            } else {
                assert_eq!(hybrid_at.is_some(), hybrid, "hybrid share iff enabled");
                (
                    x_secret.to_vec(),
                    build_fake_server_hello_with(&client_hello[39..71], &eph_public, suite),
                )
            };
            server_io
                .write_all(&wrap_plain_record(TLS_RECORD_HANDSHAKE, &server_hello).unwrap())
                .await
                .unwrap();

            let cipher = CipherSuite::try_from(suite).unwrap();
            let mut transcript = client_hello.clone();
            transcript.extend_from_slice(&server_hello);
            let hs = HandshakeKeys::derive(cipher, &shared_secret, &transcript);
            let (mut server_hs, mut client_hs) = (hs.server, hs.client);

            let ed_key = boring::pkey::PKey::generate(boring::pkey::Id::ED25519).unwrap();
            let mut cert_pubkey = [0u8; 32];
            assert_eq!(ed_key.raw_public_key(&mut cert_pubkey).unwrap().len(), 32);
            let cert =
                build_test_ed25519_cert(&cert_pubkey, &reality_cert_hmac(&auth_key, &cert_pubkey));
            let mut cert_body = vec![0]; // certificate_request_context
            put_u24(cert.len() + 5, &mut cert_body);
            put_u24(cert.len(), &mut cert_body);
            cert_body.extend_from_slice(&cert);
            cert_body.extend_from_slice(&[0, 0]); // no entry extensions

            let ee = handshake_message(HS_ENCRYPTED_EXTENSIONS, Vec::new()).raw;
            transcript.extend_from_slice(&ee);
            let certificate = handshake_message(HS_CERTIFICATE, cert_body).raw;
            transcript.extend_from_slice(&certificate);
            let mut signed = vec![0x20; 64];
            signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
            signed.push(0);
            signed.extend_from_slice(&cipher.hash().digest(&transcript));
            let signature = boring::sign::Signer::new_without_digest(&ed_key)
                .unwrap()
                .sign_oneshot_to_vec(&signed)
                .unwrap();
            let mut cv_body = Vec::with_capacity(4 + signature.len());
            cv_body.extend_from_slice(&[0x08, 0x07]);
            put_u16(signature.len() as u16, &mut cv_body);
            cv_body.extend_from_slice(&signature);
            let certificate_verify = handshake_message(HS_CERTIFICATE_VERIFY, cv_body).raw;
            transcript.extend_from_slice(&certificate_verify);

            let mut flight = Vec::new();
            flight.extend_from_slice(&ee);
            flight.extend_from_slice(&certificate);
            flight.extend_from_slice(&certificate_verify);
            let verify_data = finished_verify_data(cipher.hash(), &hs.server_secret, &transcript);
            let finished = handshake_message(HS_FINISHED, verify_data[..].to_vec()).raw;
            flight.extend_from_slice(&finished);
            transcript.extend_from_slice(&finished);
            server_io
                .write_all(&server_hs.seal(TLS_RECORD_HANDSHAKE, &flight).unwrap())
                .await
                .unwrap();

            let record = read_record(&mut server_io).await.unwrap().unwrap();
            let (typ, client_finished) = client_hs.open(&record.header, &record.payload).unwrap();
            assert_eq!(typ, TLS_RECORD_HANDSHAKE);
            assert_eq!(
                client_finished[4..],
                finished_verify_data(cipher.hash(), &hs.client_secret, &transcript)[..]
            );

            let mut app = ApplicationKeys::derive(cipher, &hs.master_secret, &transcript);
            let record = read_record(&mut server_io).await.unwrap().unwrap();
            let (typ, ping) = app.client.open(&record.header, &record.payload).unwrap();
            assert_eq!(
                (typ, ping.as_slice()),
                (TLS_RECORD_APPLICATION_DATA, &b"ping"[..])
            );
            server_io
                .write_all(
                    &app.server
                        .seal(TLS_RECORD_APPLICATION_DATA, b"pong")
                        .unwrap(),
                )
                .await
                .unwrap();
        });

        let state = tokio::time::timeout(
            Duration::from_secs(10),
            reality_handshake(
                Box::new(client_io),
                "example.com",
                &[],
                &reality,
                None,
                profile,
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("{profile:?} / 0x{suite:04x}: handshake hung"))
        .unwrap_or_else(|e| panic!("{profile:?} / 0x{suite:04x}: {e}"));
        let mut stream = spawn_reality_stream(state);
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut pong = [0u8; 4];
        stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong", "{profile:?} / 0x{suite:04x}");

        server_task.await.expect("server task must not panic");
    }

    /// The mirror of `pick_hybrid` in the round-trip matrix: with
    /// `support_x25519_mlkem768` off the client offers no hybrid share, so
    /// a server (or on-path peer) that answers with one must be rejected —
    /// the client holds no ML-KEM private key to decapsulate it with, and
    /// silently continuing is not an option.
    #[tokio::test]
    async fn reality_handshake_rejects_hybrid_pick_when_not_offered() {
        let (client_io, mut server_io) = tokio::io::duplex(1024 * 1024);

        let reality = RealityConfig {
            public_key: [0x11u8; 32],
            short_id: [1, 2, 3, 4, 5, 6, 7, 8],
            support_x25519_mlkem768: false,
            protocol_clock: None,
            mldsa65_verify: None,
        };

        let server_task = tokio::spawn(async move {
            let client_hello = read_record(&mut server_io)
                .await
                .expect("read ClientHello")
                .expect("ClientHello present")
                .payload;
            let shares = client_key_shares(&client_hello).expect("parse ClientHello key shares");
            assert!(
                shares.iter().all(|(g, _)| *g != GROUP_X25519_MLKEM768),
                "client must not offer the hybrid share"
            );
            // A well-formed hybrid share: the group-shape check in
            // `parse_server_hello` passes, so the "was not offered" guard
            // is what rejects the handshake.
            let share = vec![0xCCu8; MLKEM768_CIPHERTEXT_BYTES + 32];
            let server_hello = build_fake_server_hello_group(
                &client_hello[39..71],
                GROUP_X25519_MLKEM768,
                &share,
                TLS_AES_128_GCM_SHA256,
            );
            server_io
                .write_all(&wrap_plain_record(TLS_RECORD_HANDSHAKE, &server_hello).unwrap())
                .await
                .expect("write ServerHello");
            server_io.flush().await.expect("flush ServerHello");
        });

        let result = tokio::time::timeout(
            Duration::from_secs(10),
            reality_handshake(
                Box::new(client_io),
                "example.com",
                &[],
                &reality,
                None,
                HelloProfile::Chrome,
            ),
        )
        .await
        .expect("handshake must not hang");

        let Err(err) = result else {
            panic!("an unoffered X25519MLKEM768 pick must be rejected, not accepted");
        };
        assert!(
            matches!(&err, TransportError::Tls(msg) if msg.contains("was not offered")),
            "unexpected error: {err:?}"
        );

        server_task.await.expect("server task must not panic");
    }

    /// End-to-end wire test through `RealityTlsLayer::connect`: verifies that
    /// a pinned ML-DSA-65 public key pre-parsed at layer construction accepts
    /// a server signing `HMAC-SHA512(authKey, ed25519_pub || ClientHello ||
    /// ServerHello)` and rejects a tampered signature over the real wire flight.
    #[tokio::test]
    async fn reality_handshake_verifies_mldsa65_over_wire() {
        for tamper in [false, true] {
            let (client_io, mut server_io) = tokio::io::duplex(1024 * 1024);
            let mut server_static_private = [0x42u8; 32];
            clamp_x25519_private(&mut server_static_private);
            let server_static_public = x25519_public_from_private(&server_static_private);
            let short_id = [1, 2, 3, 4, 5, 6, 7, 8];

            let (mldsa_pub, mldsa_priv) =
                boring::mldsa::MlDsaPrivateKey::generate(boring::mldsa::Algorithm::MlDsa65)
                    .expect("ML-DSA-65 keygen");
            let mut pinned = Box::new([0u8; MLDSA65_PUBLIC_KEY_LEN]);
            pinned.copy_from_slice(&mldsa_pub.to_bytes().expect("encode"));

            let mut tls_cfg = TlsConfig::new("example.com");
            tls_cfg.fingerprint = Some("chrome".into());
            tls_cfg.reality = Some(RealityConfig {
                public_key: server_static_public,
                short_id,
                support_x25519_mlkem768: false,
                protocol_clock: None,
                mldsa65_verify: Some(pinned),
            });
            let layer = RealityTlsLayer::new(&tls_cfg).expect("layer builds with pre-parsed key");

            let server_task = tokio::spawn(async move {
                let client_hello = read_record(&mut server_io).await.unwrap().unwrap().payload;
                let client_public = extract_client_key_share(&client_hello).unwrap();
                let shared = x25519(&server_static_private, &client_public).unwrap();
                let auth_key = hkdf_sha256(&shared[..], &client_hello[6..26], b"REALITY", 32);

                let mut eph_private = rand::random::<[u8; 32]>();
                clamp_x25519_private(&mut eph_private);
                let eph_public = x25519_public_from_private(&eph_private);
                let shared_secret = x25519(&eph_private, &client_public).unwrap();
                let server_hello = build_fake_server_hello(&client_hello[39..71], &eph_public);
                server_io
                    .write_all(&wrap_plain_record(TLS_RECORD_HANDSHAKE, &server_hello).unwrap())
                    .await
                    .unwrap();

                let cipher = CipherSuite::Aes128GcmSha256;
                let mut transcript = client_hello.clone();
                transcript.extend_from_slice(&server_hello);
                let hs = HandshakeKeys::derive(cipher, &shared_secret[..], &transcript);
                let (mut server_hs, mut client_hs) = (hs.server, hs.client);

                let ed_key = boring::pkey::PKey::generate(boring::pkey::Id::ED25519).unwrap();
                let mut cert_pubkey = [0u8; 32];
                assert_eq!(ed_key.raw_public_key(&mut cert_pubkey).unwrap().len(), 32);
                let hmac_sig = reality_cert_hmac(&auth_key[..], &cert_pubkey);
                let mut mac = <HmacSha512 as Mac>::new_from_slice(&auth_key[..]).unwrap();
                mac.update(&cert_pubkey);
                mac.update(&client_hello);
                mac.update(&server_hello);
                let mut mldsa_sig = mldsa_priv
                    .sign(mac.finalize().into_bytes().as_slice())
                    .expect("sign");
                if tamper {
                    mldsa_sig[0] ^= 0xff;
                }
                let cert = build_test_ed25519_cert_ext(&cert_pubkey, &hmac_sig, Some(&mldsa_sig));
                let mut cert_body = vec![0];
                put_u24(cert.len() + 5, &mut cert_body);
                put_u24(cert.len(), &mut cert_body);
                cert_body.extend_from_slice(&cert);
                cert_body.extend_from_slice(&[0, 0]);

                let ee = handshake_message(HS_ENCRYPTED_EXTENSIONS, Vec::new()).raw;
                transcript.extend_from_slice(&ee);
                let certificate = handshake_message(HS_CERTIFICATE, cert_body).raw;
                transcript.extend_from_slice(&certificate);
                let mut signed = vec![0x20; 64];
                signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                signed.push(0);
                signed.extend_from_slice(&cipher.hash().digest(&transcript));
                let cv_sig = boring::sign::Signer::new_without_digest(&ed_key)
                    .unwrap()
                    .sign_oneshot_to_vec(&signed)
                    .unwrap();
                let mut cv_body = Vec::with_capacity(4 + cv_sig.len());
                cv_body.extend_from_slice(&[0x08, 0x07]);
                put_u16(cv_sig.len() as u16, &mut cv_body);
                cv_body.extend_from_slice(&cv_sig);
                let certificate_verify = handshake_message(HS_CERTIFICATE_VERIFY, cv_body).raw;
                transcript.extend_from_slice(&certificate_verify);
                let verify_data =
                    finished_verify_data(cipher.hash(), &hs.server_secret, &transcript);
                let finished = handshake_message(HS_FINISHED, verify_data[..].to_vec()).raw;
                transcript.extend_from_slice(&finished);

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&certificate);
                flight.extend_from_slice(&certificate_verify);
                flight.extend_from_slice(&finished);
                server_io
                    .write_all(&server_hs.seal(TLS_RECORD_HANDSHAKE, &flight).unwrap())
                    .await
                    .unwrap();
                server_io.flush().await.unwrap();

                if !tamper {
                    let record = read_record(&mut server_io).await.unwrap().unwrap();
                    let (typ, _) = client_hs.open(&record.header, &record.payload).unwrap();
                    assert_eq!(typ, TLS_RECORD_HANDSHAKE);
                    let mut app = ApplicationKeys::derive(cipher, &hs.master_secret, &transcript);
                    let record = read_record(&mut server_io).await.unwrap().unwrap();
                    let (_, ping) = app.client.open(&record.header, &record.payload).unwrap();
                    assert_eq!(ping, b"ping");
                    server_io
                        .write_all(
                            &app.server
                                .seal(TLS_RECORD_APPLICATION_DATA, b"pong")
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    server_io.flush().await.unwrap();
                }
            });

            let res = layer.connect(Box::new(client_io)).await;
            if tamper {
                let err = res.err().expect("tampered ML-DSA-65 signature must fail");
                assert!(
                    err.to_string().contains("ML-DSA-65 signature mismatch"),
                    "{err}"
                );
            } else {
                let mut stream = res.expect("valid ML-DSA-65 handshake must succeed");
                stream.write_all(b"ping").await.unwrap();
                stream.flush().await.unwrap();
                let mut pong = [0u8; 4];
                stream.read_exact(&mut pong).await.unwrap();
                assert_eq!(&pong, b"pong");
            }
            server_task.await.unwrap();
        }
    }

    async fn stream_from_wire_bytes(
        wire: &[u8],
        secret: &[u8; 32],
        bulk: bool,
    ) -> RealityTlsStream {
        let (mut tx, rx) = tokio::io::duplex(wire.len().max(64));
        tx.write_all(wire).await.unwrap();
        drop(tx);
        let mut stream = RealityTlsStream::new(
            Box::new(rx),
            RecordKey::new(CipherSuite::Aes128GcmSha256, secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, secret),
        );
        if bulk {
            assert!(stream.enable_bulk_read());
        }
        stream
    }

    #[tokio::test]
    async fn reality_stream_rejects_mid_header_and_mid_body_truncated_eof() {
        let secret = [0x44u8; 32];
        let mut stream =
            stream_from_wire_bytes(&[TLS_RECORD_APPLICATION_DATA, 0x03, 0x03], &secret, false)
                .await;
        let mut buf = [0u8; 16];
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let sealed = sender
            .seal(TLS_RECORD_APPLICATION_DATA, b"truncated")
            .unwrap();
        let mut stream = stream_from_wire_bytes(&sealed[..sealed.len() - 1], &secret, false).await;
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn reality_stream_rejects_unauthenticated_outer_records_and_malformed_ccs() {
        let secret = [0x45u8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut wire = vec![TLS_RECORD_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1];
        wire.extend_from_slice(&sender.seal(TLS_RECORD_APPLICATION_DATA, b"ok").unwrap());
        let mut stream = stream_from_wire_bytes(&wire, &secret, true).await;
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ok");

        let bad_ccs = [TLS_RECORD_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 2];
        let mut stream = stream_from_wire_bytes(&bad_ccs, &secret, false).await;
        assert_eq!(
            stream.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let forged_plain_alert = [TLS_RECORD_ALERT, 0x03, 0x03, 0, 2, 1, 0];
        let mut stream = stream_from_wire_bytes(&forged_plain_alert, &secret, false).await;
        assert_eq!(
            stream.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn reality_stream_distinguishes_close_notify_user_canceled_and_fatal_alerts() {
        let secret = [0x46u8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut wire = sender.seal(TLS_RECORD_ALERT, &[1, 90]).unwrap();
        wire.extend_from_slice(
            &sender
                .seal(TLS_RECORD_APPLICATION_DATA, b"payload")
                .unwrap(),
        );
        wire.extend_from_slice(&sender.seal(TLS_RECORD_ALERT, &[1, 0]).unwrap());
        let mut stream = stream_from_wire_bytes(&wire, &secret, true).await;
        let mut buf = [0u8; 32];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"payload");
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);

        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let fatal = sender.seal(TLS_RECORD_ALERT, &[2, 20]).unwrap();
        let mut stream = stream_from_wire_bytes(&fatal, &secret, false).await;
        assert_eq!(
            stream.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[tokio::test]
    async fn reality_bulk_read_preserves_prefix_before_error_and_caps_useless_records() {
        let secret = [0x47u8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut wire = sender.seal(TLS_RECORD_APPLICATION_DATA, b"prefix").unwrap();
        let mut corrupt = sender.seal(TLS_RECORD_APPLICATION_DATA, b"bad").unwrap();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        wire.extend_from_slice(&corrupt);

        let mut stream = stream_from_wire_bytes(&wire, &secret, true).await;
        let mut buf = [0u8; 32];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"prefix");
        assert!(stream.read(&mut buf).await.is_err());

        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut flood = Vec::new();
        for _ in 0..=REALITY_MAX_USELESS_RECORDS {
            flood.extend_from_slice(&sender.seal(TLS_RECORD_APPLICATION_DATA, b"").unwrap());
        }
        let mut stream = stream_from_wire_bytes(&flood, &secret, true).await;
        assert_eq!(
            stream.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn reality_wire_buf_grows_to_bulk_with_trailing_partial_record() {
        let secret = [0x48u8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for i in 0u8..5 {
            let chunk = vec![0xA0u8.wrapping_add(i); 16 * 1024];
            expected.extend_from_slice(&chunk);
            wire.extend_from_slice(&sender.seal(TLS_RECORD_APPLICATION_DATA, &chunk).unwrap());
        }

        let mut stream = stream_from_wire_bytes(&wire, &secret, true).await;
        let mut got = Vec::with_capacity(expected.len());
        let mut buf = vec![0u8; 64 * 1024];
        while got.len() < expected.len() {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, expected);
        assert_eq!(stream.read.wire_buf.len(), REALITY_BULK_READ_AHEAD);
    }

    #[tokio::test]
    async fn reality_fatal_read_error_poisons_stream_and_refuses_raw_passthrough() {
        let secret = [0x49u8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let mut corrupt = sender.seal(TLS_RECORD_APPLICATION_DATA, b"bad").unwrap();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        let valid_after = sender.seal(TLS_RECORD_APPLICATION_DATA, b"after").unwrap();

        let (mut tx, rx) = tokio::io::duplex(4096);
        tx.write_all(&corrupt).await.unwrap();
        tx.write_all(&valid_after).await.unwrap();
        let mut stream = RealityTlsStream::new(
            Box::new(rx),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        let mut buf = [0u8; 16];
        assert!(stream.read(&mut buf).await.is_err());
        assert!(!stream.enable_raw_read_passthrough());
        assert_eq!(
            stream.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn reality_initial_read_ahead_compacts_sub_half_offset_for_full_record() {
        use std::collections::VecDeque;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        struct ChunkedSource {
            chunks: VecDeque<Vec<u8>>,
            calls: Arc<AtomicUsize>,
        }
        impl AsyncRead for ChunkedSource {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                if let Some(mut c) = self.chunks.pop_front() {
                    let take = c.len().min(buf.remaining());
                    buf.put_slice(&c[..take]);
                    if take < c.len() {
                        self.chunks.push_front(c.split_off(take));
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for ChunkedSource {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let secret = [0x4Au8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let rec1 = sender
            .seal(TLS_RECORD_APPLICATION_DATA, &vec![0x11u8; 8 * 1024])
            .unwrap();
        let rec2 = sender
            .seal(TLS_RECORD_APPLICATION_DATA, &vec![0x22u8; 16 * 1024])
            .unwrap();
        let mut first_burst = rec1;
        first_burst.extend_from_slice(&rec2[..4]);
        let second_burst = rec2[4..].to_vec();

        let calls = Arc::new(AtomicUsize::new(0));
        let mut stream = RealityTlsStream::new(
            Box::new(ChunkedSource {
                chunks: VecDeque::from([first_burst, second_burst]),
                calls: Arc::clone(&calls),
            }),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        let mut buf = vec![0u8; 32 * 1024];
        let n1 = stream.read(&mut buf).await.unwrap();
        assert_eq!(n1, 8 * 1024);
        let n2 = stream.read(&mut buf).await.unwrap();
        assert_eq!(n2, 16 * 1024);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn reality_small_offset_with_room_for_full_record_does_not_shift_wire_buf() {
        use std::collections::VecDeque;

        struct PauseSource {
            chunks: VecDeque<Vec<u8>>,
            pending_next: bool,
        }
        impl AsyncRead for PauseSource {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.pending_next {
                    self.pending_next = false;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                if let Some(c) = self.chunks.pop_front() {
                    buf.put_slice(&c);
                    if !self.chunks.is_empty() {
                        self.pending_next = true;
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for PauseSource {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let secret = [0x4Bu8; 32];
        let mut sender = RecordKey::new(CipherSuite::Aes128GcmSha256, &secret);
        let small_rec = sender.seal(TLS_RECORD_APPLICATION_DATA, b"hi").unwrap();
        let big_plain = vec![0x77u8; 16 * 1024];
        let big_rec = sender
            .seal(TLS_RECORD_APPLICATION_DATA, &big_plain)
            .unwrap();
        let small_len = small_rec.len();
        let split = 8 * 1024;
        let mut first = small_rec;
        first.extend_from_slice(&big_rec[..split]);
        let second = big_rec[split..].to_vec();

        let mut stream = RealityTlsStream::new(
            Box::new(PauseSource {
                chunks: VecDeque::from([first, second]),
                pending_next: false,
            }),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        let mut out = vec![0u8; 32 * 1024];
        let n1 = stream.read(&mut out).await.unwrap();
        assert_eq!(&out[..n1], b"hi");

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut rb = ReadBuf::new(&mut out);
        assert!(Pin::new(&mut stream)
            .poll_read(&mut cx, &mut rb)
            .is_pending());
        assert_eq!(stream.read.wire_pos, small_len);
        assert_eq!(stream.read.wire_end, small_len + split);

        assert!(Pin::new(&mut stream).poll_read(&mut cx, &mut rb).is_ready());
        assert_eq!(rb.filled(), big_plain.as_slice());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reality_tls_stream_split_full_duplex_and_partial_handoff() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cli_tcp, srv_tcp) = tokio::try_join!(tokio::net::TcpStream::connect(addr), async {
            listener.accept().await.map(|(s, _)| s)
        })
        .unwrap();

        let c2s = [0x61u8; 32];
        let s2c = [0x62u8; 32];
        let mut cli = RealityTlsStream::new(
            Box::new(cli_tcp),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &s2c),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &c2s),
        );
        let mut srv = RealityTlsStream::new(
            Box::new(srv_tcp),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &c2s),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &s2c),
        );
        cli.enable_bulk_read();
        srv.enable_bulk_read();

        // Prime a partial-plaintext handoff on `cli`: server seals 16 bytes,
        // client reads only 4 so 12 bytes remain inside `cli.read.wire_buf`.
        srv.write_all(b"0123456789abcdef").await.unwrap();
        srv.flush().await.unwrap();
        let mut head = [0u8; 4];
        cli.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"0123");
        assert!(cli.read.plain_pos < cli.read.plain_end);

        let cli_box: Box<dyn Stream> = Box::new(cli);
        let srv_box: Box<dyn Stream> = Box::new(srv);
        assert!(crate::can_split_stream(&*cli_box));
        assert!(crate::can_split_stream(&*srv_box));

        let (mut cli_r, mut cli_w) = crate::try_split_stream(cli_box).ok().unwrap();
        let (mut srv_r, mut srv_w) = crate::try_split_stream(srv_box).ok().unwrap();

        // Remainder of the pre-split record arrives first on `cli_r`.
        let mut tail = [0u8; 12];
        cli_r.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"456789abcdef");

        let up_payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
        let dn_payload: Vec<u8> = (0..128 * 1024).map(|i| ((i * 7) % 251) as u8).collect();
        let up_expected = up_payload.clone();
        let dn_expected = dn_payload.clone();

        let t_cw = tokio::spawn(async move {
            cli_w.write_all(&up_payload).await.unwrap();
            cli_w.shutdown().await.unwrap();
        });
        let t_sw = tokio::spawn(async move {
            srv_w.write_all(&dn_payload).await.unwrap();
            srv_w.shutdown().await.unwrap();
        });
        let t_sr = tokio::spawn(async move {
            let mut got = Vec::new();
            srv_r.read_to_end(&mut got).await.unwrap();
            got
        });
        let t_cr = tokio::spawn(async move {
            let mut got = Vec::new();
            cli_r.read_to_end(&mut got).await.unwrap();
            got
        });

        t_cw.await.unwrap();
        t_sw.await.unwrap();
        assert_eq!(t_sr.await.unwrap(), up_expected);
        assert_eq!(t_cr.await.unwrap(), dn_expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reality_tls_stream_split_raw_passthrough() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cli_tcp, srv_tcp) = tokio::try_join!(tokio::net::TcpStream::connect(addr), async {
            listener.accept().await.map(|(s, _)| s)
        })
        .unwrap();

        let secret = [0x63u8; 32];
        let mut cli = RealityTlsStream::new(
            Box::new(cli_tcp),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        let mut srv = RealityTlsStream::new(
            Box::new(srv_tcp),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
            RecordKey::new(CipherSuite::Aes128GcmSha256, &secret),
        );
        assert!(cli.enable_raw_read_passthrough());
        assert!(cli.enable_raw_write_passthrough());
        assert!(srv.enable_raw_read_passthrough());
        assert!(srv.enable_raw_write_passthrough());

        let (mut cli_r, mut cli_w) = crate::try_split_stream(Box::new(cli)).ok().unwrap();
        let (mut srv_r, mut srv_w) = crate::try_split_stream(Box::new(srv)).ok().unwrap();

        let msg = vec![0xABu8; 64 * 1024];
        let msg_clone = msg.clone();
        let w = tokio::spawn(async move {
            cli_w.write_all(&msg_clone).await.unwrap();
            cli_w.shutdown().await.unwrap();
        });
        let echo = tokio::spawn(async move {
            let mut got = Vec::new();
            srv_r.read_to_end(&mut got).await.unwrap();
            srv_w.write_all(&got).await.unwrap();
            srv_w.shutdown().await.unwrap();
        });
        let mut back = Vec::new();
        cli_r.read_to_end(&mut back).await.unwrap();
        w.await.unwrap();
        echo.await.unwrap();
        assert_eq!(back, msg);
    }

    #[tokio::test]
    async fn reality_vectored_writes_coalesce_across_slices_on_stream_and_split_write_half() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        struct WriteRecorder {
            inner: tokio::io::DuplexStream,
            writes: Arc<Mutex<Vec<usize>>>,
        }

        impl AsyncRead for WriteRecorder {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for WriteRecorder {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let n = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
                self.writes.lock().unwrap().push(n);
                Poll::Ready(Ok(n))
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (c_raw, s_raw) = tokio::io::duplex(256 * 1024);
        let writes = Arc::new(Mutex::new(Vec::new()));
        let key = [0x42u8; 16];
        let iv = [0x24u8; 12];
        let mut cli = RealityTlsStream::new(
            Box::new(WriteRecorder {
                inner: c_raw,
                writes: Arc::clone(&writes),
            }),
            RecordKey::from_key_iv(CipherSuite::Aes128GcmSha256, &key, &iv),
            RecordKey::from_key_iv(CipherSuite::Aes128GcmSha256, &key, &iv),
        );
        let mut srv = RealityTlsStream::new(
            Box::new(s_raw),
            RecordKey::from_key_iv(CipherSuite::Aes128GcmSha256, &key, &iv),
            RecordKey::from_key_iv(CipherSuite::Aes128GcmSha256, &key, &iv),
        );
        assert!(srv.enable_bulk_read());
        assert!(AsyncWrite::is_write_vectored(&cli));

        let hdr1 = vec![0x10u8; 256];
        let body1 = vec![0x20u8; 16_137];
        let hdr2 = vec![0x30u8; 256];
        let body2 = vec![0x40u8; 16_137];
        let slices1 = [
            io::IoSlice::new(&hdr1),
            io::IoSlice::new(&body1),
            io::IoSlice::new(&hdr2),
            io::IoSlice::new(&body2),
        ];
        let n1 = std::future::poll_fn(|cx| Pin::new(&mut cli).poll_write_vectored(cx, &slices1))
            .await
            .unwrap();
        assert_eq!(n1, 32_786);
        assert_eq!(*writes.lock().unwrap(), vec![32_786 + 3 * RECORD_OVERHEAD]);
        writes.lock().unwrap().clear();

        let RealityTlsStream {
            inner: cli_inner,
            read: _cli_read,
            write: cli_write_state,
        } = cli;
        let mut cli_w = RealityTlsWriteHalf {
            inner: cli_inner,
            state: cli_write_state,
        };
        assert!(AsyncWrite::is_write_vectored(&cli_w));

        let hdr3 = vec![0x50u8; 256];
        let body3 = vec![0x60u8; 65_289];
        let slices2 = [io::IoSlice::new(&hdr3), io::IoSlice::new(&body3)];
        let n2 = std::future::poll_fn(|cx| Pin::new(&mut cli_w).poll_write_vectored(cx, &slices2))
            .await
            .unwrap();
        assert_eq!(n2, 65_545);
        assert_eq!(*writes.lock().unwrap(), vec![65_545 + 5 * RECORD_OVERHEAD]);
        cli_w.shutdown().await.unwrap();

        let mut got = Vec::new();
        srv.read_to_end(&mut got).await.unwrap();
        let mut expected = Vec::with_capacity(32_786 + 65_545);
        expected.extend_from_slice(&hdr1);
        expected.extend_from_slice(&body1);
        expected.extend_from_slice(&hdr2);
        expected.extend_from_slice(&body2);
        expected.extend_from_slice(&hdr3);
        expected.extend_from_slice(&body3);
        assert_eq!(got, expected);

        // Partial-batch preservation when a mid-batch seal hits sequence exhaustion:
        // record 0 (`seq == u64::MAX - 1`) must flush and report `Ok(16_384)` rather
        // than dropping an already-consumed nonce.
        let (c_lim, mut s_lim) = tokio::io::duplex(64 * 1024);
        let mut w_key = RecordKey::from_key_iv(CipherSuite::Aes128GcmSha256, &key, &iv);
        w_key.seq = u64::MAX - 1;
        let mut r_key = RecordKey::from_key_iv(CipherSuite::Aes128GcmSha256, &key, &iv);
        r_key.seq = u64::MAX - 1;
        let mut lim_stream = RealityTlsStream::new(
            Box::new(c_lim),
            RecordKey::from_key_iv(CipherSuite::Aes128GcmSha256, &key, &iv),
            w_key,
        );
        const REC_MAX: usize = 16 * 1024;
        let part_a = vec![0x77u8; REC_MAX];
        let part_b = vec![0x88u8; REC_MAX];
        let lim_slices = [io::IoSlice::new(&part_a), io::IoSlice::new(&part_b)];
        let sealed_n = std::future::poll_fn(|cx| {
            Pin::new(&mut lim_stream).poll_write_vectored(cx, &lim_slices)
        })
        .await
        .unwrap();
        assert_eq!(sealed_n, REC_MAX);
        let mut wire = vec![0u8; REC_MAX + RECORD_OVERHEAD];
        s_lim.read_exact(&mut wire).await.unwrap();
        let hdr: [u8; 5] = wire[..5].try_into().unwrap();
        let (ct, plain) = r_key.open(&hdr, &wire[5..]).unwrap();
        assert_eq!(ct, TLS_RECORD_APPLICATION_DATA);
        assert_eq!(plain, part_a);

        let err = lim_stream.write(&part_b).await.unwrap_err();
        assert!(err.to_string().contains("exhausted"), "got {err}");
    }
}
