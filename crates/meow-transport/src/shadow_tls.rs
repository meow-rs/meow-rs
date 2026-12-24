use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use boring::sha::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::record_io::{poll_drain_outbox, serve_pending, OutboxWaker, RecordAssembler};
use crate::tls::{ConnectTypedError, TlsLayer};
use crate::{Result, Stream, TransportError};

pub const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

const RECORD_CCS: u8 = 20;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APPDATA: u8 = 23;
const RECORD_ALERT: u8 = 21;
/// Cap consecutive zero-payload/skipped records per `poll_read` against spin DoS.
const MAX_USELESS_RECORDS: usize = 32;

const RECORD_HDR: usize = crate::record_io::RECORD_HDR;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
/// RFC 8446 HRR `server_random` magic; must not seed de-swizzle chain or authorize.
const HRR_RANDOM_MAGIC: [u8; TLS_RANDOM_LEN] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
const HMAC_LEN: usize = 4;
const HMAC_HDR: usize = RECORD_HDR + HMAC_LEN;
const RECORD_VER: [u8; 2] = [3, 3];
const V2_SUM_LEN: usize = 8;
const MAX_CHUNK: usize = 16384;
const TLS_RANDOM_LEN: usize = 32;
const SESSION_ID_LEN: usize = 32;
const SERVER_RANDOM_INDEX: usize = RECORD_HDR + 4 + 2;
const CH_SID_LEN_INDEX: usize = SERVER_RANDOM_INDEX + TLS_RANDOM_LEN;

/// RFC 2104 HMAC-SHA1 on BoringSSL assembly SHA-1; pre-absorbs pads for alloc-free rolling clones.
#[derive(Clone)]
struct HmacSha1 {
    inner: Sha1,
    outer: Sha1,
}

impl HmacSha1 {
    const BLOCK: usize = 64;

    fn new(key: &[u8]) -> Self {
        let mut block = [0u8; Self::BLOCK];
        if key.len() > Self::BLOCK {
            let mut h = Sha1::new();
            h.update(key);
            block[..20].copy_from_slice(&h.finish());
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha1::new();
        inner.update(&block.map(|b| b ^ 0x36));
        let mut outer = Sha1::new();
        outer.update(&block.map(|b| b ^ 0x5c));
        Self { inner, outer }
    }

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    fn sum(&self) -> [u8; 20] {
        let mut outer = self.outer.clone();
        outer.update(&self.inner.clone().finish());
        outer.finish()
    }
}

fn sha1_hmac(key: &[u8]) -> HmacSha1 {
    HmacSha1::new(key)
}

/// Finalize a clone without mutating the rolling chain state.
fn hmac_sum<const N: usize>(chain: &HmacSha1) -> [u8; N] {
    let sum = chain.sum();
    let mut out = [0u8; N];
    out.copy_from_slice(&sum[..N]);
    out
}

fn kdf(password: &[u8], server_random: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(password);
    h.update(server_random);
    h.finalize().into()
}

fn xor_in_place(data: &mut [u8], key: &[u8; 32]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i % 32];
    }
}

/// Runs the cover TLS handshake and returns the framed shadow-tls stream (BoringSSL drop sends no `close_notify`).
pub async fn dial(
    inner: Box<dyn Stream>,
    tls: &TlsLayer,
    version: u8,
    password: &[u8],
    strict_mode: bool,
) -> Result<Box<dyn Stream>> {
    match version {
        1 | 2 => {
            let shim = HandshakeShim::new(inner, version, password);
            let mut tls_stream = tls
                .connect_typed(shim)
                .await
                .map_err(ConnectTypedError::into_transport)?;
            let mut shim = std::mem::take(tls_stream.get_mut());
            drop(tls_stream);
            match version {
                // Keep any backend bytes spliced ahead of handshake return.
                1 => {
                    let pending = std::mem::take(&mut shim.pending);
                    let inner = shim.into_inner()?;
                    if pending.is_empty() {
                        return Ok(inner);
                    }
                    Ok(Box::new(PrefixStream {
                        prefix: pending,
                        inner,
                    }))
                }
                _ => {
                    let parts = shim.into_v2_parts()?;
                    Ok(Box::new(FramedStream::new(
                        parts.inner,
                        Some(parts.sum),
                        parts.pending,
                    )))
                }
            }
        }
        3 => dial_v3(tls, HandshakeShim::new(inner, 3, password), strict_mode).await,
        other => Err(TransportError::Config(format!(
            "shadow-tls: unknown protocol version {other} (expected 1, 2 or 3)"
        ))),
    }
}

/// v3 cover handshake always fails at Finished due to wire-patched CH transcript divergence.
/// TLS 1.3 cover certs are undecryptable (tags alone authorize); TLS 1.2 arrives plaintext so `verify_result` gates.
async fn dial_v3(
    tls: &TlsLayer,
    shim: HandshakeShim,
    strict_mode: bool,
) -> Result<Box<dyn Stream>> {
    use boring::ssl::SslVerifyMode;

    let shim = match tls.connect_typed(shim).await {
        Ok(mut tls_stream) => {
            // Unreachable with a patched CH.
            std::mem::take(tls_stream.get_mut())
        }
        Err(ConnectTypedError::Transport(e)) => return Err(e),
        Err(ConnectTypedError::Handshake(e)) => {
            // Surface any transport I/O error verbatim; genuine Finished/AEAD divergence is a BoringSSL SSL error (`as_io_error() == None`).
            if let Some(io_err) = e.as_io_error() {
                if let Some(errno) = io_err.raw_os_error() {
                    return Err(TransportError::Io(io::Error::from_raw_os_error(errno)));
                }
                return Err(TransportError::Io(io::Error::new(
                    io_err.kind(),
                    format!("boring TLS handshake: {e}"),
                )));
            }
            let cert_ok = e.ssl().is_some_and(|ssl| {
                ssl.verify_mode() == SslVerifyMode::NONE
                    // `X509_V_OK` is default even if unverified; require a peer cert chain to fail closed.
                    || (ssl.verify_result().is_ok() && ssl.peer_cert_chain().is_some())
            });
            let msg = e
                .as_io_error()
                .map_or_else(|| e.to_string(), std::string::ToString::to_string);
            let Some(shim) = e.into_source_stream() else {
                return Err(TransportError::Tls(format!("boring TLS handshake: {msg}")));
            };
            let state = shim.v3_state();
            // Match upstream order: strict-mode before authorized.
            if strict_mode && !state.is_tls13 {
                return Err(TransportError::Tls(
                    "shadow-tls: strict-mode requires a TLS 1.3 cover".into(),
                ));
            }
            if !state.authorized {
                return Err(TransportError::Tls(format!(
                    "shadow-tls: cover handshake failed before authorization: {msg}"
                )));
            }
            // TLS 1.2: require cert check and client CCS (proves SKE verified before Finished divergence).
            if !state.is_tls13 {
                if !cert_ok {
                    return Err(TransportError::Tls(format!(
                        "shadow-tls: cover certificate verification failed: {msg}"
                    )));
                }
                if !state.client_ccs_sent {
                    return Err(TransportError::Tls(format!(
                        "shadow-tls: TLS 1.2 cover handshake aborted before key-exchange verification: {msg}"
                    )));
                }
            }
            shim
        }
    };
    if strict_mode && !shim.v3_state().is_tls13 {
        return Err(TransportError::Tls(
            "shadow-tls: strict-mode requires a TLS 1.3 cover".into(),
        ));
    }
    // Drop cover TLS leftovers (e.g. session ticket) in pending, matching upstream.
    let v3 = shim.into_v3_parts()?;
    Ok(Box::new(VerifiedStream::new(v3)))
}

struct V2Parts {
    inner: Box<dyn Stream>,
    sum: [u8; V2_SUM_LEN],
    pending: VecDeque<u8>,
}

struct PrefixStream {
    prefix: VecDeque<u8>,
    inner: Box<dyn Stream>,
}

impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            serve_pending(&mut self.prefix, buf);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

struct HandshakeShim {
    inner: Option<Box<dyn Stream>>,
    mode: Mode,
    outbox: VecDeque<u8>,
    asm: RecordAssembler,
    pending: VecDeque<u8>,
    /// Buffers partial writes until a full record is available for v3 CH patching.
    wbuf: Vec<u8>,
}

enum Mode {
    V1,
    V2 { hasher: HmacSha1 },
    V3(Box<V3Handshake>),
}

struct V3State {
    authorized: bool,
    is_tls13: bool,
    /// Outbound CCS emitted; on TLS 1.2 proves Certificate + SKE verified before Finished divergence.
    client_ccs_sent: bool,
}

struct V3Handshake {
    password: Box<[u8]>,
    server_random: Option<[u8; TLS_RANDOM_LEN]>,
    /// BoringSSL's original sid, restored into TLS 1.3 SH `session_id_echo`.
    orig_sid: Option<[u8; SESSION_ID_LEN]>,
    /// CH1 patched sid, reused verbatim on HRR CH2 per RFC 8446.
    patched_sid: Option<[u8; SESSION_ID_LEN]>,
    /// Handshake de-swizzle chain; passed to `VerifiedStream` as `hmac_ignore` for leftover cover tickets.
    read_hmac: Option<HmacSha1>,
    read_key: Option<[u8; 32]>,
    is_tls13: bool,
    authorized: bool,
    client_ccs_sent: bool,
}

/// Allows `mem::take` to extract the shim and inner stream from `SslStream`.
impl Default for HandshakeShim {
    fn default() -> Self {
        Self::new(Box::new(tokio::io::empty()), 1, &[])
    }
}

impl HandshakeShim {
    fn new(inner: Box<dyn Stream>, version: u8, password: &[u8]) -> Self {
        let mode = match version {
            2 => Mode::V2 {
                hasher: sha1_hmac(password),
            },
            3 => Mode::V3(Box::new(V3Handshake {
                password: password.into(),
                server_random: None,
                orig_sid: None,
                patched_sid: None,
                read_hmac: None,
                read_key: None,
                is_tls13: false,
                authorized: false,
                client_ccs_sent: false,
            })),
            _ => Mode::V1,
        };
        Self {
            inner: Some(inner),
            mode,
            outbox: VecDeque::new(),
            asm: RecordAssembler::new(),
            pending: VecDeque::new(),
            wbuf: Vec::new(),
        }
    }

    fn v3_state(&self) -> V3State {
        match &self.mode {
            Mode::V3(v3) => V3State {
                authorized: v3.authorized,
                is_tls13: v3.is_tls13,
                client_ccs_sent: v3.client_ccs_sent,
            },
            _ => V3State {
                authorized: false,
                is_tls13: false,
                client_ccs_sent: false,
            },
        }
    }

    fn into_inner(mut self) -> Result<Box<dyn Stream>> {
        self.inner.take().ok_or_else(|| {
            TransportError::Tls("shadow-tls: inner stream lost after handshake".into())
        })
    }

    fn into_v2_parts(mut self) -> Result<V2Parts> {
        let Mode::V2 { hasher } = &mut self.mode else {
            return Err(TransportError::Tls("shadow-tls: mode confusion".into()));
        };
        let sum: [u8; V2_SUM_LEN] = hmac_sum::<V2_SUM_LEN>(hasher);
        let pending = std::mem::take(&mut self.pending);
        let inner = self.into_inner()?;
        Ok(V2Parts {
            inner,
            sum,
            pending,
        })
    }

    fn into_v3_parts(mut self) -> Result<V3Parts> {
        let mode = std::mem::replace(&mut self.mode, Mode::V1);
        let Mode::V3(mut v3) = mode else {
            return Err(TransportError::Tls("shadow-tls: mode confusion".into()));
        };
        if !v3.authorized {
            return Err(TransportError::Tls(
                "shadow-tls: handshake completed but the peer produced no \
                 authenticated record — traffic hijacked?"
                    .into(),
            ));
        }
        let server_random = v3
            .server_random
            .ok_or_else(|| TransportError::Tls("shadow-tls: missing server random".into()))?;
        let mut hmac_add = sha1_hmac(&v3.password);
        hmac_add.update(&server_random);
        hmac_add.update(b"C");
        let mut hmac_verify = sha1_hmac(&v3.password);
        hmac_verify.update(&server_random);
        hmac_verify.update(b"S");
        // Drain unwritten client flight tail before first tagged record so the relay stays aligned.
        let outbox = std::mem::take(&mut self.outbox);
        let inner = self.into_inner()?;
        Ok(V3Parts {
            inner,
            outbox,
            hmac_add,
            hmac_verify,
            hmac_ignore: v3.read_hmac.take(),
        })
    }

    fn poll_fill_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Mid-handshake EOF is fatal (`boundary_eof_ok = false`).
        let inner = self.inner.as_mut().expect("shim polled after inner taken");
        match self
            .asm
            .poll_fill(&mut **inner, cx, None, false, &mut |_| Ok(()), "shadow-tls")
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(None)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "shadow-tls: EOF mid-record",
            ))),
            Poll::Ready(Ok(Some(()))) => {
                let record = std::mem::take(&mut self.asm.rec);
                if let Err(e) = self.process_record(record) {
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn process_record(&mut self, mut record: Vec<u8>) -> io::Result<()> {
        let Mode::V3(v3) = &mut self.mode else {
            self.pending.extend(record);
            return Ok(());
        };
        match record[0] {
            RECORD_HANDSHAKE
                if v3.read_hmac.is_none()
                    && record.len() > SERVER_RANDOM_INDEX + TLS_RANDOM_LEN
                    && record[RECORD_HDR] == HANDSHAKE_SERVER_HELLO =>
            {
                // Evaluate TLS 1.3 before `rewrite_sh_session_id_echo` splices the record and shifts offsets.
                // Restore `session_id_echo` only on 1.3; on 1.2 BoringSSL treats matching echo as resumption and aborts.
                let is_tls13 = is_server_hello_tls13(&record);
                if is_tls13 {
                    if let Some(orig) = v3.orig_sid {
                        rewrite_sh_session_id_echo(&mut record, &orig);
                    }
                }
                let mut server_random = [0u8; TLS_RANDOM_LEN];
                server_random
                    .copy_from_slice(&record[SERVER_RANDOM_INDEX..SERVER_RANDOM_INDEX + 32]);
                if server_random == HRR_RANDOM_MAGIC {
                    // HRR: pass through without seeding; real SH follows CH2.
                    self.pending.extend(record);
                    return Ok(());
                }
                // Seed de-swizzle chain once on real SH (`read_hmac.is_none()` enforces one-shot after HRR).
                let mut chain = sha1_hmac(&v3.password);
                chain.update(&server_random);
                v3.read_hmac = Some(chain);
                v3.read_key = Some(kdf(&v3.password, &server_random));
                v3.server_random = Some(server_random);
                v3.is_tls13 = is_tls13;
                // TLS 1.2 covers send no swizzled handshake records; CH auth alone suffices.
                v3.authorized = !v3.is_tls13;
                self.pending.extend(record);
            }
            RECORD_APPDATA => {
                v3.deswizzle(&mut record)?;
                self.pending.extend(record);
            }
            _ => self.pending.extend(record),
        }
        Ok(())
    }
}

impl V3Handshake {
    fn deswizzle(&mut self, record: &mut Vec<u8>) -> io::Result<()> {
        self.authorized = false;
        if record.len() <= HMAC_HDR {
            return Ok(());
        }
        let Some(chain) = self.read_hmac.as_mut() else {
            return Ok(());
        };
        chain.update(&record[HMAC_HDR..]);
        let tag = hmac_sum::<HMAC_LEN>(chain);
        if tag.ct_eq(&record[RECORD_HDR..HMAC_HDR]).unwrap_u8() != 1 {
            return Err(io_err(
                "shadow-tls: v3 hmac mismatch, possible data corruption",
            ));
        }
        xor_in_place(
            &mut record[HMAC_HDR..],
            self.read_key.as_ref().expect("key set with hmac"),
        );
        let payload_len = (record.len() - HMAC_HDR) as u16;
        record[3..RECORD_HDR].copy_from_slice(&payload_len.to_be_bytes());
        record.drain(RECORD_HDR..HMAC_HDR);
        self.authorized = true;
        Ok(())
    }
}

/// Splice BoringSSL's 32B sid into SH `session_id_echo`, adjusting record and handshake lengths.
fn rewrite_sh_session_id_echo(record: &mut Vec<u8>, orig: &[u8; SESSION_ID_LEN]) {
    let Some(&echo_len) = record.get(CH_SID_LEN_INDEX) else {
        return;
    };
    let echo_len = echo_len as usize;
    let echo_start = CH_SID_LEN_INDEX + 1;
    if record.len() < echo_start + echo_len {
        return;
    }
    if echo_len == SESSION_ID_LEN {
        record[echo_start..echo_start + SESSION_ID_LEN].copy_from_slice(orig);
        return;
    }
    let new_len = record.len() - echo_len + SESSION_ID_LEN;
    if new_len - RECORD_HDR > u16::MAX as usize {
        return;
    }
    let orig_hs_len = u32::from_be_bytes([
        0,
        record[RECORD_HDR + 1],
        record[RECORD_HDR + 2],
        record[RECORD_HDR + 3],
    ]) as usize;
    let Some(new_hs_len) = orig_hs_len
        .checked_sub(echo_len)
        .and_then(|v| v.checked_add(SESSION_ID_LEN))
    else {
        return;
    };
    if new_hs_len > 0x00ff_ffff {
        return;
    }
    record.splice(echo_start..echo_start + echo_len, orig.iter().copied());
    record[CH_SID_LEN_INDEX] = SESSION_ID_LEN as u8;
    let rec_len = (new_len - RECORD_HDR) as u16;
    record[3..RECORD_HDR].copy_from_slice(&rec_len.to_be_bytes());
    let hs_len = new_hs_len as u32;
    record[RECORD_HDR + 1..RECORD_HDR + 4].copy_from_slice(&hs_len.to_be_bytes()[1..]);
}

fn is_server_hello_tls13(record: &[u8]) -> bool {
    let Some(&sid_len) = record.get(CH_SID_LEN_INDEX) else {
        return false;
    };
    let Some(ext_len_bytes) = record
        .get(CH_SID_LEN_INDEX + 1 + sid_len as usize + 3..)
        .and_then(|b| b.get(..2))
    else {
        return false;
    };
    let ext_len = u16::from_be_bytes([ext_len_bytes[0], ext_len_bytes[1]]) as usize;
    let ext_start = CH_SID_LEN_INDEX + 1 + sid_len as usize + 3 + 2;
    let Some(mut exts) = record.get(ext_start..ext_start + ext_len) else {
        return false;
    };
    while exts.len() >= 4 {
        let ty = u16::from_be_bytes([exts[0], exts[1]]);
        let len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        exts = &exts[4..];
        if exts.len() < len {
            return false;
        }
        if ty == 0x002b {
            return len == 2 && exts[..2] == [0x03, 0x04];
        }
        exts = &exts[len..];
    }
    false
}

/// Patch CH `legacy_session_id` to `[28 rand][HMAC4]` (or reuse CH1's sid on HRR CH2); tag zeros the 4B slot in MAC input.
fn patch_client_hello(
    record: &mut [u8],
    password: &[u8],
    reuse_sid: Option<&[u8; SESSION_ID_LEN]>,
) -> io::Result<([u8; SESSION_ID_LEN], [u8; SESSION_ID_LEN])> {
    if record.len() <= CH_SID_LEN_INDEX
        || record[0] != RECORD_HANDSHAKE
        || record[RECORD_HDR] != HANDSHAKE_CLIENT_HELLO
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadow-tls: first client record is not a ClientHello",
        ));
    }
    if record[CH_SID_LEN_INDEX] as usize != SESSION_ID_LEN
        || record.len() < CH_SID_LEN_INDEX + 1 + SESSION_ID_LEN
    {
        // Missing 32B compat sid means `max_version` disabled TLS 1.3.
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadow-tls: ClientHello has no 32-byte session id to patch \
             (v3 needs TLS 1.3 middlebox-compat mode)",
        ));
    }
    let sid_start = CH_SID_LEN_INDEX + 1;
    let mut orig_sid = [0u8; SESSION_ID_LEN];
    orig_sid.copy_from_slice(&record[sid_start..sid_start + SESSION_ID_LEN]);
    let patched_sid = if let Some(prev) = reuse_sid {
        *prev
    } else {
        let mut rand_part = [0u8; SESSION_ID_LEN - HMAC_LEN];
        boring::rand::rand_bytes(&mut rand_part)
            .map_err(|e| io::Error::other(format!("boring rand: {e}")))?;

        let mut chain = sha1_hmac(password);
        chain.update(&record[RECORD_HDR..sid_start]);
        chain.update(&rand_part);
        chain.update(&[0u8; HMAC_LEN]);
        chain.update(&record[sid_start + SESSION_ID_LEN..]);
        let tag = hmac_sum::<HMAC_LEN>(&chain);

        let mut sid = [0u8; SESSION_ID_LEN];
        sid[..rand_part.len()].copy_from_slice(&rand_part);
        sid[rand_part.len()..].copy_from_slice(&tag);
        sid
    };

    record[sid_start..sid_start + SESSION_ID_LEN].copy_from_slice(&patched_sid);
    Ok((orig_sid, patched_sid))
}

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

impl AsyncRead for HandshakeShim {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Drain staged outbox before waiting so the patched CH reaches the server.
        if !self.outbox.is_empty() {
            match self.as_mut().poll_drain(cx) {
                Poll::Pending | Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        if self.pending.is_empty() {
            match &mut self.mode {
                Mode::V2 { .. } | Mode::V1 => {
                    let inner = self.inner.as_mut().expect("shim read after take");
                    let mut tmp = [0u8; 8192];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let filled = rb.filled();
                            if let Mode::V2 { hasher } = &mut self.mode {
                                hasher.update(filled);
                            }
                            self.pending.extend(filled);
                        }
                    }
                }
                Mode::V3(_) => {
                    if let Poll::Ready(Err(e)) = self.poll_fill_pending(cx) {
                        return Poll::Ready(Err(e));
                    }
                    if self.pending.is_empty() {
                        return Poll::Pending;
                    }
                }
            }
        }
        serve_pending(&mut self.pending, buf);
        Poll::Ready(Ok(()))
    }
}

impl HandshakeShim {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(inner) = self.inner.as_mut() else {
            self.outbox.clear();
            return Poll::Ready(Ok(()));
        };
        poll_drain_outbox(&mut **inner, &mut self.outbox, cx, "shadow-tls")
    }
}

impl AsyncWrite for HandshakeShim {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Buffer full records to patch CH1/CH2; suppress post-auth fatal alerts so no cleartext alert leaks.
        let this = &mut *self;
        let Mode::V3(v3) = &mut this.mode else {
            let Some(inner) = this.inner.as_mut() else {
                // Swallow trailing `close_notify` after `inner` is taken.
                return Poll::Ready(Ok(buf.len()));
            };
            return Pin::new(&mut *inner).poll_write(cx, buf);
        };
        this.wbuf.extend_from_slice(buf);
        while this.wbuf.len() >= RECORD_HDR {
            let len = u16::from_be_bytes([this.wbuf[3], this.wbuf[4]]) as usize;
            let total = RECORD_HDR + len;
            if this.wbuf.len() < total {
                break;
            }
            // Only patch CH1/CH2 while `server_random` is unset; encrypted TLS 1.2 Finished also starts with 0x16 and may begin with 0x01 (1/256).
            if v3.server_random.is_none()
                && total > RECORD_HDR
                && this.wbuf[0] == RECORD_HANDSHAKE
                && this.wbuf[RECORD_HDR] == HANDSHAKE_CLIENT_HELLO
            {
                let mut record: Vec<u8> = this.wbuf.drain(..total).collect();
                match patch_client_hello(&mut record, &v3.password, v3.patched_sid.as_ref()) {
                    Ok((orig, patched)) => {
                        v3.orig_sid = Some(orig);
                        v3.patched_sid = Some(patched);
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
                this.outbox.extend(record);
            } else if this.wbuf[0] == RECORD_ALERT && v3.authorized {
                this.wbuf.drain(..total);
            } else {
                if this.wbuf[0] == RECORD_CCS {
                    v3.client_ccs_sent = true;
                }
                this.outbox.extend(this.wbuf.drain(..total));
            }
        }
        if !this.outbox.is_empty() {
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Drain outbox first; boring 5.x retries BIO_CTRL_FLUSH on WouldBlock so Pending is safe.
        match self.as_mut().poll_drain(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(&mut *inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(&mut *inner).poll_shutdown(cx)
    }
}

struct FramedStream {
    inner: Box<dyn Stream>,
    first_sum: Option<[u8; V2_SUM_LEN]>,
    outbox: VecDeque<u8>,
    outbox_waker: OutboxWaker,
    inbox: VecDeque<u8>,
    asm: RecordAssembler,
    rec_serve: usize,
}

impl FramedStream {
    fn new(
        inner: Box<dyn Stream>,
        first_sum: Option<[u8; V2_SUM_LEN]>,
        inbox: VecDeque<u8>,
    ) -> Self {
        Self {
            inner,
            first_sum,
            outbox: VecDeque::new(),
            outbox_waker: OutboxWaker::default(),
            inbox,
            asm: RecordAssembler::new(),
            rec_serve: 0,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outbox_waker.poll_drain_from_write(
            &mut *self.inner,
            &mut self.outbox,
            cx,
            "shadow-tls",
        )
    }

    fn poll_drain_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outbox_waker
            .poll_drain_from_read(&mut *self.inner, &mut self.outbox, cx, "shadow-tls")
    }

    fn push_record(&mut self, payload: &[u8], prefix: Option<&[u8]>) -> io::Result<()> {
        let extra = prefix.map_or(0, <[u8]>::len);
        let len = u16::try_from(payload.len() + extra).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "shadow-tls: record payload {} + prefix {extra} overflows the u16 length field",
                    payload.len()
                ),
            )
        })?;
        self.outbox
            .extend([RECORD_APPDATA, RECORD_VER[0], RECORD_VER[1]]);
        self.outbox.extend(len.to_be_bytes());
        if let Some(p) = prefix {
            self.outbox.extend(p);
        }
        self.outbox.extend(payload);
        Ok(())
    }
}

impl AsyncRead for FramedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Drain staged writes before reading; `OutboxWaker` preserves any parked writer's waker.
        if let Poll::Ready(Err(e)) = self.poll_drain_read(cx) {
            return Poll::Ready(Err(e));
        }
        let Self {
            inner,
            inbox,
            asm,
            rec_serve,
            ..
        } = self.as_mut().get_mut();
        let mut useless = 0usize;
        loop {
            if asm.serve(rec_serve, buf) {
                return Poll::Ready(Ok(()));
            }
            // Reject non-appdata on the 5B header; version bytes are unchecked, matching upstream.
            let ready = asm.poll_fill(
                &mut **inner,
                cx,
                Some(&mut *inbox),
                true,
                &mut |hdr| {
                    if hdr[0] == RECORD_APPDATA {
                        Ok(())
                    } else {
                        Err(io_err(format!(
                            "shadow-tls: unexpected TLS record type {}",
                            hdr[0]
                        )))
                    }
                },
                "shadow-tls",
            );
            match ready {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(Some(()))) => {
                    if asm.rec.len() <= RECORD_HDR {
                        useless += 1;
                        if useless >= MAX_USELESS_RECORDS {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "shadow-tls: too many consecutive empty records",
                            )));
                        }
                        continue;
                    }
                    *rec_serve = RECORD_HDR;
                }
            }
        }
    }
}

impl AsyncWrite for FramedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Backpressure: drain staged writes before accepting more.
        match self.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let mut rest = buf;
        if let Some(sum) = self.first_sum.take() {
            // Reserve `V2_SUM_LEN` in the first chunk so record payload stays <= `MAX_CHUNK`.
            let first_len = rest.len().min(MAX_CHUNK - V2_SUM_LEN);
            let (head, tail) = rest.split_at(first_len);
            self.push_record(head, Some(&sum))?;
            rest = tail;
        }
        for chunk in rest.chunks(MAX_CHUNK) {
            self.push_record(chunk, None)?;
        }
        match self.poll_drain_write(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

struct V3Parts {
    inner: Box<dyn Stream>,
    /// Unsent handshake tail; drains ahead of tagged records to keep relay alignment.
    outbox: VecDeque<u8>,
    hmac_add: HmacSha1,
    hmac_verify: HmacSha1,
    hmac_ignore: Option<HmacSha1>,
}

struct VerifiedStream {
    inner: Box<dyn Stream>,
    asm: RecordAssembler,
    rec_serve: usize,
    outbox: VecDeque<u8>,
    outbox_waker: OutboxWaker,
    hmac_add: HmacSha1,
    hmac_verify: HmacSha1,
    hmac_ignore: Option<HmacSha1>,
}

impl VerifiedStream {
    fn new(state: V3Parts) -> Self {
        Self {
            inner: state.inner,
            asm: RecordAssembler::new(),
            rec_serve: 0,
            outbox: state.outbox,
            outbox_waker: OutboxWaker::default(),
            hmac_add: state.hmac_add,
            hmac_verify: state.hmac_verify,
            hmac_ignore: state.hmac_ignore,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outbox_waker.poll_drain_from_write(
            &mut *self.inner,
            &mut self.outbox,
            cx,
            "shadow-tls",
        )
    }

    fn poll_drain_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outbox_waker
            .poll_drain_from_read(&mut *self.inner, &mut self.outbox, cx, "shadow-tls")
    }

    /// Queue random-payload alert matching upstream `sendAlert` to mask tag failures.
    fn queue_alert(outbox: &mut VecDeque<u8>) {
        let mut record = [0u8; 31];
        record[0] = RECORD_ALERT;
        record[1] = 3;
        record[2] = 3;
        record[3..5].copy_from_slice(&(26u16).to_be_bytes());
        if boring::rand::rand_bytes(&mut record[RECORD_HDR..]).is_err() {
            return;
        }
        outbox.extend(record);
    }

    fn reject(
        inner: &mut dyn Stream,
        outbox: &mut VecDeque<u8>,
        outbox_waker: &mut OutboxWaker,
        cx: &mut Context<'_>,
        msg: impl Into<String>,
    ) -> Poll<io::Result<()>> {
        Self::queue_alert(outbox);
        let _ = outbox_waker.poll_drain_from_read(inner, outbox, cx, "shadow-tls");
        Poll::Ready(Err(io_err(msg)))
    }

    /// Verify embedded tag; `update=true` chains tag (data), `false` skips chaining (leftover cover tickets).
    fn verify_record(record: &[u8], chain: &mut HmacSha1, update: bool) -> bool {
        if record[1] != 3 || record[2] != 3 || record.len() < HMAC_HDR {
            return false;
        }
        chain.update(&record[HMAC_HDR..]);
        let tag = hmac_sum::<HMAC_LEN>(chain);
        if update {
            chain.update(&tag);
        }
        record[RECORD_HDR..HMAC_HDR].ct_eq(&tag[..]).unwrap_u8() == 1
    }
}

impl AsyncRead for VerifiedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Drain staged writes first; `OutboxWaker` preserves any parked writer's waker.
        if let Poll::Ready(Err(e)) = self.poll_drain_read(cx) {
            return Poll::Ready(Err(e));
        }
        let Self {
            inner,
            asm,
            rec_serve,
            outbox,
            outbox_waker,
            hmac_verify,
            hmac_ignore,
            ..
        } = self.as_mut().get_mut();
        let mut useless = 0usize;
        loop {
            if asm.serve(rec_serve, buf) {
                return Poll::Ready(Ok(()));
            }
            let mut gate_reject_with_alert: Option<String> = None;
            let fill = asm.poll_fill(
                &mut **inner,
                cx,
                None,
                true,
                &mut |hdr| match hdr[0] {
                    RECORD_ALERT => Err(io_err("shadow-tls: remote alert")),
                    RECORD_APPDATA => {
                        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        if hdr[1..3] != RECORD_VER || len < HMAC_LEN {
                            gate_reject_with_alert =
                                Some("shadow-tls: application data verification failed".into());
                            Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "shadow-tls: invalid record header",
                            ))
                        } else {
                            Ok(())
                        }
                    }
                    other => {
                        gate_reject_with_alert =
                            Some(format!("shadow-tls: unexpected TLS record type {other}"));
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadow-tls: unexpected record type",
                        ))
                    }
                },
                "shadow-tls",
            );
            match fill {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    if let Some(msg) = gate_reject_with_alert {
                        return Self::reject(&mut **inner, outbox, outbox_waker, cx, msg);
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(Some(()))) => {}
            }
            // Absorb leftover swizzled cover records (e.g. session tickets) until first mismatch.
            if let Some(ignore) = hmac_ignore.as_mut() {
                if Self::verify_record(&asm.rec, ignore, false) {
                    useless += 1;
                    if useless >= MAX_USELESS_RECORDS {
                        return Self::reject(
                            &mut **inner,
                            outbox,
                            outbox_waker,
                            cx,
                            "shadow-tls: too many consecutive skipped records",
                        );
                    }
                    continue;
                }
                *hmac_ignore = None;
            }
            if !Self::verify_record(&asm.rec, hmac_verify, true) {
                return Self::reject(
                    &mut **inner,
                    outbox,
                    outbox_waker,
                    cx,
                    "shadow-tls: application data verification failed",
                );
            }
            if asm.rec.len() <= HMAC_HDR {
                useless += 1;
                if useless >= MAX_USELESS_RECORDS {
                    return Self::reject(
                        &mut **inner,
                        outbox,
                        outbox_waker,
                        cx,
                        "shadow-tls: too many consecutive empty records",
                    );
                }
                continue;
            }
            *rec_serve = HMAC_HDR;
        }
    }
}

impl AsyncWrite for VerifiedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Backpressure: drain staged writes before accepting more.
        match self.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        for chunk in buf.chunks(MAX_CHUNK) {
            self.hmac_add.update(chunk);
            let tag = hmac_sum::<HMAC_LEN>(&self.hmac_add);
            self.hmac_add.update(&tag);
            self.outbox
                .extend([RECORD_APPDATA, RECORD_VER[0], RECORD_VER[1]]);
            self.outbox
                .extend(((chunk.len() + HMAC_LEN) as u16).to_be_bytes());
            self.outbox.extend(&tag);
            self.outbox.extend(chunk);
        }
        match self.poll_drain_write(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PASSWORD: &[u8] = b"test-psk";

    fn synthetic_ch(sid: &[u8; 32]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(1u8);
        body.extend([0u8; 3]);
        body.extend([3, 3]);
        body.extend([7u8; 32]);
        body.push(32u8);
        body.extend(sid);
        body.extend([0, 1, 0xff]);
        let mut rec = Vec::new();
        rec.extend([RECORD_HANDSHAKE, 3, 3]);
        rec.extend((body.len() as u16).to_be_bytes());
        rec.extend(body);
        rec
    }

    fn server_tag(record: &[u8], password: &[u8]) -> [u8; 4] {
        let sid_start = CH_SID_LEN_INDEX + 1;
        let sid_end = sid_start + SESSION_ID_LEN;
        let mut chain = sha1_hmac(password);
        chain.update(&record[RECORD_HDR..sid_start + SESSION_ID_LEN - HMAC_LEN]);
        chain.update(&[0u8; HMAC_LEN]);
        chain.update(&record[sid_end..]);
        hmac_sum::<HMAC_LEN>(&chain)
    }

    #[test]
    fn hmac_sha1_matches_rfc2202() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        for (key, data, want) in [
            (
                &[0x0bu8; 20][..],
                &b"Hi There"[..],
                "b617318655057264e28bc0b6fb378c8ef146be00",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            ),
            (
                &[0xaau8; 80][..],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "aa4ae5e15272d00e95705637ce8a3b55ed402112",
            ),
        ] {
            let mut chain = sha1_hmac(key);
            let (head, tail) = data.split_at(data.len() / 2);
            chain.update(head);
            let _ = hmac_sum::<HMAC_LEN>(&chain);
            chain.update(tail);
            assert_eq!(hex(&hmac_sum::<20>(&chain)), want);
        }
    }

    #[test]
    fn patch_client_hello_rewrites_sid() {
        let mut rec = synthetic_ch(&[0u8; 32]);
        let (orig, patched) = patch_client_hello(&mut rec, PASSWORD, None).unwrap();
        assert_eq!(orig, [0u8; 32], "returns the sid BoringSSL generated");
        let sid_start = CH_SID_LEN_INDEX + 1;
        assert_eq!(&rec[sid_start..sid_start + 32], &patched[..]);
        let tag = server_tag(&rec, PASSWORD);
        assert_eq!(
            &rec[sid_start + 28..sid_start + 32],
            &tag[..],
            "last 4 sid bytes must be the server-verifiable tag"
        );
        assert_ne!(&rec[sid_start..sid_start + 28], &[0u8; 28][..]);
    }

    #[test]
    fn patch_client_hello_rejects_non_ch() {
        let mut rec = synthetic_ch(&[0u8; 32]);
        rec[RECORD_HDR] = 2;
        assert!(patch_client_hello(&mut rec, PASSWORD, None).is_err());
        let mut rec = synthetic_ch(&[0u8; 32]);
        rec[0] = RECORD_APPDATA;
        assert!(patch_client_hello(&mut rec, PASSWORD, None).is_err());
        let mut rec = synthetic_ch(&[0u8; 32]);
        rec[CH_SID_LEN_INDEX] = 0;
        let err = patch_client_hello(&mut rec, PASSWORD, None).unwrap_err();
        assert!(err.to_string().contains("session id"), "{err}");
    }

    async fn read_exact_duplex(peer: &mut tokio::io::DuplexStream, out: &mut [u8]) {
        peer.read_exact(out).await.expect("peer read");
    }

    fn framed(
        inner: Box<dyn Stream>,
        first_sum: Option<[u8; V2_SUM_LEN]>,
        inbox: VecDeque<u8>,
    ) -> FramedStream {
        FramedStream::new(inner, first_sum, inbox)
    }

    #[tokio::test]
    async fn v2_write_frames_first_sum_prefix() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut s = framed(Box::new(inner), Some([0xAA; 8]), VecDeque::new());
        s.write_all(b"hello").await.unwrap();
        let mut wire = [0u8; 5 + 8 + 5];
        read_exact_duplex(&mut peer, &mut wire).await;
        assert_eq!(&wire[..3], &[23, 3, 3]);
        assert_eq!(u16::from_be_bytes([wire[3], wire[4]]), 8 + 5);
        assert_eq!(&wire[5..13], &[0xAA; 8]);
        assert_eq!(&wire[13..], b"hello");
        s.write_all(b"!!").await.unwrap();
        let mut wire2 = [0u8; 5 + 2];
        read_exact_duplex(&mut peer, &mut wire2).await;
        assert_eq!(u16::from_be_bytes([wire2[3], wire2[4]]), 2);
        assert_eq!(&wire2[5..], b"!!");
    }

    #[tokio::test]
    async fn v2_write_chunks_large_payload() {
        let (inner, mut peer) = tokio::io::duplex(1 << 20);
        let mut s = framed(Box::new(inner), Some([1; 8]), VecDeque::new());
        let payload = vec![7u8; 70_000];
        s.write_all(&payload).await.unwrap();
        let mut hdr = [0u8; 5];
        read_exact_duplex(&mut peer, &mut hdr).await;
        assert_eq!(
            u16::from_be_bytes([hdr[3], hdr[4]]) as usize,
            MAX_CHUNK,
            "first record carries 8-byte sum + (MAX_CHUNK - 8) payload"
        );
        let mut first_body = vec![0u8; MAX_CHUNK];
        read_exact_duplex(&mut peer, &mut first_body).await;
        assert_eq!(&first_body[..V2_SUM_LEN], &[1; 8]);
        let mut received = first_body[V2_SUM_LEN..].to_vec();
        while received.len() < payload.len() {
            read_exact_duplex(&mut peer, &mut hdr).await;
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            assert!(len <= MAX_CHUNK, "chunk exceeds MAX_CHUNK: {len}");
            let mut body = vec![0u8; len];
            read_exact_duplex(&mut peer, &mut body).await;
            received.extend_from_slice(&body);
        }
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn v2_subsequent_writes_chunk_at_max() {
        let (inner, mut peer) = tokio::io::duplex(1 << 20);
        let mut s = framed(Box::new(inner), Some([1; 8]), VecDeque::new());
        s.write_all(b"hello").await.unwrap();
        s.write_all(&vec![0xABu8; MAX_CHUNK + 1]).await.unwrap();
        let mut first = vec![0u8; 5 + 8 + 5];
        read_exact_duplex(&mut peer, &mut first).await;
        let mut hdr = [0u8; 5];
        read_exact_duplex(&mut peer, &mut hdr).await;
        assert_eq!(u16::from_be_bytes([hdr[3], hdr[4]]), MAX_CHUNK as u16);
        let mut rest = vec![0u8; MAX_CHUNK + 5];
        read_exact_duplex(&mut peer, &mut rest[..MAX_CHUNK]).await;
        read_exact_duplex(&mut peer, &mut hdr).await;
        assert_eq!(u16::from_be_bytes([hdr[3], hdr[4]]), 1);
        read_exact_duplex(&mut peer, &mut rest[..1]).await;
        assert_eq!(rest[0], 0xAB);
    }

    #[tokio::test]
    async fn v2_read_parses_records() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut wire = vec![23u8, 3, 3, 0, 6];
        wire.extend(b"abc");
        peer.write_all(&wire).await.unwrap();
        peer.write_all(b"def").await.unwrap();
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut out = [0u8; 3];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"abc");
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"def");
        peer.write_all(&[23, 3, 3, 0, 2, b'z', b'z']).await.unwrap();
        let mut out2 = [0u8; 4];
        let n = s.read(&mut out2).await.unwrap();
        assert_eq!(&out2[..n], b"zz");
    }

    #[tokio::test]
    async fn v2_read_consumes_inbox_first() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let inbox = VecDeque::from(vec![23u8, 3, 3, 0, 4, b'o', b'k']);
        peer.write_all(b"!!").await.unwrap();
        let mut s = framed(Box::new(inner), None, inbox);
        let mut out = [0u8; 8];
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"ok!!");
    }

    #[tokio::test]
    async fn v2_clean_eof_at_boundary() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        peer.write_all(&[23, 3, 3, 0, 2, b'b', b'y']).await.unwrap();
        drop(peer);
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut out = [0u8; 4];
        assert_eq!(s.read(&mut out).await.unwrap(), 2);
        assert_eq!(s.read(&mut out).await.unwrap(), 0, "boundary EOF");
    }

    #[tokio::test]
    async fn v2_eof_mid_record_errors() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        peer.write_all(&[23, 3, 3, 0, 9, b'x']).await.unwrap();
        drop(peer);
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut out = [0u8; 16];
        let err = s.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn v2_wrong_record_type_errors() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        peer.write_all(&[21, 3, 3, 0, 2, 1, 0]).await.unwrap();
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut out = [0u8; 8];
        assert!(s.read(&mut out).await.is_err());
    }

    fn mk_v3_parts(inner: Box<dyn Stream>) -> (V3Parts, [u8; 32]) {
        let server_random = [0x55u8; 32];
        let mut hmac_add = sha1_hmac(PASSWORD);
        hmac_add.update(&server_random);
        hmac_add.update(b"C");
        let mut hmac_verify = sha1_hmac(PASSWORD);
        hmac_verify.update(&server_random);
        hmac_verify.update(b"S");
        (
            V3Parts {
                inner,
                outbox: VecDeque::new(),
                hmac_add,
                hmac_verify,
                hmac_ignore: None,
            },
            server_random,
        )
    }

    fn server_record(chain: &mut HmacSha1, payload: &[u8]) -> Vec<u8> {
        chain.update(payload);
        let tag = hmac_sum::<HMAC_LEN>(chain);
        chain.update(&tag);
        let mut rec = vec![23u8, 3, 3];
        rec.extend(((payload.len() + 4) as u16).to_be_bytes());
        rec.extend(&tag);
        rec.extend(payload);
        rec
    }

    #[tokio::test]
    async fn v3_write_and_read_roundtrip() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let (state, server_random) = mk_v3_parts(Box::new(inner));
        let mut srv_s = sha1_hmac(PASSWORD);
        srv_s.update(&server_random);
        srv_s.update(b"S");
        let mut srv_c = sha1_hmac(PASSWORD);
        srv_c.update(&server_random);
        srv_c.update(b"C");

        let mut s = VerifiedStream::new(state);
        s.write_all(b"ping").await.unwrap();
        let mut wire = [0u8; 5 + 4 + 4];
        read_exact_duplex(&mut peer, &mut wire).await;
        assert_eq!(&wire[..3], &[23, 3, 3]);
        assert_eq!(u16::from_be_bytes([wire[3], wire[4]]), 4 + 4);
        srv_c.update(&wire[9..]);
        let tag = hmac_sum::<4>(&srv_c);
        srv_c.update(&tag);
        assert_eq!(&wire[5..9], &tag[..]);
        assert_eq!(&wire[9..], b"ping");

        let rec = server_record(&mut srv_s, b"pong");
        peer.write_all(&rec).await.unwrap();
        let mut out = [0u8; 8];
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"pong");
    }

    #[tokio::test]
    async fn v3_tampered_record_errors_and_alerts() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let (state, server_random) = mk_v3_parts(Box::new(inner));
        let mut srv_s = sha1_hmac(PASSWORD);
        srv_s.update(&server_random);
        srv_s.update(b"S");
        let mut s = VerifiedStream::new(state);

        let mut rec = server_record(&mut srv_s, b"data");
        rec[10] ^= 0xff;
        peer.write_all(&rec).await.unwrap();
        let mut out = [0u8; 8];
        let err = s.read(&mut out).await.unwrap_err();
        assert!(err.to_string().contains("verification failed"), "{err}");
        let mut alert = [0u8; 5];
        read_exact_duplex(&mut peer, &mut alert).await;
        assert_eq!(alert[0], RECORD_ALERT);
    }

    #[tokio::test]
    async fn v3_rolling_tags_chain_across_records() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let (state, server_random) = mk_v3_parts(Box::new(inner));
        let mut srv_s = sha1_hmac(PASSWORD);
        srv_s.update(&server_random);
        srv_s.update(b"S");
        let mut srv_c = sha1_hmac(PASSWORD);
        srv_c.update(&server_random);
        srv_c.update(b"C");
        let mut s = VerifiedStream::new(state);

        let r1 = server_record(&mut srv_s, b"one");
        let r2 = server_record(&mut srv_s, b"two!");
        peer.write_all(&r1).await.unwrap();
        peer.write_all(&r2).await.unwrap();
        let mut out = [0u8; 8];
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"one");
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"two!");

        s.write_all(b"first").await.unwrap();
        s.write_all(b"next!").await.unwrap();
        for expect in [b"first".as_slice(), b"next!"] {
            let mut hdr = [0u8; 9];
            read_exact_duplex(&mut peer, &mut hdr).await;
            assert_eq!(&hdr[..3], &[23, 3, 3]);
            let plen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize - 4;
            let mut body = vec![0u8; plen];
            read_exact_duplex(&mut peer, &mut body).await;
            srv_c.update(&body);
            let tag = hmac_sum::<4>(&srv_c);
            srv_c.update(&tag);
            assert_eq!(&hdr[5..9], &tag[..], "client tag must chain");
            assert_eq!(&body[..], expect);
        }
    }

    #[tokio::test]
    async fn v3_outbox_tail_drains_ahead_of_first_record() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let (mut state, server_random) = mk_v3_parts(Box::new(inner));
        state.outbox.extend([20, 3, 3, 0, 1, 1]);
        let mut srv_c = sha1_hmac(PASSWORD);
        srv_c.update(&server_random);
        srv_c.update(b"C");
        let mut s = VerifiedStream::new(state);

        s.write_all(b"ping").await.unwrap();
        let mut tail = [0u8; 6];
        read_exact_duplex(&mut peer, &mut tail).await;
        assert_eq!(tail, [20, 3, 3, 0, 1, 1], "flight tail drains first");
        let mut hdr = [0u8; 9];
        read_exact_duplex(&mut peer, &mut hdr).await;
        assert_eq!(&hdr[..3], &[23, 3, 3]);
        let plen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize - 4;
        let mut body = vec![0u8; plen];
        read_exact_duplex(&mut peer, &mut body).await;
        srv_c.update(&body);
        let tag = hmac_sum::<4>(&srv_c);
        assert_eq!(&hdr[5..9], &tag[..]);
        assert_eq!(&body[..], b"ping");
    }

    #[tokio::test]
    async fn v3_ignore_chain_absorbs_cover_ticket() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let (mut state, server_random) = mk_v3_parts(Box::new(inner));
        let mut ignore = sha1_hmac(PASSWORD);
        ignore.update(&server_random);
        let mut wire_chain = sha1_hmac(PASSWORD);
        wire_chain.update(&server_random);
        let ticket = server_record(&mut wire_chain, b"ticket-bytes");
        state.hmac_ignore = Some(ignore);
        let mut s = VerifiedStream::new(state);

        let mut srv_s = sha1_hmac(PASSWORD);
        srv_s.update(&server_random);
        srv_s.update(b"S");
        let data = server_record(&mut srv_s, b"real");
        peer.write_all(&ticket).await.unwrap();
        peer.write_all(&data).await.unwrap();
        let mut out = [0u8; 8];
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"real", "cover ticket must be skipped");
    }

    #[tokio::test]
    async fn shim_v2_hashes_inbound_bytes() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut shim = HandshakeShim::new(Box::new(inner), 2, PASSWORD);
        peer.write_all(b"handshake-bytes").await.unwrap();
        let mut buf = [0u8; 64];
        let n = shim.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"handshake-bytes");
        let parts = shim.into_v2_parts().map_err(|e| e.to_string()).unwrap();
        let mut expect = sha1_hmac(PASSWORD);
        expect.update(b"handshake-bytes");
        assert_eq!(&parts.sum[..], &hmac_sum::<8>(&expect)[..]);
    }

    #[tokio::test]
    async fn shim_v1_pending_survives_handover() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut shim = HandshakeShim::new(Box::new(inner), 1, PASSWORD);
        peer.write_all(b"abc").await.unwrap();
        let mut buf = [0u8; 2];
        let n = shim.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ab");
        peer.write_all(b"def").await.unwrap();
        let pending = std::mem::take(&mut shim.pending);
        let mut s = PrefixStream {
            prefix: pending,
            inner: shim.into_inner().unwrap(),
        };
        let mut out = [0u8; 8];
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"c");
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"def");
    }

    fn server_hello_record(server_random: &[u8; 32], tls13: bool) -> Vec<u8> {
        let mut sh_body = vec![2u8, 0, 0, 0, 3, 3];
        sh_body.extend(server_random);
        sh_body.push(0);
        sh_body.extend([0x13, 0x01]);
        sh_body.push(0);
        if tls13 {
            sh_body.extend(6u16.to_be_bytes());
            sh_body.extend([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        } else {
            sh_body.extend(0u16.to_be_bytes());
        }
        let mut sh = vec![22u8, 3, 3];
        sh.extend((sh_body.len() as u16).to_be_bytes());
        sh.extend(&sh_body);
        sh
    }

    #[tokio::test]
    async fn shim_v3_deswizzles_cover_appdata() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut shim = HandshakeShim::new(Box::new(inner), 3, PASSWORD);
        let server_random = [9u8; 32];
        let sh = server_hello_record(&server_random, true);
        let mut wire_chain = sha1_hmac(PASSWORD);
        wire_chain.update(&server_random);
        let payload = b"cover-tls-bytes".to_vec();
        let mut xored = payload.clone();
        xor_in_place(&mut xored, &kdf(PASSWORD, &server_random));
        wire_chain.update(&xored);
        let tag = hmac_sum::<4>(&wire_chain);
        let mut app = vec![23u8, 3, 3];
        app.extend(((xored.len() + 4) as u16).to_be_bytes());
        app.extend(&tag);
        app.extend(&xored);
        peer.write_all(&sh).await.unwrap();
        peer.write_all(&app).await.unwrap();

        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        while got.len() < sh.len() + RECORD_HDR + payload.len() {
            let n = shim.read(&mut buf).await.unwrap();
            got.extend(&buf[..n]);
        }
        let tail = &got[sh.len()..];
        assert_eq!(&tail[..3], &[23, 3, 3]);
        assert_eq!(
            u16::from_be_bytes([tail[3], tail[4]]) as usize,
            payload.len()
        );
        assert_eq!(&tail[5..], &payload[..]);
        let v3 = shim.into_v3_parts().map_err(|e| e.to_string()).unwrap();
        assert!(v3.hmac_ignore.is_some());
    }

    #[test]
    fn server_hello_tls13_detection() {
        let sh13 = server_hello_record(&[1u8; 32], true);
        assert!(is_server_hello_tls13(&sh13), "supported_versions=0304");
        let sh12 = server_hello_record(&[1u8; 32], false);
        assert!(!is_server_hello_tls13(&sh12), "no supported_versions ext");
        assert!(!is_server_hello_tls13(&[22, 3, 3, 0, 0]), "empty record");
    }

    #[tokio::test]
    async fn shim_v3_restores_server_hello_echo() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut shim = HandshakeShim::new(Box::new(inner), 3, PASSWORD);

        let orig_sid = [0xABu8; 32];
        shim.write_all(&synthetic_ch(&orig_sid)).await.unwrap();
        shim.flush().await.unwrap();
        let mut wire_ch = vec![0u8; 5];
        peer.read_exact(&mut wire_ch).await.unwrap();
        let rec_len = u16::from_be_bytes([wire_ch[3], wire_ch[4]]) as usize;
        wire_ch.resize(RECORD_HDR + rec_len, 0);
        peer.read_exact(&mut wire_ch[RECORD_HDR..]).await.unwrap();
        let sid_start = CH_SID_LEN_INDEX + 1;
        let wire_sid: [u8; 32] = wire_ch[sid_start..sid_start + 32].try_into().unwrap();
        assert_ne!(wire_sid, orig_sid, "wire sid must be the patched one");
        assert_eq!(
            &wire_ch[sid_start + 28..sid_start + 32],
            &server_tag(&wire_ch, PASSWORD)[..],
            "wire sid still carries a valid tag"
        );

        let server_random = [7u8; 32];
        let mut sh_body = vec![2u8, 0, 0, 0, 3, 3];
        sh_body.extend(server_random);
        sh_body.push(32);
        sh_body.extend(wire_sid);
        sh_body.extend([0x13, 0x01]);
        sh_body.push(0);
        sh_body.extend(6u16.to_be_bytes());
        sh_body.extend([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let mut sh = vec![22u8, 3, 3];
        sh.extend((sh_body.len() as u16).to_be_bytes());
        sh.extend(&sh_body);
        peer.write_all(&sh).await.unwrap();

        let mut buf = vec![0u8; 4096];
        let n = shim.read(&mut buf).await.unwrap();
        assert_eq!(n, sh.len());
        let seen_echo = &buf[sid_start..sid_start + 32];
        assert_eq!(
            seen_echo, &orig_sid,
            "session_id_echo must be restored to BoringSSL's own sid"
        );
    }

    #[tokio::test]
    async fn shim_v3_bad_tag_mid_handshake_errors() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut shim = HandshakeShim::new(Box::new(inner), 3, PASSWORD);
        let sh = server_hello_record(&[9u8; 32], true);
        peer.write_all(&sh).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = shim.read(&mut buf).await.unwrap();
        assert_eq!(n, sh.len());
        peer.write_all(&[23, 3, 3, 0, 9, 1, 2, 3, 4, 9, 8, 7, 6, 5])
            .await
            .unwrap();
        let err = shim.read(&mut buf).await.unwrap_err();
        assert!(err.to_string().contains("hmac mismatch"), "{err}");
    }

    #[tokio::test]
    async fn shim_v3_unauthorized_after_handshake_errs() {
        let (inner, _peer) = tokio::io::duplex(4096);
        let shim = HandshakeShim::new(Box::new(inner), 3, PASSWORD);
        let Err(err) = shim.into_v3_parts() else {
            panic!("unauthorized v3 must not hand over")
        };
        assert!(matches!(err, TransportError::Tls(_)), "{err:?}");
        assert!(err.to_string().contains("hijacked"), "{err}");
    }

    #[tokio::test]
    async fn shim_v3_tls12_bad_tag_revokes_authorization() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut shim = HandshakeShim::new(Box::new(inner), 3, PASSWORD);
        let sh = server_hello_record(&[9u8; 32], false);
        peer.write_all(&sh).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = shim.read(&mut buf).await.unwrap();
        assert_eq!(n, sh.len());
        assert!(
            shim.v3_state().authorized,
            "1.2 SH authorizes at sight (upstream parity)"
        );
        peer.write_all(&[23, 3, 3, 0, 9, 1, 2, 3, 4, 9, 8, 7, 6, 5])
            .await
            .unwrap();
        let err = shim.read(&mut buf).await.unwrap_err();
        assert!(err.to_string().contains("hmac mismatch"), "{err}");
        assert!(
            !shim.v3_state().authorized,
            "bad-tag record must revoke the SH-granted authorization"
        );
        assert!(
            shim.into_v3_parts().is_err(),
            "a de-authorized shim must not hand over"
        );
    }

    #[test]
    fn hrr_random_magic_is_sha256() {
        let mut h = Sha256::new();
        h.update(b"HelloRetryRequest");
        let expect: [u8; 32] = h.finalize().into();
        assert_eq!(HRR_RANDOM_MAGIC, expect);
    }

    #[tokio::test]
    async fn shim_v3_hrr_passthrough_then_real_sh_seeds() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut shim = HandshakeShim::new(Box::new(inner), 3, PASSWORD);

        let orig_sid = [0xABu8; 32];
        shim.write_all(&synthetic_ch(&orig_sid)).await.unwrap();
        shim.flush().await.unwrap();
        let mut wire_ch = vec![0u8; 5];
        peer.read_exact(&mut wire_ch).await.unwrap();
        let rec_len = u16::from_be_bytes([wire_ch[3], wire_ch[4]]) as usize;
        wire_ch.resize(RECORD_HDR + rec_len, 0);
        peer.read_exact(&mut wire_ch[RECORD_HDR..]).await.unwrap();
        let sid_start = CH_SID_LEN_INDEX + 1;
        let wire_sid: [u8; 32] = wire_ch[sid_start..sid_start + 32].try_into().unwrap();

        let mut hrr_body = vec![2u8, 0, 0, 0, 3, 3];
        hrr_body.extend(HRR_RANDOM_MAGIC);
        hrr_body.push(32);
        hrr_body.extend(wire_sid);
        hrr_body.extend([0x13, 0x01]);
        hrr_body.push(0);
        hrr_body.extend(6u16.to_be_bytes());
        hrr_body.extend([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let mut hrr = vec![22u8, 3, 3];
        hrr.extend((hrr_body.len() as u16).to_be_bytes());
        hrr.extend(&hrr_body);
        peer.write_all(&hrr).await.unwrap();

        let mut buf = vec![0u8; 4096];
        let n = shim.read(&mut buf).await.unwrap();
        assert_eq!(n, hrr.len(), "HRR passes through whole");
        assert_eq!(
            &buf[sid_start..sid_start + 32],
            &orig_sid,
            "HRR session_id_echo is restored too"
        );
        let state = shim.v3_state();
        assert!(
            !state.authorized && !state.is_tls13,
            "HRR neither seeds nor authorizes"
        );

        shim.write_all(&synthetic_ch(&orig_sid)).await.unwrap();
        shim.flush().await.unwrap();
        let mut wire_ch2 = vec![0u8; RECORD_HDR];
        peer.read_exact(&mut wire_ch2).await.unwrap();
        let ch2_len = u16::from_be_bytes([wire_ch2[3], wire_ch2[4]]) as usize;
        wire_ch2.resize(RECORD_HDR + ch2_len, 0);
        peer.read_exact(&mut wire_ch2[RECORD_HDR..]).await.unwrap();
        let wire_sid2: [u8; 32] = wire_ch2[sid_start..sid_start + 32].try_into().unwrap();
        assert_eq!(
            wire_sid2, wire_sid,
            "CH2 must reuse CH1's patched sid per RFC 8446 §4.1.2"
        );

        let server_random = [7u8; 32];
        let mut sh_body = vec![2u8, 0, 0, 0, 3, 3];
        sh_body.extend(server_random);
        sh_body.push(32);
        sh_body.extend(wire_sid2);
        sh_body.extend([0x13, 0x01]);
        sh_body.push(0);
        sh_body.extend(6u16.to_be_bytes());
        sh_body.extend([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let mut sh = vec![22u8, 3, 3];
        sh.extend((sh_body.len() as u16).to_be_bytes());
        sh.extend(&sh_body);
        peer.write_all(&sh).await.unwrap();

        let n = shim.read(&mut buf).await.unwrap();
        assert_eq!(n, sh.len());
        let state = shim.v3_state();
        assert!(
            !state.authorized && state.is_tls13,
            "real SH after HRR seeds: is_tls13 set, still unauthorized"
        );
    }

    #[tokio::test]
    async fn shim_v3_zero_length_record_passthrough() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut shim = HandshakeShim::new(Box::new(inner), 3, PASSWORD);
        peer.write_all(&[23, 3, 3, 0, 0]).await.unwrap();
        let sh = server_hello_record(&[9u8; 32], true);
        peer.write_all(&sh).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = shim.read(&mut buf).await.unwrap();
        assert_eq!(n, 5, "empty appdata passes through for BoringSSL");
        let n = shim.read(&mut buf).await.unwrap();
        assert_eq!(n, sh.len());
    }

    #[tokio::test]
    async fn v2_zero_length_appdata_skipped() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        peer.write_all(&[23, 3, 3, 0, 0]).await.unwrap();
        peer.write_all(&[23, 3, 3, 0, 2, b'o', b'k']).await.unwrap();
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut out = [0u8; 4];
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"ok", "empty appdata yields no payload");
    }

    #[tokio::test]
    async fn v2_zero_length_non_appdata_errors() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        peer.write_all(&[21, 3, 3, 0, 0]).await.unwrap();
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut out = [0u8; 4];
        assert!(s.read(&mut out).await.is_err());
    }

    #[tokio::test]
    async fn v3_zero_length_record_rejected() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let (state, _sr) = mk_v3_parts(Box::new(inner));
        peer.write_all(&[23, 3, 3, 0, 0]).await.unwrap();
        let mut s = VerifiedStream::new(state);
        let mut out = [0u8; 4];
        assert!(s.read(&mut out).await.is_err());
    }

    struct GatedStream {
        written: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        open: std::sync::Arc<std::sync::atomic::AtomicBool>,
        read: VecDeque<u8>,
    }

    impl AsyncRead for GatedStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.read.is_empty() {
                return Poll::Pending;
            }
            let n = self.read.len().min(buf.remaining());
            let chunk: Vec<u8> = self.read.drain(..n).collect();
            buf.put_slice(&chunk);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for GatedStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.open.load(std::sync::atomic::Ordering::Relaxed) {
                return Poll::Pending;
            }
            self.written.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.open.load(std::sync::atomic::Ordering::Relaxed) {
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    type GatedHandle = (
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    );

    fn gated_stream(read: &[u8]) -> (GatedStream, GatedHandle) {
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Mutex};
        let open = Arc::new(AtomicBool::new(false));
        let written = Arc::new(Mutex::new(Vec::new()));
        let stream = GatedStream {
            written: Arc::clone(&written),
            open: Arc::clone(&open),
            read: VecDeque::from(read.to_vec()),
        };
        (stream, (open, written))
    }

    #[test]
    fn v2_write_backpressure() {
        let (inner, (open, written)) = gated_stream(&[]);
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            matches!(
                Pin::new(&mut s).poll_write(&mut cx, b"hi"),
                Poll::Ready(Ok(2))
            ),
            "first write stages into the outbox"
        );
        assert!(
            matches!(Pin::new(&mut s).poll_write(&mut cx, b"!!"), Poll::Pending),
            "second write pends while the outbox is stuck"
        );
        open.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, b"!!"),
            Poll::Ready(Ok(2))
        ));
        assert_eq!(
            written.lock().unwrap().as_slice(),
            &[23, 3, 3, 0, 2, b'h', b'i', 23, 3, 3, 0, 2, b'!', b'!']
        );
    }

    #[test]
    fn v2_read_unsticks_outbox() {
        let (inner, (open, written)) = gated_stream(&[23, 3, 3, 0, 1, b'x']);
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, b"hi"),
            Poll::Ready(Ok(2))
        ));
        open.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut buf = [0u8; 8];
        let mut rb = ReadBuf::new(&mut buf);
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"x");
        assert_eq!(
            written.lock().unwrap().as_slice(),
            &[23, 3, 3, 0, 2, b'h', b'i']
        );
    }

    #[tokio::test]
    async fn shim_flush_drains_then_propagates() {
        let (inner, (open, _written)) = gated_stream(&[]);
        let mut shim = HandshakeShim::new(Box::new(inner), 2, PASSWORD);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            matches!(Pin::new(&mut shim).poll_flush(&mut cx), Poll::Pending),
            "closed inner gate pends the flush"
        );
        open.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            matches!(Pin::new(&mut shim).poll_flush(&mut cx), Poll::Ready(Ok(()))),
            "opened gate flushes through"
        );
    }

    #[test]
    fn v2_zero_payload_record_never_leaks_mid_assembly_bytes() {
        let (inner, _handle) = gated_stream(&[23, 3, 3, 0, 0, 23, 3, 3, 0, 4, b'a', b'b', b'c']);
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = [0u8; 16];
        let mut rb = ReadBuf::new(&mut buf);
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut rb),
            Poll::Pending
        ));
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut rb),
            Poll::Pending
        ));
        assert_eq!(rb.filled().len(), 0);
    }

    #[test]
    fn v3_zero_payload_record_never_leaks_unverified_bytes() {
        let mut srv_s = sha1_hmac(PASSWORD);
        srv_s.update(&[0x55u8; 32]);
        srv_s.update(b"S");
        let mut wire = server_record(&mut srv_s, &[]);
        wire.extend([23, 3, 3, 0, 9, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
        let (stream, _h) = gated_stream(&wire);
        let (state, server_random) = mk_v3_parts(Box::new(stream));
        assert_eq!(server_random, [0x55u8; 32]);
        let mut s = VerifiedStream::new(state);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = [0u8; 16];
        let mut rb = ReadBuf::new(&mut buf);
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut rb),
            Poll::Pending
        ));
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut rb),
            Poll::Pending
        ));
        assert_eq!(rb.filled().len(), 0);
    }

    #[tokio::test]
    async fn v3_spliced_echo_still_detects_tls13() {
        let (inner, _peer) = tokio::io::duplex(64);
        let mut shim = HandshakeShim::new(Box::new(inner), 3, PASSWORD);
        let Mode::V3(v3) = &mut shim.mode else {
            panic!("v3 mode")
        };
        v3.orig_sid = Some([7u8; 32]);
        let sh = server_hello_record(&[9u8; 32], true);
        shim.process_record(sh).unwrap();
        let state = shim.v3_state();
        assert!(state.is_tls13, "spliced 1.3 SH must still report is_tls13");
        assert!(!state.authorized, "1.3 must not authorize on the SH alone");
    }

    #[tokio::test]
    async fn shim_v3_suppresses_outbound_alert_and_tracks_client_ccs() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut shim = HandshakeShim::new(Box::new(inner), 3, PASSWORD);
        let sh = server_hello_record(&[9u8; 32], false);
        peer.write_all(&sh).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let _ = shim.read(&mut buf).await.unwrap();
        assert!(shim.v3_state().authorized);
        assert!(!shim.v3_state().client_ccs_sent);

        let ccs = [RECORD_CCS, 3, 3, 0, 1, 1];
        shim.write_all(&ccs).await.unwrap();
        let alert = [RECORD_ALERT, 3, 3, 0, 2, 2, 20];
        shim.write_all(&alert).await.unwrap();
        shim.flush().await.unwrap();
        assert!(shim.v3_state().client_ccs_sent);

        let mut got = [0u8; 6];
        read_exact_duplex(&mut peer, &mut got).await;
        assert_eq!(got, ccs);
        let parts = shim.into_v3_parts().unwrap();
        assert!(
            parts.outbox.is_empty(),
            "suppressed alert must not linger in V3Parts::outbox"
        );
    }

    #[test]
    fn rewrite_sh_session_id_echo_preserves_coalesced_handshake_messages() {
        let mut sh_body = vec![2u8, 0, 0, 0, 3, 3];
        sh_body.extend([9u8; 32]);
        sh_body.push(0);
        sh_body.extend([0x13, 0x01, 0, 0, 0]);
        let orig_sh_hs_len = (sh_body.len() - 4) as u32;
        sh_body[1..4].copy_from_slice(&orig_sh_hs_len.to_be_bytes()[1..]);
        let coalesced_tail = [11u8, 0, 0, 6, 1, 2, 3, 4, 5, 6];
        let mut rec = vec![RECORD_HANDSHAKE, 3, 3];
        rec.extend(((sh_body.len() + coalesced_tail.len()) as u16).to_be_bytes());
        rec.extend(&sh_body);
        rec.extend(&coalesced_tail);

        rewrite_sh_session_id_echo(&mut rec, &[0xCC; 32]);
        let new_hs_len = u32::from_be_bytes([0, rec[6], rec[7], rec[8]]);
        assert_eq!(
            new_hs_len,
            orig_sh_hs_len + 32,
            "ServerHello handshake length must grow by +32 without absorbing coalesced messages"
        );
        assert_eq!(&rec[rec.len() - coalesced_tail.len()..], &coalesced_tail);
    }

    #[tokio::test]
    async fn v2_and_v3_reject_excessive_empty_records_and_bad_headers_early() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut empty_burst = Vec::new();
        for _ in 0..MAX_USELESS_RECORDS {
            empty_burst.extend([RECORD_APPDATA, 3, 3, 0, 0]);
        }
        peer.write_all(&empty_burst).await.unwrap();
        let mut s = framed(Box::new(inner), None, VecDeque::new());
        let mut out = [0u8; 8];
        assert!(s.read(&mut out).await.is_err());

        let (inner, mut peer) = tokio::io::duplex(4096);
        let (state, _) = mk_v3_parts(Box::new(inner));
        let mut v3 = VerifiedStream::new(state);
        peer.write_all(&[RECORD_HANDSHAKE, 3, 3, 0x40, 0x00])
            .await
            .unwrap();
        let err = v3.read(&mut out).await.unwrap_err();
        assert!(
            err.to_string().contains("unexpected TLS record type"),
            "{err}"
        );
    }

    #[test]
    fn v3_split_read_drain_preserves_parked_write_waker() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use std::task::{Wake, Waker};

        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct StallWrite {
            waker: Arc<std::sync::Mutex<Option<Waker>>>,
        }
        impl AsyncRead for StallWrite {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for StallWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                Poll::Pending
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let stored = Arc::new(std::sync::Mutex::new(None));
        let (state, _) = mk_v3_parts(Box::new(StallWrite {
            waker: Arc::clone(&stored),
        }));
        let mut v3 = VerifiedStream::new(state);
        let w_cnt = Arc::new(CountWake(AtomicUsize::new(0)));
        let r_cnt = Arc::new(CountWake(AtomicUsize::new(0)));
        let w_waker = Waker::from(Arc::clone(&w_cnt));
        let r_waker = Waker::from(Arc::clone(&r_cnt));
        let mut wcx = Context::from_waker(&w_waker);
        let mut rcx = Context::from_waker(&r_waker);

        assert!(matches!(
            Pin::new(&mut v3).poll_write(&mut wcx, b"hi"),
            Poll::Ready(Ok(2))
        ));
        assert!(matches!(
            Pin::new(&mut v3).poll_flush(&mut wcx),
            Poll::Pending
        ));
        let mut buf = [0u8; 8];
        let mut rb = ReadBuf::new(&mut buf);
        assert!(matches!(
            Pin::new(&mut v3).poll_read(&mut rcx, &mut rb),
            Poll::Pending
        ));
        stored.lock().unwrap().take().expect("waker").wake();
        assert_eq!(w_cnt.0.load(Ordering::SeqCst), 1);
        assert_eq!(r_cnt.0.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn v3_shim_does_not_misidentify_tls12_finished_starting_with_0x01_as_client_hello() {
        let (c, mut s) = tokio::io::duplex(256);
        let mut shim = HandshakeShim::new(Box::new(c), 3, b"pw");
        if let Mode::V3(v3) = &mut shim.mode {
            v3.server_random = Some([0x22; 32]);
            v3.authorized = true;
            v3.client_ccs_sent = true;
        }
        // Simulated encrypted TLS 1.2 Finished record (type 0x16) whose first ciphertext byte is 0x01.
        let mut rec = vec![RECORD_HANDSHAKE, 0x03, 0x03, 0x00, 0x28];
        rec.push(HANDSHAKE_CLIENT_HELLO);
        rec.extend_from_slice(&[0xAA; 39]);
        shim.write_all(&rec).await.unwrap();
        shim.flush().await.unwrap();
        let mut got = vec![0u8; rec.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, rec, "encrypted Finished must pass through unmodified");
    }
}
