//! Client-side VLESS Encryption handshake and record-layer relay.
//!
//! Port of Xray/mihomo `encryption/client.go` (`ClientInstance.Init` /
//! `.Handshake`) plus the data-phase `CommonConn` / `XorConn` framing from
//! `common.go` / `xor.go`. Only the client role is implemented; a reference
//! server port lives in `server.rs` for the loopback integration test.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{EncapsulationKey, MlKem768};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

use meow_common::{MeowError, Result};
use meow_transport::Stream;

use super::aead::{
    blake3_sum256, create_padding, decode_header, decode_length, encode_header, encode_length,
    new_ctr, parse_padding, Aead, Aes256Ctr, Padding, MLKEM768_CT_LEN, MLKEM768_EK_LEN, TAG_LEN,
    X25519_LEN,
};
use ctr::cipher::StreamCipher;

/// Maximum plaintext bytes per record (`common.go`: `if len(b) > 8192`).
const MAX_CHUNK: usize = 8192;
/// Maximum accepted encrypted record body (`decode_header`).
const MAX_RECORD_BODY: usize = 16_640;

/// A parsed long-term "NFS" public key from the `encryption` config string.
enum NfsKey {
    X25519(PublicKey),
    /// Boxed: an ML-KEM-768 encapsulation key is ~1.2 KiB (avoids a large enum).
    MlKem(Box<EncapsulationKey<MlKem768>>),
}

/// Cached 0-RTT resumption state, shared across dials on this instance.
#[derive(Default)]
pub(super) struct TicketCache {
    expire: Option<Instant>,
    pfs_key: Vec<u8>,
    ticket: Vec<u8>,
}

/// A shared VLESS Encryption client, mirroring Go's `ClientInstance`.
///
/// Held behind an `Arc` by the adapter; each dial runs [`Self::handshake`].
pub struct ClientInstance {
    nfs_keys: Vec<NfsKey>,
    nfs_keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds: u32,
    padding: Padding,
    use_aes: bool,
    cache: Arc<Mutex<TicketCache>>,
}

impl ClientInstance {
    /// `ClientInstance.Init` — parse the NFS keys and precompute relay sizes.
    pub fn init(
        nfs_keys_bytes: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds: u32,
        padding: &str,
    ) -> std::result::Result<Self, String> {
        if nfs_keys_bytes.is_empty() {
            return Err("empty nfsPKeysBytes".into());
        }
        let mut nfs_keys = Vec::with_capacity(nfs_keys_bytes.len());
        let mut hash32s = Vec::with_capacity(nfs_keys_bytes.len());
        let mut relays_length: usize = 0;
        for k in &nfs_keys_bytes {
            if k.len() == X25519_LEN {
                let arr: [u8; 32] = k.as_slice().try_into().expect("checked len 32");
                nfs_keys.push(NfsKey::X25519(PublicKey::from(arr)));
                relays_length += X25519_LEN + 32;
            } else {
                let ek = EncapsulationKey::<MlKem768>::new_from_slice(k)
                    .map_err(|_| "invalid ML-KEM-768 encapsulation key".to_string())?;
                nfs_keys.push(NfsKey::MlKem(Box::new(ek)));
                relays_length += MLKEM768_CT_LEN + 32;
            }
            hash32s.push(blake3_sum256(k));
        }
        relays_length -= 32;

        let padding = parse_padding(padding)?;

        Ok(Self {
            nfs_keys,
            nfs_keys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding,
            use_aes: has_aes_hardware(),
            cache: Arc::new(Mutex::new(TicketCache::default())),
        })
    }

    /// Configured XOR mode (0 native / 1 xorpub / 2 random).
    #[cfg(test)]
    pub fn xor_mode(&self) -> u32 {
        self.xor_mode
    }

    /// Configured 0-RTT flag (0 = 1-RTT, 1 = 0-RTT enabled).
    #[cfg(test)]
    pub fn seconds(&self) -> u32 {
        self.seconds
    }

    /// Run the encryption handshake over `stream` and return a plaintext duplex
    /// stream: everything written to it is record-framed and encrypted to the
    /// server, everything read from it is decrypted server output.
    pub async fn handshake(&self, mut stream: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        let use_aes = self.use_aes;

        // ── iv + relays: per-key encapsulation / ECDH ─────────────────────────
        let iv: [u8; 16] = random_array();
        let mut relays = vec![0u8; self.relays_length];
        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut pos = 0usize;
        let n = self.nfs_keys.len();
        for (j, key) in self.nfs_keys.iter().enumerate() {
            let index = match key {
                NfsKey::X25519(server_pub) => {
                    let sk = StaticSecret::from(random_array::<32>());
                    let my_pub = PublicKey::from(&sk).to_bytes();
                    relays[pos..pos + X25519_LEN].copy_from_slice(&my_pub);
                    nfs_key = sk.diffie_hellman(server_pub).to_bytes().to_vec();
                    X25519_LEN
                }
                NfsKey::MlKem(ek) => {
                    let (ct, shared) = ek.encapsulate();
                    relays[pos..pos + MLKEM768_CT_LEN].copy_from_slice(ct.as_slice());
                    nfs_key = shared.as_slice().to_vec();
                    MLKEM768_CT_LEN
                }
            };
            if self.xor_mode > 0 {
                new_ctr(&self.nfs_keys_bytes[j], &iv)
                    .apply_keystream(&mut relays[pos..pos + index]);
            }
            if let Some(lc) = last_ctr.as_mut() {
                lc.apply_keystream(&mut relays[pos..pos + 32]);
            }
            if j == n - 1 {
                break;
            }
            let mut lc = new_ctr(&nfs_key, &iv);
            let mut hash = self.hash32s[j + 1];
            lc.apply_keystream(&mut hash);
            relays[pos + index..pos + index + 32].copy_from_slice(&hash);
            last_ctr = Some(lc);
            pos += index + 32;
        }

        let mut nfs_aead = Aead::new(&iv, &nfs_key, use_aes);
        let iv_and_relays = 16 + self.relays_length;

        // ── 0-RTT fast path (cached, unexpired ticket) ────────────────────────
        if self.seconds > 0 {
            let cached = {
                let cache = self.cache.lock();
                match cache.expire {
                    Some(exp) if Instant::now() < exp => {
                        Some((cache.pfs_key.clone(), cache.ticket.clone()))
                    }
                    _ => None,
                }
            };
            if let Some((pfs_key, ticket)) = cached {
                let mut pre_write = Vec::with_capacity(iv_and_relays + 18 + 32);
                pre_write.extend_from_slice(&iv);
                pre_write.extend_from_slice(&relays);
                pre_write.extend_from_slice(&nfs_aead.seal(&encode_length(32)));
                let enc_ticket = nfs_aead.seal(&ticket);
                pre_write.extend_from_slice(&enc_ticket);

                let united_key = concat(&pfs_key, &nfs_key);
                let aead = Aead::new(&enc_ticket, &united_key, use_aes);
                let write_ctr = (self.xor_mode == 2).then(|| new_ctr(&united_key, &iv));

                return Ok(wrap_data_phase(
                    stream,
                    DataPhase {
                        aead,
                        peer_aead: None,
                        united_key,
                        use_aes,
                        pre_write,
                        peer_padding_len: 0,
                        write_ctr,
                        read_ctr: None,
                        xor: self.xor_mode == 2,
                        // If the server rejects this 0-RTT ticket, drop it so the
                        // next dial falls back to a fresh 1-RTT handshake.
                        reset_cache: Some(Arc::clone(&self.cache)),
                    },
                ));
            }
        }

        // ── 1-RTT full handshake ──────────────────────────────────────────────
        let pfs_key_exchange_len = 18 + MLKEM768_EK_LEN + X25519_LEN + TAG_LEN;

        let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
        let mlkem_ek_bytes = mlkem_ek.to_bytes();
        let x_sk = StaticSecret::from(random_array::<32>());
        let x_pub = PublicKey::from(&x_sk).to_bytes();
        let mut pfs_public_key = Vec::with_capacity(MLKEM768_EK_LEN + X25519_LEN);
        pfs_public_key.extend_from_slice(mlkem_ek_bytes.as_slice());
        pfs_public_key.extend_from_slice(&x_pub);

        let mut client_hello = Vec::new();
        client_hello.extend_from_slice(&iv);
        client_hello.extend_from_slice(&relays);
        client_hello.extend_from_slice(&nfs_aead.seal(&encode_length(pfs_key_exchange_len - 18)));
        client_hello.extend_from_slice(&nfs_aead.seal(&pfs_public_key));

        let (padding_length, mut padding_lens, padding_gaps) = create_padding(&self.padding);
        let pad_body = vec![0u8; padding_length - 18 - TAG_LEN];
        client_hello.extend_from_slice(&nfs_aead.seal(&encode_length(padding_length - 18)));
        client_hello.extend_from_slice(&nfs_aead.seal(&pad_body));

        // Fragmented, gap-spaced clientHello write (anti-DPI traffic shaping).
        padding_lens[0] += iv_and_relays + pfs_key_exchange_len;
        let mut rest = client_hello.as_slice();
        for (i, &l) in padding_lens.iter().enumerate() {
            if l > 0 {
                let take = l.min(rest.len());
                stream
                    .write_all(&rest[..take])
                    .await
                    .map_err(MeowError::Io)?;
                rest = &rest[take..];
            }
            if let Some(gap) = padding_gaps.get(i) {
                if !gap.is_zero() {
                    // Flush before sleeping so buffered transports (TLS/WS/H2)
                    // emit the fragment onto the wire before the pacing gap.
                    stream.flush().await.map_err(MeowError::Io)?;
                    tokio::time::sleep(*gap).await;
                }
            }
        }
        if !rest.is_empty() {
            stream.write_all(rest).await.map_err(MeowError::Io)?;
        }
        stream.flush().await.map_err(MeowError::Io)?;

        // ── Read the server's PFS key exchange ────────────────────────────────
        let mut enc_pfs_pub = vec![0u8; MLKEM768_CT_LEN + X25519_LEN + TAG_LEN];
        stream
            .read_exact(&mut enc_pfs_pub)
            .await
            .map_err(MeowError::Io)?;
        let dec = nfs_aead
            .open_max(&enc_pfs_pub)
            .map_err(|_| handshake_err("server PFS key AEAD open failed"))?;
        let mlkem_shared = mlkem_dk
            .decapsulate_slice(&dec[..MLKEM768_CT_LEN])
            .map_err(|_| handshake_err("ML-KEM-768 decapsulation failed"))?;
        let peer_x: [u8; 32] = dec[MLKEM768_CT_LEN..MLKEM768_CT_LEN + X25519_LEN]
            .try_into()
            .expect("32-byte X25519 slice");
        let x_shared = x_sk.diffie_hellman(&PublicKey::from(peer_x)).to_bytes();

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_shared.as_slice());
        pfs_key.extend_from_slice(&x_shared);
        let united_key = concat(&pfs_key, &nfs_key);

        let aead = Aead::new(&pfs_public_key, &united_key, use_aes);
        let mut peer_aead = Aead::new(&dec, &united_key, use_aes);

        // ── Ticket + padding length (for 0-RTT caching and data-phase skip) ───
        let mut enc_ticket = vec![0u8; 32];
        stream
            .read_exact(&mut enc_ticket)
            .await
            .map_err(MeowError::Io)?;
        let ticket = peer_aead
            .open(&enc_ticket)
            .map_err(|_| handshake_err("ticket AEAD open failed"))?;
        let seconds = decode_length(&ticket[..2]);
        if self.seconds > 0 && seconds > 0 {
            let mut cache = self.cache.lock();
            cache.expire = Some(Instant::now() + Duration::from_secs(seconds as u64));
            cache.pfs_key = pfs_key.clone();
            cache.ticket = ticket.clone();
        }

        let mut enc_length = vec![0u8; 18];
        stream
            .read_exact(&mut enc_length)
            .await
            .map_err(MeowError::Io)?;
        let dec_len = peer_aead
            .open(&enc_length)
            .map_err(|_| handshake_err("padding length AEAD open failed"))?;
        let peer_padding_len = decode_length(&dec_len[..2]);

        let (write_ctr, read_ctr) = if self.xor_mode == 2 {
            let ticket_iv: [u8; 16] = ticket[..16].try_into().expect("16-byte ticket");
            (
                Some(new_ctr(&united_key, &iv)),
                Some(new_ctr(&united_key, &ticket_iv)),
            )
        } else {
            (None, None)
        };

        Ok(wrap_data_phase(
            stream,
            DataPhase {
                aead,
                peer_aead: Some(peer_aead),
                united_key,
                use_aes,
                pre_write: Vec::new(),
                peer_padding_len,
                write_ctr,
                read_ctr,
                xor: self.xor_mode == 2,
                reset_cache: None,
            },
        ))
    }
}

/// State handed to the record-layer relay after a completed handshake.
///
/// Shape-agnostic: the same relay drives both the client and (test-only)
/// server data phase — only the AEADs, XOR keystreams, and pre-read/pre-write
/// framing differ.
pub(super) struct DataPhase {
    /// Write-direction AEAD.
    pub(super) aead: Aead,
    /// Read-direction AEAD; `None` for 0-RTT (derived from the server random).
    pub(super) peer_aead: Option<Aead>,
    pub(super) united_key: Vec<u8>,
    pub(super) use_aes: bool,
    /// Bytes prepended to the first outbound record (0-RTT clientHello).
    pub(super) pre_write: Vec<u8>,
    /// 1-RTT server padding body to read + decrypt + discard before records.
    pub(super) peer_padding_len: usize,
    /// Write-direction record-header XOR keystream (mode `random`).
    pub(super) write_ctr: Option<Aes256Ctr>,
    /// Read-direction record-header XOR keystream; `None`+`xor` ⇒ derive from
    /// the server random (0-RTT).
    pub(super) read_ctr: Option<Aes256Ctr>,
    pub(super) xor: bool,
    /// 0-RTT only: shared ticket cache to clear if the server rejects the
    /// replayed ticket (the first record fails to decode).
    pub(super) reset_cache: Option<Arc<Mutex<TicketCache>>>,
}

/// Wrap `stream` in the poll-based AEAD record layer — zero spawned tasks,
/// zero duplex copy, full TCP half-close support, and direct error propagation.
pub(super) fn wrap_data_phase(stream: Box<dyn Stream>, dp: DataPhase) -> Box<dyn Stream> {
    Box::new(EncryptedStream::new(stream, dp))
}

enum ReadPhase {
    /// 0-RTT: reading the 16-byte server random that seeds the read AEAD.
    ServerRandom { buf: [u8; 16], pos: usize },
    /// 1-RTT: reading and authenticating the server's handshake padding body.
    ServerPadding { buf: Vec<u8>, pos: usize },
    /// Reading the 5-byte (optionally XOR-masked) fake-TLS record header.
    Header { buf: [u8; 5], pos: usize },
    /// Reading the `len`-byte ciphertext + tag body into `read_buf`.
    Body {
        header: [u8; 5],
        len: usize,
        pos: usize,
    },
    /// Delivering decrypted plaintext from `read_buf[pos..]` to the caller.
    Deliver { pos: usize },
    /// Clean EOF at a record boundary (half-close; write direction stays open).
    Eof,
    /// Fatal read error latched.
    Failed,
}

pub(in crate::vless) struct EncryptedStream {
    inner: Box<dyn Stream>,
    // Vision switches the two directions independently. The stream beneath
    // VLESS Encryption still owns its transport framing (e.g. XHTTP + TLS).
    #[cfg(feature = "vless-vision")]
    vision_direct_read: bool,
    #[cfg(feature = "vless-vision")]
    vision_direct_write: bool,
    read_phase: ReadPhase,
    peer_aead: Option<Aead>,
    read_ctr: Option<Aes256Ctr>,
    xor: bool,
    read_buf: Vec<u8>,
    first_record_ok: bool,
    reset_cache: Option<Arc<Mutex<TicketCache>>>,

    aead: Aead,
    write_ctr: Option<Aes256Ctr>,
    pre_write: Vec<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_needs_flush: bool,
    write_failed: bool,
    pending_write_err: Option<io::Error>,

    united_key: Vec<u8>,
    use_aes: bool,
}

impl EncryptedStream {
    fn new(inner: Box<dyn Stream>, dp: DataPhase) -> Self {
        let read_phase = if dp.peer_aead.is_none() {
            ReadPhase::ServerRandom {
                buf: [0u8; 16],
                pos: 0,
            }
        } else if dp.peer_padding_len > 0 {
            ReadPhase::ServerPadding {
                buf: vec![0u8; dp.peer_padding_len],
                pos: 0,
            }
        } else {
            ReadPhase::Header {
                buf: [0u8; 5],
                pos: 0,
            }
        };
        let write_cap = dp.pre_write.len() + 5 + MAX_CHUNK + TAG_LEN;
        Self {
            inner,
            #[cfg(feature = "vless-vision")]
            vision_direct_read: false,
            #[cfg(feature = "vless-vision")]
            vision_direct_write: false,
            read_phase,
            peer_aead: dp.peer_aead,
            read_ctr: dp.read_ctr,
            xor: dp.xor,
            read_buf: Vec::with_capacity(MAX_RECORD_BODY),
            first_record_ok: false,
            reset_cache: dp.reset_cache,
            aead: dp.aead,
            write_ctr: dp.write_ctr,
            pre_write: dp.pre_write,
            write_buf: Vec::with_capacity(write_cap),
            write_pos: 0,
            write_needs_flush: false,
            write_failed: false,
            pending_write_err: None,
            united_key: dp.united_key,
            use_aes: dp.use_aes,
        }
    }

    /// Xray's UnwrapRawConn stops one layer below VLESS Encryption. In
    /// `random` mode that layer is an additional, stateful XorConn, which
    /// this record codec cannot hand off separately.
    #[cfg(feature = "vless-vision")]
    pub(in crate::vless) fn supports_vision_direct(&self) -> bool {
        !self.xor
    }

    /// Expose the test peer's transport after its final encrypted frame.
    #[cfg(all(test, feature = "vless-vision"))]
    pub(in crate::vless) fn into_test_transport(self) -> Box<dyn Stream> {
        self.inner
    }

    #[cfg(feature = "vless-vision")]
    pub(in crate::vless) fn enable_vision_direct_read(&mut self) -> bool {
        // The DIRECT frame must come from authenticated input. Never change
        // framing in a partial record, on an error, or during the handshake.
        if !self.supports_vision_direct()
            || !self.first_record_ok
            || !matches!(
                self.read_phase,
                ReadPhase::Header { pos: 0, .. } | ReadPhase::Deliver { .. }
            )
        {
            return false;
        }
        self.vision_direct_read = true;
        true
    }

    #[cfg(feature = "vless-vision")]
    pub(in crate::vless) fn enable_vision_direct_write(&mut self) -> bool {
        // VisionConn flushes its last padded frame before the transition.
        if !self.supports_vision_direct()
            || !self.first_record_ok
            || !self.pre_write.is_empty()
            || !self.write_buf.is_empty()
            || self.write_needs_flush
            || self.write_failed
            || self.pending_write_err.is_some()
        {
            return false;
        }
        self.vision_direct_write = true;
        true
    }

    /// Any read failure or premature EOF before the first authenticated record
    /// on a 0-RTT connection drops the cached ticket so the next dial falls
    /// back to a fresh 1-RTT handshake instead of replaying a rejected ticket
    /// until its TTL expires.
    fn invalidate_ticket_if_unconfirmed(&self) {
        if !self.first_record_ok {
            if let Some(cache) = &self.reset_cache {
                cache.lock().expire = None;
            }
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match ready!(
                Pin::new(&mut *self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            ) {
                Ok(0) => {
                    self.write_buf.clear();
                    self.write_pos = 0;
                    self.write_needs_flush = false;
                    self.write_failed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless encryption: zero write draining sealed record",
                    )));
                }
                Ok(n) => self.write_pos += n,
                Err(e) => {
                    self.write_buf.clear();
                    self.write_pos = 0;
                    self.write_needs_flush = false;
                    self.write_failed = true;
                    return Poll::Ready(Err(e));
                }
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_flush_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        if self.write_needs_flush {
            match Pin::new(&mut *self.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => self.write_needs_flush = false,
                Poll::Ready(Err(e)) => {
                    self.write_needs_flush = false;
                    self.write_failed = true;
                    return Poll::Ready(Err(e));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn check_write_alive(&mut self) -> io::Result<()> {
        if let Some(err) = self.pending_write_err.take() {
            return Err(err);
        }
        if self.write_failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vless encryption: write stream failed",
            ));
        }
        Ok(())
    }
}

impl Unpin for EncryptedStream {}

impl AsyncRead for EncryptedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Drive any pending sealed write or accept-semantics transport backlog
        // (e.g., SsFastStream in a relay chain) so a caller that awaits a reply
        // after `write_all` without an explicit `flush` never strands the tail.
        if this.write_pos < this.write_buf.len() || this.write_needs_flush {
            if let Poll::Ready(Err(e)) = this.poll_flush_pending_write(cx) {
                if this.pending_write_err.is_none() {
                    this.pending_write_err = Some(e);
                }
            }
        }

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut this.read_phase {
                ReadPhase::Eof => return Poll::Ready(Ok(())),
                ReadPhase::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vless encryption: read stream failed",
                    )));
                }
                ReadPhase::Deliver { pos } => {
                    let avail = this.read_buf.len() - *pos;
                    let take = avail.min(buf.remaining());
                    buf.put_slice(&this.read_buf[*pos..*pos + take]);
                    *pos += take;
                    if *pos >= this.read_buf.len() {
                        this.read_phase = ReadPhase::Header {
                            buf: [0u8; 5],
                            pos: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadPhase::ServerRandom { buf: sr, pos } => {
                    while *pos < sr.len() {
                        let mut rb = ReadBuf::new(&mut sr[*pos..]);
                        match ready!(Pin::new(&mut *this.inner).poll_read(cx, &mut rb)) {
                            Ok(()) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    this.invalidate_ticket_if_unconfirmed();
                                    this.read_phase = ReadPhase::Failed;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "vless encryption: EOF reading 0-RTT server random",
                                    )));
                                }
                                *pos += n;
                            }
                            Err(e) => {
                                this.invalidate_ticket_if_unconfirmed();
                                this.read_phase = ReadPhase::Failed;
                                return Poll::Ready(Err(e));
                            }
                        }
                    }
                    let sr = *sr;
                    if this.xor {
                        this.read_ctr = Some(new_ctr(&this.united_key, &sr));
                    }
                    this.peer_aead = Some(Aead::new(&sr, &this.united_key, this.use_aes));
                    this.read_phase = ReadPhase::Header {
                        buf: [0u8; 5],
                        pos: 0,
                    };
                }
                ReadPhase::ServerPadding { buf: pad, pos } => {
                    while *pos < pad.len() {
                        let mut rb = ReadBuf::new(&mut pad[*pos..]);
                        match ready!(Pin::new(&mut *this.inner).poll_read(cx, &mut rb)) {
                            Ok(()) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    this.read_phase = ReadPhase::Failed;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "vless encryption: server padding read EOF",
                                    )));
                                }
                                *pos += n;
                            }
                            Err(e) => {
                                this.read_phase = ReadPhase::Failed;
                                return Poll::Ready(Err(e));
                            }
                        }
                    }
                    let peer_aead = this
                        .peer_aead
                        .as_mut()
                        .expect("1-RTT padding phase always has peer_aead");
                    if peer_aead.open(pad).is_err() {
                        tracing::warn!("vless encryption: server padding failed to authenticate");
                        this.read_phase = ReadPhase::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "vless encryption: server padding failed to authenticate",
                        )));
                    }
                    // Transition drops the temporary padding buffer.
                    this.read_phase = ReadPhase::Header {
                        buf: [0u8; 5],
                        pos: 0,
                    };
                }
                // Deliver the complete authenticated tail first. The codec
                // reads exactly one record and never reads ahead into the next.
                #[cfg(feature = "vless-vision")]
                ReadPhase::Header { pos: 0, .. } if this.vision_direct_read => {
                    return Pin::new(&mut *this.inner).poll_read(cx, buf);
                }
                ReadPhase::Header { buf: hdr, pos } => {
                    while *pos < hdr.len() {
                        let mut rb = ReadBuf::new(&mut hdr[*pos..]);
                        match ready!(Pin::new(&mut *this.inner).poll_read(cx, &mut rb)) {
                            Ok(()) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        // Clean EOF between records: half-close. If this
                                        // arrived before any 0-RTT record authenticated,
                                        // drop the cached ticket too.
                                        this.invalidate_ticket_if_unconfirmed();
                                        this.read_phase = ReadPhase::Eof;
                                        return Poll::Ready(Ok(()));
                                    }
                                    tracing::warn!(
                                        "vless encryption: record header truncated by peer EOF \
                                         ({}/{} bytes)",
                                        *pos,
                                        hdr.len()
                                    );
                                    this.invalidate_ticket_if_unconfirmed();
                                    this.read_phase = ReadPhase::Failed;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "vless encryption: truncated record header",
                                    )));
                                }
                                *pos += n;
                            }
                            Err(e) => {
                                this.invalidate_ticket_if_unconfirmed();
                                this.read_phase = ReadPhase::Failed;
                                return Poll::Ready(Err(e));
                            }
                        }
                    }
                    let mut hdr = *hdr;
                    if let Some(ctr) = this.read_ctr.as_mut() {
                        ctr.apply_keystream(&mut hdr);
                    }
                    let l = match decode_header(&hdr) {
                        Ok(l) => l,
                        Err(e) => {
                            if this.first_record_ok {
                                tracing::warn!("vless encryption: undecodable record header");
                            } else {
                                this.invalidate_ticket_if_unconfirmed();
                                tracing::debug!(
                                    "vless encryption: first record header undecodable \
                                     (0-rtt ticket rejected?)"
                                );
                            }
                            this.read_phase = ReadPhase::Failed;
                            return Poll::Ready(Err(e));
                        }
                    };
                    this.read_buf.resize(l, 0);
                    this.read_phase = ReadPhase::Body {
                        header: hdr,
                        len: l,
                        pos: 0,
                    };
                }
                ReadPhase::Body { header, len, pos } => {
                    while *pos < *len {
                        let mut rb = ReadBuf::new(&mut this.read_buf[*pos..*len]);
                        match ready!(Pin::new(&mut *this.inner).poll_read(cx, &mut rb)) {
                            Ok(()) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    tracing::warn!("vless encryption: record body truncated");
                                    this.invalidate_ticket_if_unconfirmed();
                                    this.read_phase = ReadPhase::Failed;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "vless encryption: record body truncated",
                                    )));
                                }
                                *pos += n;
                            }
                            Err(e) => {
                                this.invalidate_ticket_if_unconfirmed();
                                this.read_phase = ReadPhase::Failed;
                                return Poll::Ready(Err(e));
                            }
                        }
                    }
                    let header = *header;
                    let peer_aead = this
                        .peer_aead
                        .as_mut()
                        .expect("Body phase always has peer_aead");
                    let rekey = peer_aead.is_exhausted().then(|| {
                        let mut ctx = Vec::with_capacity(5 + this.read_buf.len());
                        ctx.extend_from_slice(&header);
                        ctx.extend_from_slice(&this.read_buf);
                        Aead::new(&ctx, &this.united_key, this.use_aes)
                    });
                    if peer_aead
                        .open_ad_in_place(&mut this.read_buf, &header)
                        .is_err()
                    {
                        if this.first_record_ok {
                            tracing::warn!("vless encryption: record authentication failed");
                        } else {
                            this.invalidate_ticket_if_unconfirmed();
                            tracing::debug!(
                                "vless encryption: first record failed to authenticate \
                                 (0-rtt ticket rejected?)"
                            );
                        }
                        this.read_phase = ReadPhase::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "vless encryption: record authentication failed",
                        )));
                    }
                    this.first_record_ok = true;
                    if let Some(next) = rekey {
                        *peer_aead = next;
                    }
                    if this.read_buf.is_empty() {
                        this.read_phase = ReadPhase::Header {
                            buf: [0u8; 5],
                            pos: 0,
                        };
                    } else {
                        this.read_phase = ReadPhase::Deliver { pos: 0 };
                    }
                }
            }
        }
    }
}

impl AsyncWrite for EncryptedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(err) = this.check_write_alive() {
            return Poll::Ready(Err(err));
        }
        ready!(this.poll_drain_write(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        #[cfg(feature = "vless-vision")]
        if this.vision_direct_write {
            let n = ready!(Pin::new(&mut *this.inner).poll_write(cx, buf))?;
            this.write_needs_flush |= n != 0;
            return Poll::Ready(Ok(n));
        }

        let chunk_len = buf.len().min(MAX_CHUNK);
        let body = &buf[..chunk_len];
        let header = encode_header(body.len() + TAG_LEN);
        let exhausted = this.aead.is_exhausted();

        this.write_buf.clear();
        if !this.pre_write.is_empty() {
            this.write_buf.extend_from_slice(&this.pre_write);
            this.pre_write = Vec::new();
        }
        let header_start = this.write_buf.len();
        this.write_buf.extend_from_slice(&header);
        this.aead.seal_ad_append(body, &header, &mut this.write_buf);
        if exhausted {
            let mut ctx = Vec::with_capacity(this.write_buf.len() - header_start);
            ctx.extend_from_slice(&this.write_buf[header_start..]);
            this.aead = Aead::new(&ctx, &this.united_key, this.use_aes);
        }
        if let Some(ctr) = this.write_ctr.as_mut() {
            ctr.apply_keystream(&mut this.write_buf[header_start..header_start + 5]);
        }
        this.write_pos = 0;
        this.write_needs_flush = true;

        // Push the sealed record to `inner` immediately without forcing an
        // inner flush after every 8 KiB chunk; `poll_flush`, `poll_shutdown`,
        // and `poll_read` (for accept-semantics transports) drive the flush.
        if let Poll::Ready(Err(e)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(err) = this.check_write_alive() {
            return Poll::Ready(Err(err));
        }
        let will_flush_inner = this.write_needs_flush;
        ready!(this.poll_flush_pending_write(cx))?;
        if !will_flush_inner {
            match ready!(Pin::new(&mut *this.inner).poll_flush(cx)) {
                Ok(()) => {}
                Err(e) => {
                    this.write_failed = true;
                    return Poll::Ready(Err(e));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(err) = this.check_write_alive() {
            return Poll::Ready(Err(err));
        }
        ready!(this.poll_flush_pending_write(cx))?;
        match ready!(Pin::new(&mut *this.inner).poll_shutdown(cx)) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(e) => {
                this.write_failed = true;
                Poll::Ready(Err(e))
            }
        }
    }
}

// ─── helpers ──────────────────────────────────────────────────────────────────

fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(a.len() + b.len());
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

fn random_array<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::Rng::fill(&mut rand::rng(), &mut b[..]);
    b
}

fn handshake_err(msg: &str) -> MeowError {
    MeowError::Proxy(format!("vless-encryption: {msg}"))
}

/// Whether the CPU has AES-GCM hardware acceleration — mirrors Go's
/// `HasAESGCMHardwareSupport`, which drives the AES-vs-ChaCha AEAD choice.
/// (Interop-safe either way: the server flips its cipher if the guess is wrong.)
fn has_aes_hardware() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}
