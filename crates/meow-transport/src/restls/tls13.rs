use std::collections::VecDeque;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::restls::conn::{CoverCipher, RestlsUpgraded};
use crate::restls::wire;
use crate::{Result, Stream, TransportError};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroizing;

pub(crate) const HS_CLIENT_HELLO: u8 = 1;
pub(crate) const HS_SERVER_HELLO: u8 = 2;
pub(crate) const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const HS_CERTIFICATE: u8 = 11;
pub(crate) const HS_CERTIFICATE_REQUEST: u8 = 13;
pub(crate) const HS_CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const HS_FINISHED: u8 = 20;
#[cfg_attr(not(feature = "jls"), allow(dead_code))]
pub(crate) const HS_KEY_UPDATE: u8 = 24;

pub(crate) const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub(crate) const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
pub(crate) const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

pub(crate) const GROUP_X25519: u16 = 0x001d;
pub(crate) const GROUP_P256: u16 = 0x0017;
pub(crate) const GROUP_P384: u16 = 0x0018;
/// Client share: ML-KEM-768 ek || X25519 pubkey; server share: ct || X25519 pubkey.
pub(crate) const GROUP_X25519_MLKEM768: u16 = 0x11ec;

fn x25519_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut private = Zeroizing::new(rand::random::<[u8; 32]>());
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    let public = x25519_dalek::x25519(*private, x25519_dalek::X25519_BASEPOINT_BYTES);
    (private, public)
}

fn x25519_shared(private: &[u8; 32], peer: [u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    use subtle::ConstantTimeEq;
    let out = Zeroizing::new(x25519_dalek::x25519(*private, peer));
    if bool::from(out.ct_eq(&[0u8; 32])) {
        return Err(TransportError::Tls("tls13: X25519 low-order".into()));
    }
    Ok(out)
}

fn tls13_group_name(group: u16) -> &'static str {
    match group {
        GROUP_X25519_MLKEM768 => "X25519MLKEM768",
        GROUP_X25519 => "X25519",
        GROUP_P256 => "P-256",
        GROUP_P384 => "P-384",
        _ => "other",
    }
}

/// Hybrid first so ML-KEM peers pick it; classic groups avoid HelloRetryRequest.
pub(crate) fn hybrid_client_shares() -> Result<Vec<KeyShare>> {
    Ok(vec![
        KeyShare::generate(GROUP_X25519_MLKEM768)?,
        KeyShare::generate(GROUP_X25519)?,
        KeyShare::generate(GROUP_P256)?,
        KeyShare::generate(GROUP_P384)?,
    ])
}

const HRR_RANDOM_MAGIC: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

const MAX_PRE_AUTH_HS_MESSAGES: usize = 32;
const MAX_PRE_AUTH_TRANSCRIPT_LEN: usize = 1 << 20;

const DUMMY_CCS: [u8; 6] = [
    wire::TLS_RECORD_CHANGE_CIPHER_SPEC,
    0x03,
    0x03,
    0x00,
    0x01,
    0x01,
];

#[derive(Default)]
pub(crate) struct CertPolicy {
    pub(crate) skip_cert_verify: bool,
    pub(crate) verify_name: Option<String>,
    pub(crate) cert_pin: Option<[u8; 32]>,
    pub(crate) additional_roots: Vec<Vec<u8>>,
}

pub(crate) struct Tls13Config {
    pub(crate) server_name: String,
    pub(crate) cert: CertPolicy,
}

/// One key share per advertised group because restls cannot relay HelloRetryRequest.
pub(crate) enum Ecdhe {
    X25519(Zeroizing<[u8; 32]>),
    P256(boring::ec::EcKey<boring::pkey::Private>),
    P384(boring::ec::EcKey<boring::pkey::Private>),
    /// Separate X25519 scalar from the standalone share so fallback does not reuse keys.
    Hybrid {
        mlkem: boring::mlkem::MlKemPrivateKey,
        x25519: Zeroizing<[u8; 32]>,
    },
}

pub(crate) struct KeyShare {
    pub(crate) group: u16,
    pub(crate) key: Ecdhe,
    pub(crate) public: Vec<u8>,
}

impl KeyShare {
    pub(crate) fn generate(group: u16) -> Result<Self> {
        match group {
            GROUP_X25519 => {
                let (private, public) = x25519_keypair();
                Ok(Self {
                    group,
                    key: Ecdhe::X25519(private),
                    public: public.to_vec(),
                })
            }
            GROUP_X25519_MLKEM768 => {
                let (pq_public, pq_private) =
                    boring::mlkem::MlKemPrivateKey::generate(boring::mlkem::Algorithm::MlKem768)
                        .map_err(|e| {
                            TransportError::Tls(format!("tls13: ML-KEM-768 keygen: {e}"))
                        })?;
                let (x_private, x_public) = x25519_keypair();
                let mut public = Vec::with_capacity(pq_public.as_bytes().len() + 32);
                public.extend_from_slice(pq_public.as_bytes());
                public.extend_from_slice(&x_public);
                Ok(Self {
                    group,
                    key: Ecdhe::Hybrid {
                        mlkem: pq_private,
                        x25519: x_private,
                    },
                    public,
                })
            }
            GROUP_P256 | GROUP_P384 => {
                let nid = if group == GROUP_P256 {
                    boring::nid::Nid::X9_62_PRIME256V1
                } else {
                    boring::nid::Nid::SECP384R1
                };
                let ec_group = boring::ec::EcGroup::from_curve_name(nid)
                    .map_err(|e| TransportError::Tls(format!("tls13: ec group: {e}")))?;
                let key = boring::ec::EcKey::generate(&ec_group)
                    .map_err(|e| TransportError::Tls(format!("tls13: ec generate: {e}")))?;
                let mut ctx = boring::bn::BigNumContext::new()
                    .map_err(|e| TransportError::Tls(format!("tls13: bn ctx: {e}")))?;
                let public = key
                    .public_key()
                    .to_bytes(
                        &ec_group,
                        boring::ec::PointConversionForm::UNCOMPRESSED,
                        &mut ctx,
                    )
                    .map_err(|e| TransportError::Tls(format!("tls13: ec pubkey: {e}")))?;
                Ok(Self {
                    group,
                    key: if group == GROUP_P256 {
                        Ecdhe::P256(key)
                    } else {
                        Ecdhe::P384(key)
                    },
                    public,
                })
            }
            _ => unreachable!(),
        }
    }

    pub(crate) fn agree(&self, peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match &self.key {
            Ecdhe::X25519(private) => {
                let peer: [u8; 32] = peer_public
                    .try_into()
                    .map_err(|_| TransportError::Tls("tls13: bad X25519 share".into()))?;
                let shared = x25519_shared(private, peer)?;
                Ok(Zeroizing::new(shared.to_vec()))
            }
            Ecdhe::Hybrid { mlkem, x25519 } => {
                let ct_len = boring::mlkem::Algorithm::MlKem768.ciphertext_bytes();
                let (ciphertext, peer_x) = peer_public
                    .split_at_checked(ct_len)
                    .ok_or_else(|| TransportError::Tls("tls13: bad X25519MLKEM768 share".into()))?;
                let peer: [u8; 32] = peer_x
                    .try_into()
                    .map_err(|_| TransportError::Tls("tls13: bad X25519MLKEM768 share".into()))?;
                let pq = Zeroizing::new(mlkem.decapsulate(ciphertext).map_err(|e| {
                    TransportError::Tls(format!("tls13: ML-KEM-768 decapsulate: {e}"))
                })?);
                let x_shared = x25519_shared(x25519, peer)?;
                let mut secret = Zeroizing::new(Vec::with_capacity(pq.len() + x_shared.len()));
                secret.extend_from_slice(&*pq);
                secret.extend_from_slice(&*x_shared);
                Ok(secret)
            }
            Ecdhe::P256(key) | Ecdhe::P384(key) => {
                let group = key.group();
                let mut ctx = boring::bn::BigNumContext::new()
                    .map_err(|e| TransportError::Tls(format!("tls13: bn ctx: {e}")))?;
                let point = boring::ec::EcPoint::from_bytes(group, peer_public, &mut ctx)
                    .map_err(|e| TransportError::Tls(format!("tls13: bad EC share: {e}")))?;
                let peer_key = boring::ec::EcKey::from_public_key(group, &point)
                    .map_err(|e| TransportError::Tls(format!("tls13: ec peer: {e}")))?;
                let pkey = boring::pkey::PKey::from_ec_key(peer_key)
                    .map_err(|e| TransportError::Tls(format!("tls13: pkey: {e}")))?;
                let ours = boring::pkey::PKey::from_ec_key(key.clone())
                    .map_err(|e| TransportError::Tls(format!("tls13: pkey: {e}")))?;
                let mut deriver = boring::derive::Deriver::new(&ours)
                    .map_err(|e| TransportError::Tls(format!("tls13: derive: {e}")))?;
                deriver
                    .set_peer(&pkey)
                    .map_err(|e| TransportError::Tls(format!("tls13: derive peer: {e}")))?;
                deriver
                    .derive_to_vec()
                    .map(Zeroizing::new)
                    .map_err(|e| TransportError::Tls(format!("tls13: derive: {e}")))
            }
        }
    }
}

#[cfg(feature = "jls")]
pub(crate) const HELLO_RANDOM_OFFSET: usize = 6;
#[cfg(feature = "jls")]
pub(crate) const HELLO_RANDOM_LEN: usize = 32;
pub(crate) struct SentClientHello {
    pub(crate) hello: Vec<u8>,
    pub(crate) session_id: Vec<u8>,
    pub(crate) ciphers: &'static [u16],
}

/// RFC 6066 §3 forbids IP literals in TLS SNI; omit the extension while keeping IP-SAN verification.
pub(crate) fn sni_hostname(server_name: &str) -> Option<&str> {
    let trimmed = server_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some(trimmed)
}

/// `offer_session_ticket` is false for jls because resumption cannot recompute PSK binders over a patched random.
pub(crate) fn build_client_hello(
    server_name: &str,
    random: &[u8; 32],
    session_id: &[u8],
    ciphers: &'static [u16],
    alpn: &[&str],
    offer_session_ticket: bool,
    shares: &[KeyShare],
) -> Result<SentClientHello> {
    let sni = sni_hostname(server_name);
    if let Some(host) = sni {
        if host.len() > usize::from(u16::MAX) - 5 {
            return Err(TransportError::Config("tls13: SNI too long".into()));
        }
    }
    let mut alpn_list_len = 0usize;
    for proto in alpn {
        let len = proto.len();
        if len == 0 || len > usize::from(u8::MAX) {
            return Err(TransportError::Config(
                "tls13: invalid ALPN id length".into(),
            ));
        }
        alpn_list_len += 1 + len;
    }
    if alpn_list_len > usize::from(u16::MAX) - 2 {
        return Err(TransportError::Config("tls13: ALPN list too long".into()));
    }
    let shares_entries_len: usize = shares.iter().map(|s| 4 + s.public.len()).sum();
    if shares_entries_len > usize::from(u16::MAX) - 2 {
        return Err(TransportError::Tls("tls13: key_share too large".into()));
    }
    let exact_cap = 82
        + session_id.len()
        + ciphers.len() * 2
        + sni.map_or(0, |host| 9 + host.len())
        + shares.len() * 2
        + SIG_ALGS.len() * 2
        + shares_entries_len
        + if alpn.is_empty() {
            0
        } else {
            6 + alpn_list_len
        }
        + if offer_session_ticket { 4 } else { 0 };
    let mut hello = Vec::with_capacity(exact_cap);
    hello.extend_from_slice(&[HS_CLIENT_HELLO, 0, 0, 0]);
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(random);
    hello.push(session_id.len() as u8);
    hello.extend_from_slice(session_id);

    put_u16((ciphers.len() * 2) as u16, &mut hello);
    for c in ciphers {
        put_u16(*c, &mut hello);
    }
    hello.extend_from_slice(&[1, 0]);

    let exts_len_pos = hello.len();
    hello.extend_from_slice(&[0, 0]);
    let exts_start = hello.len();

    if let Some(host) = sni {
        put_u16(0, &mut hello);
        put_u16((5 + host.len()) as u16, &mut hello);
        put_u16((3 + host.len()) as u16, &mut hello);
        hello.push(0);
        put_u16(host.len() as u16, &mut hello);
        hello.extend_from_slice(host.as_bytes());
    }

    put_u16(10, &mut hello);
    put_u16((2 + shares.len() * 2) as u16, &mut hello);
    put_u16((shares.len() * 2) as u16, &mut hello);
    for share in shares {
        put_u16(share.group, &mut hello);
    }
    push_ext(&mut hello, 11, &[1, 0]);
    put_u16(13, &mut hello);
    put_u16((2 + SIG_ALGS.len() * 2) as u16, &mut hello);
    put_u16((SIG_ALGS.len() * 2) as u16, &mut hello);
    for sig in SIG_ALGS {
        put_u16(sig, &mut hello);
    }
    if !alpn.is_empty() {
        put_u16(16, &mut hello);
        put_u16((2 + alpn_list_len) as u16, &mut hello);
        put_u16(alpn_list_len as u16, &mut hello);
        for proto in alpn {
            let b = proto.as_bytes();
            hello.push(b.len() as u8);
            hello.extend_from_slice(b);
        }
    }
    if offer_session_ticket {
        push_ext(&mut hello, 35, &[]);
    }
    push_ext(&mut hello, 43, &[2, 0x03, 0x04]);
    push_ext(&mut hello, 45, &[1, 1]);
    push_key_share_ext(&mut hello, shares, shares_entries_len);

    let exts_len = hello.len() - exts_start;
    if exts_len > usize::from(u16::MAX) {
        return Err(TransportError::Tls(
            "tls13: ClientHello extensions too large".into(),
        ));
    }
    hello[exts_len_pos..exts_len_pos + 2].copy_from_slice(&(exts_len as u16).to_be_bytes());
    let body_len = hello.len() - 4;
    hello[1..4].copy_from_slice(&[
        (body_len >> 16) as u8,
        (body_len >> 8) as u8,
        body_len as u8,
    ]);
    debug_assert_eq!(hello.len(), exact_cap);
    Ok(SentClientHello {
        hello,
        session_id: session_id.to_vec(),
        ciphers,
    })
}

const RESTLS_CIPHERS: [u16; 3] = [
    TLS_AES_128_GCM_SHA256,
    TLS_AES_256_GCM_SHA384,
    TLS_CHACHA20_POLY1305_SHA256,
];

/// Commits `blake3(secret, Σ(group‖share))[:16]` into `session_id[..16]` (upstream `generateSessionIDForTLS13`).
fn build_restls_client_hello(
    cfg: &Tls13Config,
    random: &[u8; 32],
    shares: &[KeyShare],
    secret: &[u8; 32],
) -> Result<SentClientHello> {
    let mut session_id = [0u8; 32];
    let mut tag = wire::restls_hasher(secret);
    for share in shares {
        tag.update(&share.group.to_be_bytes());
        tag.update(&share.public);
    }
    session_id[..wire::HANDSHAKE_MAC_LEN]
        .copy_from_slice(&tag.finalize().as_bytes()[..wire::HANDSHAKE_MAC_LEN]);
    session_id[wire::HANDSHAKE_MAC_LEN..].copy_from_slice(&rand::random::<[u8; 16]>());

    build_client_hello(
        &cfg.server_name,
        random,
        &session_id,
        &RESTLS_CIPHERS,
        &["h2", "http/1.1"],
        true,
        shares,
    )
}

const MAX_FLIGHT_CCS: u32 = 32;

pub(crate) const SIG_ALGS: [u16; 8] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0807, 0x0806,
];

pub(crate) fn server_name_ext(server_name: &str) -> Result<Vec<u8>> {
    if server_name.len() > usize::from(u16::MAX) - 5 {
        return Err(TransportError::Config("tls13: SNI too long".into()));
    }
    let mut out = Vec::with_capacity(5 + server_name.len());
    put_u16((3 + server_name.len()) as u16, &mut out);
    out.push(0);
    put_u16(server_name.len() as u16, &mut out);
    out.extend_from_slice(server_name.as_bytes());
    Ok(out)
}

pub(crate) fn alpn_ext(alpn: &[&str]) -> Result<Vec<u8>> {
    let mut list_len = 0usize;
    for proto in alpn {
        if proto.is_empty() || proto.len() > usize::from(u8::MAX) {
            return Err(TransportError::Config(
                "tls13: invalid ALPN id length".into(),
            ));
        }
        list_len += 1 + proto.len();
    }
    if list_len > usize::from(u16::MAX) - 2 {
        return Err(TransportError::Config("tls13: ALPN list too long".into()));
    }
    let mut out = Vec::with_capacity(2 + list_len);
    put_u16(list_len as u16, &mut out);
    for proto in alpn {
        let b = proto.as_bytes();
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    Ok(out)
}

pub(crate) fn u16_list_ext(values: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + values.len() * 2);
    put_u16((values.len() * 2) as u16, &mut out);
    for v in values {
        put_u16(*v, &mut out);
    }
    out
}

fn push_key_share_ext(out: &mut Vec<u8>, shares: &[KeyShare], entries_len: usize) {
    put_u16(51, out);
    put_u16((2 + entries_len) as u16, out);
    put_u16(entries_len as u16, out);
    for share in shares {
        put_u16(share.group, out);
        put_u16(share.public.len() as u16, out);
        out.extend_from_slice(&share.public);
    }
}

pub(crate) fn push_ext(out: &mut Vec<u8>, typ: u16, data: &[u8]) {
    put_u16(typ, out);
    put_u16(data.len() as u16, out);
    out.extend_from_slice(data);
}

fn wrap_plain_record(typ: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > wire::MAX_PLAINTEXT {
        return Err(TransportError::Tls(
            "tls13: record payload too large".into(),
        ));
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(typ);
    out.extend_from_slice(&[0x03, 0x01]);
    put_u16(payload.len() as u16, &mut out);
    out.extend_from_slice(payload);
    Ok(out)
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
    if len > wire::MAX_RECORD {
        return Err(TransportError::Tls(format!(
            "tls13: record too large {len}"
        )));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some(TlsRecord {
        header,
        typ: header[0],
        payload,
    }))
}

async fn read_plain_handshake<R: AsyncRead + Unpin>(
    r: &mut R,
    expected: u8,
    ccs: &mut u32,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let record = read_record(r)
            .await?
            .ok_or_else(|| TransportError::Tls("tls13: EOF reading ServerHello".into()))?;
        match record.typ {
            wire::TLS_RECORD_CHANGE_CIPHER_SPEC => {
                *ccs += 1;
                if *ccs > MAX_FLIGHT_CCS {
                    return Err(TransportError::Tls(
                        "restls: too many CCS records in server flight".into(),
                    ));
                }
                continue;
            }
            wire::TLS_RECORD_HANDSHAKE => {
                if record.payload.is_empty() {
                    return Err(TransportError::Tls("tls13: empty handshake record".into()));
                }
                buf.extend_from_slice(&record.payload);
                if buf.len() > MAX_PRE_AUTH_TRANSCRIPT_LEN {
                    return Err(TransportError::Tls(
                        "tls13: oversized plaintext handshake".into(),
                    ));
                }
            }
            other => {
                return Err(TransportError::Tls(format!(
                    "tls13: expected handshake record, got {other}"
                )));
            }
        }
        if buf.len() < 4 {
            continue;
        }
        if buf[0] != expected {
            return Err(TransportError::Tls(
                "tls13: unexpected plaintext handshake".into(),
            ));
        }
        let len = read_u24(&buf[1..4]);
        if buf.len() < 4 + len {
            continue;
        }
        if buf.len() != 4 + len {
            return Err(TransportError::Tls(
                "tls13: unexpected plaintext handshake".into(),
            ));
        }
        return Ok(buf);
    }
}

pub(crate) struct ParsedServerHello {
    pub(crate) random: [u8; 32],
    pub(crate) session_id: Vec<u8>,
    pub(crate) cipher_suite: u16,
    pub(crate) key_share_group: u16,
    pub(crate) key_share: Vec<u8>,
}

pub(crate) fn parse_server_hello(raw: &[u8]) -> Result<ParsedServerHello> {
    if raw.len() < 42 || raw[0] != HS_SERVER_HELLO {
        return Err(TransportError::Tls("tls13: invalid ServerHello".into()));
    }
    let body_len = read_u24(&raw[1..4]);
    if raw.len() != 4 + body_len {
        return Err(TransportError::Tls("tls13: truncated ServerHello".into()));
    }
    let body = &raw[4..];
    if body[0..2] != [0x03, 0x03] {
        return Err(TransportError::Tls(
            "tls13: non-TLS1.3 legacy version".into(),
        ));
    }
    if body[2..34] == HRR_RANDOM_MAGIC {
        return Err(TransportError::Tls(
            "tls13: HelloRetryRequest is not supported".into(),
        ));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);
    let mut pos = 34;
    let sid_len = take_u8(body, &mut pos)? as usize;
    let session_id = take(body, &mut pos, sid_len)?.to_vec();
    let cipher_suite = take_u16(body, &mut pos)?;
    let compression = take_u8(body, &mut pos)?;
    if compression != 0 {
        return Err(TransportError::Tls("tls13: SH compression != 0".into()));
    }
    let ext_len = take_u16(body, &mut pos)? as usize;
    let exts = take(body, &mut pos, ext_len)?;
    if pos != body.len() {
        return Err(TransportError::Tls(
            "tls13: trailing bytes after ServerHello extensions".into(),
        ));
    }
    let mut key_share = None;
    let mut key_share_group = 0;
    let mut tls13 = false;
    let mut seen_exts = Vec::new();
    let mut epos = 0;
    while epos < exts.len() {
        let typ = take_u16(exts, &mut epos)?;
        let len = take_u16(exts, &mut epos)? as usize;
        let data = take(exts, &mut epos, len)?;
        if seen_exts.contains(&typ) {
            return Err(TransportError::Tls(format!(
                "tls13: duplicate ServerHello extension {typ}"
            )));
        }
        seen_exts.push(typ);
        match typ {
            43 => tls13 = data == [0x03, 0x04],
            51 => {
                let mut p = 0;
                let group = take_u16(data, &mut p)?;
                let klen = take_u16(data, &mut p)? as usize;
                let bytes = take(data, &mut p, klen)?;
                if p != data.len() {
                    return Err(TransportError::Tls(
                        "tls13: trailing bytes in ServerHello key_share".into(),
                    ));
                }
                key_share_group = group;
                key_share = Some(bytes.to_vec());
            }
            // TLS 1.3 forbids these 1.2/EE extensions in ServerHello (status_request, alpn, sct, ems, ticket, reneg).
            5 | 16 | 18 | 23 | 35 | 0xff01 => {
                return Err(TransportError::Tls(format!(
                    "tls13: forbidden ServerHello extension {typ}"
                )));
            }
            _ => {}
        }
    }
    if !tls13 {
        return Err(TransportError::Tls(
            "tls13: server did not negotiate TLS 1.3".into(),
        ));
    }
    Ok(ParsedServerHello {
        random,
        session_id,
        cipher_suite,
        key_share_group,
        key_share: key_share
            .ok_or_else(|| TransportError::Tls("tls13: missing ServerHello key_share".into()))?,
    })
}

pub(crate) struct HandshakeMessage {
    pub(crate) typ: u8,
    pub(crate) body: Vec<u8>,
    pub(crate) raw: Vec<u8>,
}

pub(crate) fn pop_handshake_message(buf: &mut VecDeque<u8>) -> Option<HandshakeMessage> {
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

#[derive(Default)]
struct ServerFlightGuard {
    message_count: usize,
    saw_encrypted_extensions: bool,
    saw_certificate: bool,
    saw_certificate_verify: bool,
    saw_certificate_request: bool,
    cr_context: Vec<u8>,
    certificates: Vec<Vec<u8>>,
    cv_scheme: u16,
    cv_signature: Vec<u8>,
}

impl ServerFlightGuard {
    fn admit(&mut self, transcript: &mut Vec<u8>, msg: &HandshakeMessage) -> Result<()> {
        self.message_count += 1;
        if self.message_count > MAX_PRE_AUTH_HS_MESSAGES {
            return Err(TransportError::Tls(
                "tls13: server flight exceeded message bound".into(),
            ));
        }
        if transcript.len() + msg.raw.len() > MAX_PRE_AUTH_TRANSCRIPT_LEN {
            return Err(TransportError::Tls(
                "tls13: server flight exceeded transcript bound".into(),
            ));
        }
        match msg.typ {
            HS_ENCRYPTED_EXTENSIONS => {
                if self.saw_encrypted_extensions
                    || self.saw_certificate
                    || self.saw_certificate_verify
                {
                    return Err(TransportError::Tls("tls13: duplicate EE".into()));
                }
                self.saw_encrypted_extensions = true;
            }
            HS_CERTIFICATE => {
                if !self.saw_encrypted_extensions
                    || self.saw_certificate
                    || self.saw_certificate_verify
                {
                    return Err(TransportError::Tls("tls13: unexpected Certificate".into()));
                }
                self.saw_certificate = true;
                self.certificates = parse_certificate_list(&msg.body)?;
            }
            HS_CERTIFICATE_VERIFY => {
                if !self.saw_certificate || self.saw_certificate_verify {
                    return Err(TransportError::Tls("tls13: unexpected CV".into()));
                }
                self.saw_certificate_verify = true;
                let mut p = 0;
                self.cv_scheme = take_u16(&msg.body, &mut p)?;
                let sig_len = take_u16(&msg.body, &mut p)? as usize;
                self.cv_signature = take(&msg.body, &mut p, sig_len)?.to_vec();
                if p != msg.body.len() {
                    return Err(TransportError::Tls(
                        "tls13: trailing bytes in CertificateVerify".into(),
                    ));
                }
            }
            HS_CERTIFICATE_REQUEST => {
                // Server flight order: EE -> [CR] -> Cert -> CV -> Fin.
                if !self.saw_encrypted_extensions
                    || self.saw_certificate
                    || self.saw_certificate_verify
                    || self.saw_certificate_request
                {
                    return Err(TransportError::Tls("restls: unexpected CR".into()));
                }
                self.saw_certificate_request = true;
                let mut p = 0;
                let ctx_len = take_u8(&msg.body, &mut p)? as usize;
                self.cr_context = take(&msg.body, &mut p, ctx_len)?.to_vec();
            }
            _ => {
                return Err(TransportError::Tls(format!(
                    "tls13: unexpected flight message {}",
                    msg.typ
                )))
            }
        }
        transcript.extend_from_slice(&msg.raw);
        Ok(())
    }

    fn complete(&self) -> bool {
        self.saw_encrypted_extensions && self.saw_certificate && self.saw_certificate_verify
    }
}

pub(crate) fn parse_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut pos = 0;
    let ctx_len = take_u8(body, &mut pos)? as usize;
    take(body, &mut pos, ctx_len)?;
    let list_len = take_u24(body, &mut pos)?;
    let list = take(body, &mut pos, list_len)?;
    if pos != body.len() {
        return Err(TransportError::Tls(
            "tls13: trailing bytes in Certificate".into(),
        ));
    }
    let mut certs = Vec::new();
    let mut lp = 0;
    while lp < list.len() {
        let clen = take_u24(list, &mut lp)?;
        certs.push(take(list, &mut lp, clen)?.to_vec());
        let ext_len = take_u16(list, &mut lp)? as usize;
        take(list, &mut lp, ext_len)?;
    }
    if certs.is_empty() {
        return Err(TransportError::Tls("tls13: empty certificate list".into()));
    }
    Ok(certs)
}

/// Offered schemes minus PKCS#1 v1.5 (forbidden in TLS 1.3 CertificateVerify per RFC 8446 §4.4.3).
const TLS13_CV_SCHEMES: [u16; 6] = [0x0403, 0x0804, 0x0503, 0x0805, 0x0807, 0x0806];

fn verify_certificate_verify(
    cipher: CipherSuite,
    scheme: u16,
    signature: &[u8],
    leaf_der: &[u8],
    transcript: &[u8],
) -> Result<()> {
    if !TLS13_CV_SCHEMES.contains(&scheme) {
        return Err(TransportError::Tls(format!(
            "restls: CV scheme 0x{scheme:04x} unoffered or illegal in TLS 1.3"
        )));
    }
    let mut content = Vec::with_capacity(64 + 34 + 64);
    content.extend_from_slice(&[0x20u8; 64]);
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    content.extend_from_slice(&cipher.hash().digest(transcript));
    verify_signature(scheme, signature, &content, leaf_der)
}

pub(crate) fn verify_signature(
    scheme: u16,
    signature: &[u8],
    content: &[u8],
    leaf_der: &[u8],
) -> Result<()> {
    let cert = boring::x509::X509::from_der(leaf_der)
        .map_err(|e| TransportError::Tls(format!("tls13: bad leaf cert: {e}")))?;
    let pkey = cert
        .public_key()
        .map_err(|e| TransportError::Tls(format!("tls13: leaf pubkey: {e}")))?;

    use boring::nid::Nid;
    use boring::pkey::Id;
    use boring::sign::Verifier;

    // Bind SignatureScheme to leaf key type and EC curve to block cross-algorithm PKCS#1 v1.5 bypass.
    let expected_curve = match scheme {
        0x0804 | 0x0805 | 0x0806 | 0x0401 | 0x0501 | 0x0601 => {
            if pkey.id() != Id::RSA {
                return Err(TransportError::Tls(format!(
                    "tls13: scheme 0x{scheme:04x} requires an RSA key"
                )));
            }
            None
        }
        0x0403 => Some(Nid::X9_62_PRIME256V1),
        0x0503 => Some(Nid::SECP384R1),
        0x0603 => Some(Nid::SECP521R1),
        0x0807 => {
            if pkey.id() != Id::ED25519 {
                return Err(TransportError::Tls(
                    "tls13: scheme 0x0807 requires an Ed25519 key".into(),
                ));
            }
            None
        }
        other => {
            return Err(TransportError::Tls(format!(
                "tls13: unsupported CV scheme 0x{other:04x}"
            )))
        }
    };
    if let Some(want_nid) = expected_curve {
        if pkey.id() != Id::EC {
            return Err(TransportError::Tls(format!(
                "tls13: scheme 0x{scheme:04x} requires an EC key"
            )));
        }
        let ec = pkey
            .ec_key()
            .map_err(|e| TransportError::Tls(format!("tls13: leaf EC key: {e}")))?;
        if ec.group().curve_name() != Some(want_nid) {
            return Err(TransportError::Tls(format!(
                "tls13: EC curve does not match scheme 0x{scheme:04x}"
            )));
        }
    }

    let (md, pss) = match scheme {
        0x0804 => (Some(boring::hash::MessageDigest::sha256()), true),
        0x0805 => (Some(boring::hash::MessageDigest::sha384()), true),
        0x0806 => (Some(boring::hash::MessageDigest::sha512()), true),
        0x0401 | 0x0403 => (Some(boring::hash::MessageDigest::sha256()), false),
        0x0501 | 0x0503 => (Some(boring::hash::MessageDigest::sha384()), false),
        0x0601 | 0x0603 => (Some(boring::hash::MessageDigest::sha512()), false),
        0x0807 => (None, false),
        _ => unreachable!("checked above"),
    };
    let mut verifier = match md {
        Some(md) => Verifier::new(md, &pkey),
        None => Verifier::new_without_digest(&pkey),
    }
    .map_err(|e| TransportError::Tls(format!("tls13: CV verifier: {e}")))?;
    if pss {
        let md = md.expect("pss digest");
        verifier
            .set_rsa_padding(boring::rsa::Padding::PKCS1_PSS)
            .map_err(|e| TransportError::Tls(format!("tls13: CV pad: {e}")))?;
        verifier
            .set_rsa_pss_saltlen(boring::sign::RsaPssSaltlen::DIGEST_LENGTH)
            .map_err(|e| TransportError::Tls(format!("tls13: CV salt: {e}")))?;
        verifier
            .set_rsa_mgf1_md(md)
            .map_err(|e| TransportError::Tls(format!("tls13: CV mgf1: {e}")))?;
    }

    let ok = if scheme == 0x0807 {
        // BoringSSL Ed25519 does not support streaming EVP_DigestVerifyUpdate/Final.
        verifier
            .verify_oneshot(signature, content)
            .map_err(|e| TransportError::Tls(format!("tls13: CV verify: {e}")))?
    } else {
        verifier
            .update(content)
            .map_err(|e| TransportError::Tls(format!("tls13: CV update: {e}")))?;
        verifier
            .verify(signature)
            .map_err(|e| TransportError::Tls(format!("tls13: CV verify: {e}")))?
    };
    if !ok {
        return Err(TransportError::Tls(
            "tls13: CertificateVerify mismatch".into(),
        ));
    }
    Ok(())
}

pub(crate) fn verify_certificate_chain(
    policy: &CertPolicy,
    name: &str,
    certs: &[Vec<u8>],
) -> Result<()> {
    use boring::stack::Stack;
    use boring::x509::X509StoreContext;
    use sha2::Sha256;

    let leaf = boring::x509::X509::from_der(&certs[0])
        .map_err(|e| TransportError::Tls(format!("tls13: leaf DER: {e}")))?;
    let mut chain = Stack::new().map_err(|e| TransportError::Tls(format!("tls13: stack: {e}")))?;
    for der in &certs[1..] {
        let c = boring::x509::X509::from_der(der)
            .map_err(|e| TransportError::Tls(format!("tls13: chain DER: {e}")))?;
        chain
            .push(c)
            .map_err(|e| TransportError::Tls(format!("tls13: chain push: {e}")))?;
    }

    // Leaf pin accepts directly; chain pin verifies the leaf up to that pinned CA + hostname.
    if let Some(pin) = &policy.cert_pin {
        for (i, der) in certs.iter().enumerate() {
            use subtle::ConstantTimeEq;
            if bool::from(Sha256::digest(der).as_slice().ct_eq(pin.as_slice())) {
                if i == 0 {
                    return Ok(());
                }
                if name.trim().is_empty() {
                    return Err(TransportError::Tls(
                        "tls13: missing server name for certificate verification".into(),
                    ));
                }
                let pinned = boring::x509::X509::from_der(der)
                    .map_err(|e| TransportError::Tls(format!("tls13: pinned cert DER: {e}")))?;
                let mut builder = boring::x509::store::X509StoreBuilder::new()
                    .map_err(|e| TransportError::Tls(format!("tls13: store: {e}")))?;
                builder
                    .add_cert(pinned)
                    .map_err(|e| TransportError::Tls(format!("tls13: pin store: {e}")))?;
                let store = builder.build();
                let mut ctx = X509StoreContext::new()
                    .map_err(|e| TransportError::Tls(format!("tls13: ctx: {e}")))?;
                let (verified, err) = ctx
                    .init(&store, &leaf, &chain, |c| {
                        crate::tls::boring_backend::configure_ssl_server_verify_param(
                            c.verify_param_mut(),
                            name,
                            true,
                        )?;
                        c.verify_cert().map(|ok| (ok, c.verify_result().err()))
                    })
                    .map_err(|e| TransportError::Tls(format!("tls13: pin verify: {e}")))?;
                return if verified {
                    Ok(())
                } else {
                    Err(TransportError::Tls(format!(
                        "tls13: pinned CA did not verify the chain: {}",
                        err.map_or("unknown", |e| e.error_string())
                    )))
                };
            }
        }
        return Err(TransportError::Tls(
            "tls13: certificate fingerprint mismatch".into(),
        ));
    }

    if policy.skip_cert_verify {
        return Ok(());
    }

    if name.trim().is_empty() {
        return Err(TransportError::Tls(
            "tls13: missing server name for certificate verification".into(),
        ));
    }

    let store = crate::tls::boring_backend::build_root_store(&policy.additional_roots)?.build();
    let mut ctx =
        X509StoreContext::new().map_err(|e| TransportError::Tls(format!("tls13: ctx: {e}")))?;
    let (verified, err) = ctx
        .init(&store, &leaf, &chain, |c| {
            crate::tls::boring_backend::configure_ssl_server_verify_param(
                c.verify_param_mut(),
                name,
                false,
            )?;
            c.verify_cert().map(|ok| {
                if ok
                    && c.chain()
                        .is_some_and(crate::tls::distrust::chain_is_distrusted)
                {
                    return (false, Some(boring::x509::X509VerifyError::CERT_REVOKED));
                }
                (ok, c.verify_result().err())
            })
        })
        .map_err(|e| TransportError::Tls(format!("tls13: verify: {e}")))?;
    if !verified {
        return Err(TransportError::Tls(format!(
            "tls13: certificate verification failed: {}",
            err.map_or("unknown", |e| e.error_string())
        )));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum HashAlg {
    Sha256,
    Sha384,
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

    pub(crate) fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
                h.update(data);
                h.finalize().into_bytes().to_vec()
            }
            Self::Sha384 => {
                let mut h = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("hmac key");
                h.update(data);
                h.finalize().into_bytes().to_vec()
            }
        }
    }

    pub(crate) fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        self.hmac(salt, ikm)
    }

    pub(crate) fn expand(self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut okm = Vec::with_capacity(len);
        let mut previous = Vec::new();
        let mut counter = 1u8;
        while okm.len() < len {
            let mut hmac_input = Vec::with_capacity(previous.len() + info.len() + 1);
            hmac_input.extend_from_slice(&previous);
            hmac_input.extend_from_slice(info);
            hmac_input.push(counter);
            previous = self.hmac(prk, &hmac_input);
            okm.extend_from_slice(&previous);
            counter = counter.checked_add(1).expect("HKDF too long");
        }
        okm.truncate(len);
        okm
    }

    pub(crate) fn expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
        put_u16(len as u16, &mut info);
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        self.expand(secret, &info, len)
    }

    pub(crate) fn derive_secret(
        self,
        secret: &[u8],
        label: &[u8],
        transcript_hash: &[u8],
    ) -> Vec<u8> {
        self.expand_label(secret, label, transcript_hash, self.len())
    }
}

#[derive(Clone, Copy)]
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
                "tls13: unsupported cipher suite 0x{other:04x}"
            ))),
        }
    }

    pub(crate) fn hash(self) -> HashAlg {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HashAlg::Sha256,
            Self::Aes256GcmSha384 => HashAlg::Sha384,
        }
    }

    pub(crate) fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

enum CachedAead {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<chacha20poly1305::ChaCha20Poly1305>),
}

impl CachedAead {
    fn new(cipher: CipherSuite, key: &[u8]) -> Self {
        match cipher {
            CipherSuite::Aes128GcmSha256 => Self::Aes128(Box::new(
                Aes128Gcm::new_from_slice(key).expect("aes128 key"),
            )),
            CipherSuite::Aes256GcmSha384 => Self::Aes256(Box::new(
                Aes256Gcm::new_from_slice(key).expect("aes256 key"),
            )),
            CipherSuite::ChaCha20Poly1305Sha256 => Self::ChaCha20(Box::new(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).expect("chacha20 key"),
            )),
        }
    }
}

/// Retains `secret` so post-handshake KeyUpdate can derive `application_traffic_secret_N+1`.
pub(crate) struct RecordKey {
    cipher: CipherSuite,
    secret: Zeroizing<Vec<u8>>,
    aead: CachedAead,
    iv: Zeroizing<[u8; 12]>,
    seq: u64,
}

impl RecordKey {
    pub(crate) fn new(cipher: CipherSuite, secret: &[u8]) -> Self {
        let key = Zeroizing::new(
            cipher
                .hash()
                .expand_label(secret, b"key", &[], cipher.key_len()),
        );
        let iv_vec = Zeroizing::new(cipher.hash().expand_label(secret, b"iv", &[], 12));
        let mut iv = Zeroizing::new([0u8; 12]);
        iv.copy_from_slice(&iv_vec);
        let aead = CachedAead::new(cipher, &key);
        Self {
            cipher,
            secret: Zeroizing::new(secret.to_vec()),
            aead,
            iv,
            seq: 0,
        }
    }

    pub(crate) fn rekey(&mut self) {
        self.secret = Zeroizing::new(self.cipher.hash().expand_label(
            &self.secret,
            b"traffic upd",
            &[],
            self.cipher.hash().len(),
        ));
        let key = Zeroizing::new(self.cipher.hash().expand_label(
            &self.secret,
            b"key",
            &[],
            self.cipher.key_len(),
        ));
        let iv_vec = Zeroizing::new(
            self.cipher
                .hash()
                .expand_label(&self.secret, b"iv", &[], 12),
        );
        self.iv.copy_from_slice(&iv_vec);
        self.aead = CachedAead::new(self.cipher, &key);
        self.seq = 0;
    }

    /// RFC 8446: send KeyUpdate response under old key before rekeying.
    pub(crate) fn seal_key_update_response(&mut self) -> Result<Vec<u8>> {
        const KEY_UPDATE_NOT_REQUESTED: [u8; 5] = [24, 0, 0, 1, 0];
        let record = self.seal(wire::TLS_RECORD_HANDSHAKE, &KEY_UPDATE_NOT_REQUESTED)?;
        self.rekey();
        Ok(record)
    }

    /// Peek without advancing `seq` because the server-auth probe opens record 0 twice (masked then raw).
    fn peek_nonce(&self) -> [u8; 12] {
        let mut nonce = *self.iv;
        let seq = self.seq.to_be_bytes();
        for (dst, src) in nonce[4..].iter_mut().zip(seq) {
            *dst ^= src;
        }
        nonce
    }

    pub(crate) fn seal(&mut self, inner_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| TransportError::Tls("tls13: record sequence overflow".into()))?;
        let record_len = plaintext.len() + 1 + 16;
        if record_len > u16::MAX as usize {
            return Err(TransportError::Tls("tls13: record too large".into()));
        }
        let mut out = Vec::with_capacity(5 + record_len);
        out.push(wire::TLS_RECORD_APPLICATION_DATA);
        out.extend_from_slice(&[0x03, 0x03]);
        put_u16(record_len as u16, &mut out);
        out.extend_from_slice(plaintext);
        out.push(inner_type);
        let nonce = self.peek_nonce();
        let (aad, body) = out.split_at_mut(5);
        let tag = self.encrypt_detached(&nonce, aad, body)?;
        self.seq = next_seq;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    pub(crate) fn open(&mut self, header: &[u8; 5], ciphertext: &[u8]) -> Result<(u8, Vec<u8>)> {
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| TransportError::Tls("tls13: record sequence overflow".into()))?;
        if ciphertext.len() < 16 {
            return Err(TransportError::Tls("tls13: short ciphertext".into()));
        }
        let split = ciphertext.len() - 16;
        let mut body = ciphertext[..split].to_vec();
        let tag = &ciphertext[split..];
        let nonce = self.peek_nonce();
        self.decrypt_detached(&nonce, header, &mut body, tag)?;
        self.seq = next_seq;
        let Some(pos) = body.iter().rposition(|b| *b != 0) else {
            return Err(TransportError::Tls("tls13: missing inner type".into()));
        };
        let inner_type = body[pos];
        body.truncate(pos);
        Ok((inner_type, body))
    }

    fn encrypt_detached(&self, nonce: &[u8; 12], aad: &[u8], body: &mut [u8]) -> Result<[u8; 16]> {
        match &self.aead {
            CachedAead::Aes128(c) => c
                .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, body)
                .map(Into::into)
                .map_err(|e| TransportError::Tls(format!("tls13: seal: {e}"))),
            CachedAead::Aes256(c) => c
                .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, body)
                .map(Into::into)
                .map_err(|e| TransportError::Tls(format!("tls13: seal: {e}"))),
            CachedAead::ChaCha20(c) => c
                .encrypt_in_place_detached(chacha20poly1305::Nonce::from_slice(nonce), aad, body)
                .map(Into::into)
                .map_err(|e| TransportError::Tls(format!("tls13: seal: {e}"))),
        }
    }

    fn decrypt_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        body: &mut [u8],
        tag: &[u8],
    ) -> Result<()> {
        let tag = Tag::from_slice(tag);
        match &self.aead {
            CachedAead::Aes128(c) => c
                .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, body, tag)
                .map_err(|e| TransportError::Tls(format!("tls13: open: {e}"))),
            CachedAead::Aes256(c) => c
                .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, body, tag)
                .map_err(|e| TransportError::Tls(format!("tls13: open: {e}"))),
            CachedAead::ChaCha20(c) => c
                .decrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    aad,
                    body,
                    chacha20poly1305::Tag::from_slice(tag),
                )
                .map_err(|e| TransportError::Tls(format!("tls13: open: {e}"))),
        }
    }
}

impl CoverCipher for RecordKey {
    fn open(&mut self, record: &mut [u8]) -> Option<(u8, Vec<u8>)> {
        if record.len() < 5 {
            return None;
        }
        let header: [u8; 5] = record[..5].try_into().ok()?;
        self.open(&header, &record[5..]).ok()
    }

    fn rekey(&mut self) {
        self.rekey();
    }

    fn seal_key_update_response(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.seal_key_update_response()
            .map(Some)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    fn seal(&mut self, body: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        for chunk in body.chunks(wire::MAX_PLAINTEXT) {
            let rec = self
                .seal(wire::TLS_RECORD_APPLICATION_DATA, chunk)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            out.extend_from_slice(&rec);
        }
        Ok(out)
    }

    fn seal_close_notify(&mut self) -> Vec<u8> {
        self.seal(wire::TLS_RECORD_ALERT, &[0x01, 0x00])
            .unwrap_or_default()
    }
}

struct HandshakeKeys {
    client: RecordKey,
    server: RecordKey,
    client_secret: Zeroizing<Vec<u8>>,
    server_secret: Zeroizing<Vec<u8>>,
    master_secret: Zeroizing<Vec<u8>>,
}

impl HandshakeKeys {
    fn derive(cipher: CipherSuite, shared_secret: &[u8], transcript: &[u8]) -> Self {
        let hash = cipher.hash();
        let zero = vec![0u8; hash.len()];
        let empty_hash = hash.digest(&[]);
        let early_secret = Zeroizing::new(hash.extract(&zero, &zero));
        let derived = Zeroizing::new(hash.derive_secret(&early_secret, b"derived", &empty_hash));
        let handshake_secret = Zeroizing::new(hash.extract(&derived, shared_secret));
        let transcript_hash = hash.digest(transcript);
        let client_secret = Zeroizing::new(hash.derive_secret(
            &handshake_secret,
            b"c hs traffic",
            &transcript_hash,
        ));
        let server_secret = Zeroizing::new(hash.derive_secret(
            &handshake_secret,
            b"s hs traffic",
            &transcript_hash,
        ));
        let derived =
            Zeroizing::new(hash.derive_secret(&handshake_secret, b"derived", &empty_hash));
        let master_secret = Zeroizing::new(hash.extract(&derived, &zero));
        Self {
            client: RecordKey::new(cipher, &client_secret),
            server: RecordKey::new(cipher, &server_secret),
            client_secret,
            server_secret,
            master_secret,
        }
    }
}

fn verify_finished(
    cipher: CipherSuite,
    secret: &[u8],
    transcript: &[u8],
    received: &[u8],
) -> Result<()> {
    let finished_key = Zeroizing::new(cipher.hash().expand_label(
        secret,
        b"finished",
        &[],
        cipher.hash().len(),
    ));
    let expected = Zeroizing::new(
        cipher
            .hash()
            .hmac(&finished_key, &cipher.hash().digest(transcript)),
    );
    use subtle::ConstantTimeEq;
    if bool::from(expected.as_slice().ct_eq(received)) {
        Ok(())
    } else {
        Err(TransportError::Tls(
            "tls13: server Finished mismatch".into(),
        ))
    }
}

fn finished_verify_data(cipher: CipherSuite, secret: &[u8], transcript: &[u8]) -> Vec<u8> {
    let finished_key = Zeroizing::new(cipher.hash().expand_label(
        secret,
        b"finished",
        &[],
        cipher.hash().len(),
    ));
    cipher
        .hash()
        .hmac(&finished_key, &cipher.hash().digest(transcript))
}

pub(crate) fn take<'a>(input: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| TransportError::Tls("tls13: parser overflow".into()))?;
    let out = input
        .get(*pos..end)
        .ok_or_else(|| TransportError::Tls("tls13: truncated input".into()))?;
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
    Ok(read_u24(take(input, pos, 3)?))
}

pub(crate) fn read_u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize
}

pub(crate) fn put_u16(value: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn put_u24(value: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&[(value >> 16) as u8, (value >> 8) as u8, value as u8]);
}

pub(crate) struct Tls13Outcome<S> {
    pub(crate) inner: S,
    pub(crate) server_random: [u8; 32],
    /// RestLS mixes this into the first tagged-record MAC.
    pub(crate) client_finished: Vec<u8>,
    pub(crate) masked_auth: Option<bool>,
    /// `true` when `check_sh` authenticated via ServerHello random and skipped PKI (jls).
    pub(crate) random_authed: bool,
    pub(crate) cipher: CipherSuite,
    pub(crate) client_ap_secret: Zeroizing<Vec<u8>>,
    pub(crate) server_ap_secret: Zeroizing<Vec<u8>>,
}

/// `sent.hello` must match the wire ClientHello hashed into the transcript; `check_sh` returning `true` skips PKI checks (jls).
pub(crate) async fn drive_tls13<S>(
    mut inner: S,
    cfg: &Tls13Config,
    sent: SentClientHello,
    shares: Vec<KeyShare>,
    mask_secret: Option<&[u8; 32]>,
    check_sh: impl Fn(&ParsedServerHello, &[u8]) -> Result<bool>,
) -> Result<Tls13Outcome<S>>
where
    S: Stream,
{
    inner
        .write_all(&wrap_plain_record(wire::TLS_RECORD_HANDSHAKE, &sent.hello)?)
        .await?;
    inner.write_all(&DUMMY_CCS).await?;
    inner.flush().await?;

    let mut transcript = Vec::with_capacity(4096);
    transcript.extend_from_slice(&sent.hello);

    let mut server_ccs = 0u32;
    let server_hello = read_plain_handshake(&mut inner, HS_SERVER_HELLO, &mut server_ccs).await?;
    let parsed = parse_server_hello(&server_hello)?;
    if parsed.session_id != sent.session_id {
        return Err(TransportError::Tls(
            "tls13: server did not echo the session_id".into(),
        ));
    }
    if !sent.ciphers.contains(&parsed.cipher_suite) {
        return Err(TransportError::Tls(format!(
            "tls13: server chose an unoffered cipher suite 0x{:04x}",
            parsed.cipher_suite
        )));
    }
    let random_authed = check_sh(&parsed, &server_hello)?;
    let shared_secret = {
        let share = shares
            .iter()
            .find(|s| s.group == parsed.key_share_group)
            .ok_or_else(|| TransportError::Tls("tls13: unoffered key_share group".into()))?;
        share.agree(&parsed.key_share)?
    };
    drop(shares);
    transcript.extend_from_slice(&server_hello);
    let server_random = parsed.random;

    let cipher = CipherSuite::try_from(parsed.cipher_suite)?;
    let hs = HandshakeKeys::derive(cipher, &shared_secret, &transcript);
    drop(shared_secret);
    let mut server_hs = hs.server;
    let mut client_hs = hs.client;

    let mut handshake_buf: VecDeque<u8> = VecDeque::new();
    let mut flight = ServerFlightGuard::default();
    let mut authed: Option<bool> = None;

    'flight: loop {
        let record = read_record(&mut inner)
            .await?
            .ok_or_else(|| TransportError::Tls("tls13: EOF in server flight".into()))?;
        if record.typ == wire::TLS_RECORD_CHANGE_CIPHER_SPEC {
            server_ccs += 1;
            if server_ccs > MAX_FLIGHT_CCS {
                return Err(TransportError::Tls(
                    "restls: too many CCS records in server flight".into(),
                ));
            }
            continue;
        }
        if record.typ != wire::TLS_RECORD_APPLICATION_DATA {
            return Err(TransportError::Tls(format!(
                "tls13: unexpected record type {} in server flight",
                record.typ
            )));
        }

        if let (None, Some(secret)) = (authed, mask_secret) {
            let mut full = record.header.to_vec();
            full.extend_from_slice(&record.payload);
            // Probe unconditionally on first encrypted record: upstream checks cipher change, not CCS count.
            let (unmasked, _) = wire::unmask_server_auth(&full, secret, &server_random, false);
            let (typ, body) =
                match server_hs.open(&unmasked[..5].try_into().expect("header"), &unmasked[5..]) {
                    Ok((typ, body)) => {
                        authed = Some(true);
                        (typ, body)
                    }
                    Err(_) => {
                        authed = Some(false);
                        server_hs.open(&record.header, &record.payload)?
                    }
                };
            if typ != wire::TLS_RECORD_HANDSHAKE {
                return Err(TransportError::Tls(if authed == Some(true) {
                    "tls13: masked record was not handshake data".into()
                } else {
                    "tls13: unexpected early application data".into()
                }));
            }
            if body.is_empty() {
                return Err(TransportError::Tls("tls13: empty handshake record".into()));
            }
            handshake_buf.extend(body);
        } else {
            let (typ, body) = server_hs.open(&record.header, &record.payload)?;
            if typ != wire::TLS_RECORD_HANDSHAKE {
                return Err(TransportError::Tls(
                    "tls13: unexpected mid-flight record".into(),
                ));
            }
            if body.is_empty() {
                return Err(TransportError::Tls("tls13: empty handshake record".into()));
            }
            handshake_buf.extend(body);
        }
        // Bound reassembly buffer directly so a dribbled oversized message cannot bypass the transcript cap.
        if handshake_buf.len() > MAX_PRE_AUTH_TRANSCRIPT_LEN {
            return Err(TransportError::Tls("tls13: server flight too large".into()));
        }

        while let Some(msg) = pop_handshake_message(&mut handshake_buf) {
            match msg.typ {
                HS_ENCRYPTED_EXTENSIONS | HS_CERTIFICATE | HS_CERTIFICATE_REQUEST => {
                    flight.admit(&mut transcript, &msg)?;
                }
                HS_CERTIFICATE_VERIFY => {
                    flight.admit(&mut transcript, &msg)?;
                    if !random_authed {
                        verify_certificate_verify(
                            cipher,
                            flight.cv_scheme,
                            &flight.cv_signature,
                            &flight.certificates[0],
                            // Transcript hash must exclude the CV itself.
                            &transcript[..transcript.len() - msg.raw.len()],
                        )?;
                    }
                }
                HS_FINISHED => {
                    if !flight.complete() {
                        return Err(TransportError::Tls(
                            "tls13: Finished before complete server flight".into(),
                        ));
                    }
                    // RFC 8446 §5.1: Finished triggers a key change and must end on a record boundary.
                    if !handshake_buf.is_empty() {
                        return Err(TransportError::Tls(
                            "tls13: trailing handshake bytes after Finished".into(),
                        ));
                    }
                    verify_finished(cipher, &hs.server_secret, &transcript, &msg.body)?;
                    transcript.extend_from_slice(&msg.raw);
                    break 'flight;
                }
                _ => {
                    return Err(TransportError::Tls(format!(
                        "tls13: unexpected handshake message {}",
                        msg.typ
                    )));
                }
            }
        }
    }

    if random_authed {
        // Even when PKI checks are skipped, parse every DER cert to match upstream jls failure behavior.
        for der in &flight.certificates {
            boring::x509::X509::from_der(der)
                .map_err(|e| TransportError::Tls(format!("tls13: malformed certificate: {e}")))?;
        }
    } else {
        let name = cfg.cert.verify_name.as_deref().unwrap_or(&cfg.server_name);
        verify_certificate_chain(&cfg.cert, name, &flight.certificates)?;
    }

    let hash = cipher.hash();
    let flight_hash = hash.digest(&transcript);
    let client_ap_secret =
        Zeroizing::new(hash.derive_secret(&hs.master_secret, b"c ap traffic", &flight_hash));
    let server_ap_secret =
        Zeroizing::new(hash.derive_secret(&hs.master_secret, b"s ap traffic", &flight_hash));

    // RFC 8446: empty client Certificate precedes Finished on wire and in transcript.
    if flight.saw_certificate_request {
        let ctx = &flight.cr_context;
        let mut cert_msg = Vec::with_capacity(4 + 4 + ctx.len());
        cert_msg.push(HS_CERTIFICATE);
        put_u24(1 + ctx.len() + 3, &mut cert_msg);
        cert_msg.push(ctx.len() as u8);
        cert_msg.extend_from_slice(ctx);
        cert_msg.extend_from_slice(&[0, 0, 0]);
        transcript.extend_from_slice(&cert_msg);
        let sealed = client_hs.seal(wire::TLS_RECORD_HANDSHAKE, &cert_msg)?;
        inner.write_all(&sealed).await?;
    }
    let fin = Zeroizing::new(finished_verify_data(cipher, &hs.client_secret, &transcript));
    let mut fin_msg = Zeroizing::new(Vec::with_capacity(4 + fin.len()));
    fin_msg.push(HS_FINISHED);
    put_u24(fin.len(), &mut fin_msg);
    fin_msg.extend_from_slice(&fin);
    let client_finished = client_hs.seal(wire::TLS_RECORD_HANDSHAKE, &fin_msg)?;
    inner.write_all(&client_finished).await?;
    inner.flush().await?;
    tracing::debug!(
        kex = tls13_group_name(parsed.key_share_group),
        cipher_suite = format_args!("0x{:04x}", parsed.cipher_suite),
        "tls13 handshake complete"
    );

    Ok(Tls13Outcome {
        inner,
        server_random,
        client_finished,
        masked_auth: authed,
        random_authed,
        cipher,
        client_ap_secret,
        server_ap_secret,
    })
}

pub(crate) async fn dial<S>(
    inner: S,
    cfg: &Tls13Config,
    secret: &[u8; 32],
) -> Result<RestlsUpgraded<S>>
where
    S: Stream,
{
    let shares = hybrid_client_shares()?;
    let client_random: [u8; 32] = rand::random();
    let sent = build_restls_client_hello(cfg, &client_random, &shares, secret)?;

    let out = drive_tls13(inner, cfg, sent, shares, Some(secret), |_, _| Ok(false)).await?;
    debug_assert!(!out.random_authed);

    Ok(RestlsUpgraded {
        inner: out.inner,
        server_random: out.server_random,
        client_finished: Some(out.client_finished),
        authed: out.masked_auth.unwrap_or(false),
        cover_read: Some(Box::new(RecordKey::new(out.cipher, &out.server_ap_secret))),
        cover_write: Some(Box::new(RecordKey::new(out.cipher, &out.client_ap_secret))),
        tls12_gcm: false,
        gcm_ctr_disabled: false,
        gcm_next_seq: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_share_agrees_with_boringssl_encapsulation() {
        let share = KeyShare::generate(GROUP_X25519_MLKEM768).expect("hybrid share");
        let ek_len = boring::mlkem::Algorithm::MlKem768.public_key_bytes();
        assert_eq!(share.group, GROUP_X25519_MLKEM768);
        assert_eq!(share.public.len(), ek_len + 32);
        let encapsulated = boring::mlkem::MlKemPublicKey::from_slice(
            boring::mlkem::Algorithm::MlKem768,
            &share.public[..ek_len],
        )
        .expect("encapsulation key")
        .encapsulate()
        .expect("encapsulate");
        let (ciphertext, mlkem_secret) = encapsulated;
        let (server_private, server_public) = x25519_keypair();
        let mut peer = ciphertext;
        peer.extend_from_slice(&server_public);
        let agreed = share.agree(&peer).expect("hybrid agree");
        assert_eq!(&agreed[..mlkem_secret.len()], &mlkem_secret);
        let client_x: [u8; 32] = share.public[ek_len..].try_into().expect("x25519 suffix");
        assert_eq!(
            &agreed[mlkem_secret.len()..],
            &*x25519_shared(&server_private, client_x).expect("x25519")
        );
        assert!(share.agree(&peer[..peer.len() - 1]).is_err());
    }

    #[test]
    fn cv_schemes_are_offered_minus_v15() {
        for s in TLS13_CV_SCHEMES {
            assert!(SIG_ALGS.contains(&s), "{s:#06x} gated but never offered");
        }
        assert!(!TLS13_CV_SCHEMES.contains(&0x0401));
        assert!(!TLS13_CV_SCHEMES.contains(&0x0501));
        assert_eq!(TLS13_CV_SCHEMES.len(), SIG_ALGS.len() - 2);
    }

    #[test]
    fn build_client_hello_hybrid_never_reallocates() {
        let shares = hybrid_client_shares().expect("hybrid client shares");
        let random = [0x42u8; 32];
        let sid = [0x11u8; 32];
        for (alpn, ticket) in [(&["h2", "http/1.1"][..], true), (&[][..], false)] {
            let sent = build_client_hello(
                "cover.example.com",
                &random,
                &sid,
                &RESTLS_CIPHERS,
                alpn,
                ticket,
                &shares,
            )
            .expect("build hybrid client hello");
            assert_eq!(sent.hello.len(), sent.hello.capacity());
            assert!(sent.hello.len() > 1500);
        }
        assert!(server_name_ext(&"a".repeat(usize::from(u16::MAX) - 4)).is_err());
        let proto = "a".repeat(255);
        let protos = vec![proto.as_str(); 260];
        assert!(alpn_ext(&protos).is_err());
    }

    #[test]
    fn verify_signature_binds_scheme_to_key_type_and_empty_name_rejected() {
        let rsa = boring::rsa::Rsa::generate(2048).unwrap();
        let pkey = boring::pkey::PKey::from_rsa(rsa).unwrap();
        let mut x509 = boring::x509::X509Builder::new().unwrap();
        x509.set_version(2).unwrap();
        let serial = boring::bn::BigNum::from_u32(1)
            .unwrap()
            .to_asn1_integer()
            .unwrap();
        x509.set_serial_number(&serial).unwrap();
        x509.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509.set_not_before(&nb).unwrap();
        x509.set_not_after(&na).unwrap();
        x509.sign(&pkey, boring::hash::MessageDigest::sha256())
            .unwrap();
        let der = x509.build().to_der().unwrap();

        let err = verify_signature(0x0403, &[0u8; 256], b"transcript", &der).unwrap_err();
        assert!(
            err.to_string().contains("requires an EC key"),
            "unexpected error: {err}"
        );

        let err = verify_certificate_chain(&CertPolicy::default(), "", &[der]).unwrap_err();
        assert!(
            err.to_string().contains("missing server name"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn verify_signature_ed25519_oneshot_round_trip() {
        let pkey = boring::pkey::PKey::generate(boring::pkey::Id::ED25519).unwrap();
        let issuer_key =
            boring::pkey::PKey::from_rsa(boring::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut x509 = boring::x509::X509Builder::new().unwrap();
        x509.set_version(2).unwrap();
        let serial = boring::bn::BigNum::from_u32(2)
            .unwrap()
            .to_asn1_integer()
            .unwrap();
        x509.set_serial_number(&serial).unwrap();
        x509.set_pubkey(&pkey).unwrap();
        let nb = boring::asn1::Asn1Time::days_from_now(0).unwrap();
        let na = boring::asn1::Asn1Time::days_from_now(1).unwrap();
        x509.set_not_before(&nb).unwrap();
        x509.set_not_after(&na).unwrap();
        x509.sign(&issuer_key, boring::hash::MessageDigest::sha256())
            .unwrap();
        let der = x509.build().to_der().unwrap();

        let msg = b"TLS 1.3 ed25519 transcript";
        let mut signer = boring::sign::Signer::new_without_digest(&pkey).unwrap();
        let mut sig = signer.sign_oneshot_to_vec(msg).unwrap();
        verify_signature(0x0807, &sig, msg, &der).expect("valid Ed25519 signature must pass");
        sig[0] ^= 0xff;
        assert!(
            verify_signature(0x0807, &sig, msg, &der).is_err(),
            "tampered Ed25519 signature must fail"
        );
    }

    #[test]
    fn ip_literal_omits_sni_and_empty_alpn_rejected() {
        let shares = hybrid_client_shares().unwrap();
        let random = [0x42u8; 32];
        let sid = [0x11u8; 32];
        for ip in ["1.1.1.1", "2001:db8::1", "[2001:db8::1]"] {
            assert!(sni_hostname(ip).is_none());
            let sent =
                build_client_hello(ip, &random, &sid, &RESTLS_CIPHERS, &["h2"], true, &shares)
                    .unwrap();
            assert_eq!(sent.hello.len(), sent.hello.capacity());
            assert!(
                !sent.hello.windows(ip.len()).any(|w| w == ip.as_bytes()),
                "IP literal {ip} must not appear in ClientHello SNI"
            );
        }
        assert!(build_client_hello(
            "example.com",
            &random,
            &sid,
            &RESTLS_CIPHERS,
            &[""],
            true,
            &shares,
        )
        .is_err());
        assert!(alpn_ext(&[""]).is_err());
        assert!(wrap_plain_record(
            wire::TLS_RECORD_HANDSHAKE,
            &vec![0u8; wire::MAX_PLAINTEXT + 1]
        )
        .is_err());
    }

    #[tokio::test]
    async fn read_plain_handshake_rejects_empty_record() {
        let (mut client, mut server) = tokio::io::duplex(64);
        server
            .write_all(&[wire::TLS_RECORD_HANDSHAKE, 0x03, 0x03, 0x00, 0x00])
            .await
            .unwrap();
        let mut ccs = 0;
        let err = read_plain_handshake(&mut client, HS_SERVER_HELLO, &mut ccs)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("empty handshake record"), "{err}");
    }

    #[test]
    fn record_key_rejects_sequence_overflow() {
        let mut key = RecordKey::new(CipherSuite::Aes128GcmSha256, &[7u8; 32]);
        key.seq = u64::MAX;
        assert!(key.seal(wire::TLS_RECORD_APPLICATION_DATA, b"x").is_err());
        assert!(key
            .open(
                &[wire::TLS_RECORD_APPLICATION_DATA, 0x03, 0x03, 0, 16],
                &[0u8; 16]
            )
            .is_err());
    }
}
