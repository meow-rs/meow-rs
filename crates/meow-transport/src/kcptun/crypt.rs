use std::io;

use cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit};

/// Fixed kcp-go CFB IV (first `block_size` bytes used per cipher).
const INITIAL_VECTOR: [u8; 16] = [
    167, 115, 79, 156, 18, 172, 27, 1, 164, 21, 242, 193, 252, 120, 230, 107,
];

const SALT_XOR: &[u8] = b"sH3CIVoF#rWLtJo6";

pub(crate) const KDF_SALT: &[u8] = b"kcp-go";

const KDF_ROUNDS: u32 = 4096;

pub(crate) const NONCE_SIZE: usize = 16;

pub(crate) const CRC_SIZE: usize = 4;

pub(crate) const CRYPT_HEADER_SIZE: usize = NONCE_SIZE + CRC_SIZE;

const GCM_NONCE_SIZE: usize = 12;

pub(crate) const MTU_LIMIT: usize = 1500;

fn session_key(key: &[u8]) -> [u8; 32] {
    let mut pass = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(key, KDF_SALT, KDF_ROUNDS, &mut pass);
    pass
}

/// CFB only ever calls `encrypt_block` (decryption keystream is still `E(ct)`).
pub(crate) trait BlockCipher: Send + Sync {
    fn block_size(&self) -> usize;
    fn encrypt_block(&self, block: &mut [u8]);
}

struct Blk<C>(C);

impl<C> BlockCipher for Blk<C>
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + BlockSizeUser + Send + Sync,
{
    fn block_size(&self) -> usize {
        C::block_size()
    }
    fn encrypt_block(&self, block: &mut [u8]) {
        self.0.encrypt_block(block.try_into().expect("block size"));
    }
}

/// kcp-go full-block CFB (all supported ciphers have `block_size <= 16`).
fn cfb(c: &dyn BlockCipher, buf: &mut [u8], decrypt: bool) {
    let bs = c.block_size();
    debug_assert!(bs <= INITIAL_VECTOR.len());
    let mut tbl = [0u8; 16];
    tbl[..bs].copy_from_slice(&INITIAL_VECTOR[..bs]);
    c.encrypt_block(&mut tbl[..bs]);
    let mut off = 0;
    while off + bs <= buf.len() {
        let block = &mut buf[off..off + bs];
        if decrypt {
            let mut ct = [0u8; 16];
            ct[..bs].copy_from_slice(block);
            for (b, t) in block.iter_mut().zip(&tbl[..bs]) {
                *b ^= *t;
            }
            c.encrypt_block(&mut ct[..bs]);
            tbl[..bs].copy_from_slice(&ct[..bs]);
        } else {
            for (b, t) in block.iter_mut().zip(&tbl[..bs]) {
                *b ^= *t;
            }
            tbl[..bs].copy_from_slice(block);
            c.encrypt_block(&mut tbl[..bs]);
        }
        off += bs;
    }
    for (b, t) in buf[off..].iter_mut().zip(&tbl[..bs]) {
        *b ^= *t;
    }
}

/// 16-round TEA (no RustCrypto crate).
struct Tea16 {
    k: [u32; 4],
}

impl Tea16 {
    const DELTA: u32 = 0x9E37_79B9;
    /// x/crypto counts half-rounds, so 16 rounds = 8 Feistel pairs.
    const PAIRS: u32 = 8;

    fn new(key: &[u8; 16]) -> Self {
        let k: Vec<u32> = key
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_be_bytes)
            .collect();
        Self {
            k: [k[0], k[1], k[2], k[3]],
        }
    }

    fn encrypt(&self, block: &mut [u8; 8]) {
        let (mut v0, mut v1) = (
            u32::from_be_bytes(block[..4].try_into().unwrap()),
            u32::from_be_bytes(block[4..].try_into().unwrap()),
        );
        let [k0, k1, k2, k3] = self.k;
        let mut sum = 0u32;
        for _ in 0..Self::PAIRS {
            sum = sum.wrapping_add(Self::DELTA);
            v0 = v0.wrapping_add(
                ((v1 << 4).wrapping_add(k0)) ^ v1.wrapping_add(sum) ^ ((v1 >> 5).wrapping_add(k1)),
            );
            v1 = v1.wrapping_add(
                ((v0 << 4).wrapping_add(k2)) ^ v0.wrapping_add(sum) ^ ((v0 >> 5).wrapping_add(k3)),
            );
        }
        block[..4].copy_from_slice(&v0.to_be_bytes());
        block[4..].copy_from_slice(&v1.to_be_bytes());
    }
}

impl BlockCipher for Tea16 {
    fn block_size(&self) -> usize {
        8
    }
    fn encrypt_block(&self, block: &mut [u8]) {
        self.encrypt(block.try_into().unwrap());
    }
}

/// Big-endian XTEA (64 half-rounds); RustCrypto's `xtea` is little-endian.
struct Xtea {
    k: [u32; 4],
}

impl Xtea {
    const DELTA: u32 = 0x9E37_79B9;
    const PAIRS: u32 = 32;

    fn new(key: &[u8; 16]) -> Self {
        let k: Vec<u32> = key
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_be_bytes)
            .collect();
        Self {
            k: [k[0], k[1], k[2], k[3]],
        }
    }

    fn encrypt(&self, block: &mut [u8; 8]) {
        let (mut v0, mut v1) = (
            u32::from_be_bytes(block[..4].try_into().unwrap()),
            u32::from_be_bytes(block[4..].try_into().unwrap()),
        );
        let k = self.k;
        let mut sum = 0u32;
        for _ in 0..Self::PAIRS {
            v0 = v0.wrapping_add(
                ((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1) ^ sum.wrapping_add(k[(sum & 3) as usize]),
            );
            sum = sum.wrapping_add(Self::DELTA);
            v1 = v1.wrapping_add(
                ((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0)
                    ^ sum.wrapping_add(k[((sum >> 11) & 3) as usize]),
            );
        }
        block[..4].copy_from_slice(&v0.to_be_bytes());
        block[4..].copy_from_slice(&v1.to_be_bytes());
    }
}

impl BlockCipher for Xtea {
    fn block_size(&self) -> usize {
        8
    }
    fn encrypt_block(&self, block: &mut [u8]) {
        self.encrypt(block.try_into().unwrap());
    }
}

pub(crate) enum Crypt {
    /// Raw KCP datagrams, no envelope or integrity tag.
    Null,
    /// Nonce + CRC32 envelope with no cipher transform.
    None,
    Xor(Vec<u8>),
    /// Bytes 0..8 are the Salsa20 nonce in the clear; bytes 8.. are XORed.
    Salsa20(Box<cipher::Key<salsa20::Salsa20>>),
    Cfb(Box<dyn BlockCipher>),
    /// `nonce(12) || AES-128-GCM(payload)` (GCM tag replaces CRC32).
    AesGcm(Box<aes_gcm11::Aes128Gcm>),
}

impl Crypt {
    pub(crate) fn new(name: &str, key: &[u8]) -> io::Result<Self> {
        let pass = session_key(key);
        Ok(match name {
            "null" => Self::Null,
            "tea" => Self::Cfb(Box::new(Tea16::new(pass[..16].try_into().unwrap()))),
            "xor" => {
                // Re-derive XOR table from the session key (not raw key) per upstream.
                let mut tbl = vec![0u8; MTU_LIMIT];
                pbkdf2::pbkdf2_hmac::<sha1::Sha1>(&pass, SALT_XOR, 32, &mut tbl);
                Self::Xor(tbl)
            }
            "none" => Self::None,
            "aes-128" => Self::Cfb(Box::new(Blk(
                aes::Aes128::new_from_slice(&pass[..16]).expect("aes-128 key")
            ))),
            "aes-192" => Self::Cfb(Box::new(Blk(
                aes::Aes192::new_from_slice(&pass[..24]).expect("aes-192 key")
            ))),
            "blowfish" => Self::Cfb(Box::new(Blk(
                blowfish::Blowfish::<byteorder::BigEndian>::new_from_slice(&pass)
                    .expect("blowfish accepts 32B keys"),
            ))),
            "twofish" => Self::Cfb(Box::new(Blk(
                twofish::Twofish::new_from_slice(&pass).expect("twofish accepts 32B keys")
            ))),
            "cast5" => Self::Cfb(Box::new(Blk(
                cast5::Cast5::new_from_slice(&pass[..16]).expect("cast5 accepts 16B keys")
            ))),
            "3des" => Self::Cfb(Box::new(Blk(
                des::TdesEde3::new_from_slice(&pass[..24]).expect("3des accepts 24B keys")
            ))),
            "xtea" => Self::Cfb(Box::new(Xtea::new(pass[..16].try_into().unwrap()))),
            "salsa20" => Self::Salsa20(Box::new(Array::from(pass))),
            "aes-128-gcm" => Self::AesGcm(Box::new(
                aes_gcm11::Aes128Gcm::new_from_slice(&pass[..16]).expect("aes-128-gcm key"),
            )),
            // Refuse `sm4` rather than silently falling back to AES-256.
            "sm4" => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "kcptun: crypt=sm4 is not supported by this build",
                ));
            }
            // Upstream maps unknown crypt names to AES-256-CFB.
            _ => Self::Cfb(Box::new(Blk(
                aes::Aes256::new_from_slice(&pass).expect("aes-256 key")
            ))),
        })
    }

    pub(crate) fn header_size(&self) -> usize {
        match self {
            Self::Null => 0,
            Self::AesGcm(_) => GCM_NONCE_SIZE,
            _ => CRYPT_HEADER_SIZE,
        }
    }

    /// AEAD tag tail appended by `seal` (excluded from `header_size()`).
    pub(crate) fn aead_overhead(&self) -> usize {
        match self {
            Self::AesGcm(_) => 16,
            _ => 0,
        }
    }

    /// Seals in place; `buf` must start with `header_size()` scratch bytes.
    pub(crate) fn seal(&self, buf: &mut Vec<u8>) {
        match self {
            Self::Null => {}
            Self::AesGcm(aead) => {
                use aes_gcm11::aead::AeadInOut;
                use rand::RngCore;

                debug_assert!(buf.len() >= GCM_NONCE_SIZE);
                let mut nonce = [0u8; GCM_NONCE_SIZE];
                rand::rng().fill_bytes(&mut nonce);
                buf[..GCM_NONCE_SIZE].copy_from_slice(&nonce);
                let tag = aead
                    .encrypt_inout_detached(
                        (&nonce[..]).try_into().expect("96-bit gcm nonce"),
                        &[],
                        (&mut buf[GCM_NONCE_SIZE..]).into(),
                    )
                    .expect("gcm seal is infallible");
                buf.extend_from_slice(tag.as_slice());
            }
            _ => {
                use rand::RngCore;
                rand::rng().fill_bytes(&mut buf[..NONCE_SIZE]);
                let sum = crc32fast::hash(&buf[CRYPT_HEADER_SIZE..]);
                buf[NONCE_SIZE..CRYPT_HEADER_SIZE].copy_from_slice(&sum.to_le_bytes());
                self.transform(buf, false);
            }
        }
    }

    pub(crate) fn open_in_place(&self, buf: &mut [u8]) -> io::Result<std::ops::Range<usize>> {
        match self {
            Self::Null => Ok(0..buf.len()),
            Self::AesGcm(aead) => {
                use aes_gcm11::aead::AeadInOut;

                if buf.len() < GCM_NONCE_SIZE + 16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kcp: short aead packet",
                    ));
                }
                let ct_end = buf.len() - 16;
                let mut nonce_bytes = [0u8; GCM_NONCE_SIZE];
                nonce_bytes.copy_from_slice(&buf[..GCM_NONCE_SIZE]);
                let mut tag_bytes = [0u8; 16];
                tag_bytes.copy_from_slice(&buf[ct_end..]);
                let nonce: &aes_gcm11::Nonce<aes_gcm11::aead::consts::U12> =
                    (&nonce_bytes[..]).try_into().expect("96-bit gcm nonce");
                let tag = aes_gcm11::Tag::from(tag_bytes);
                aead.decrypt_inout_detached(
                    nonce,
                    &[],
                    (&mut buf[GCM_NONCE_SIZE..ct_end]).into(),
                    &tag,
                )
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "kcp: gcm open"))?;
                Ok(GCM_NONCE_SIZE..ct_end)
            }
            _ => {
                if buf.len() < CRYPT_HEADER_SIZE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kcp: short crypted packet",
                    ));
                }
                self.transform(buf, true);
                let stored =
                    u32::from_le_bytes(buf[NONCE_SIZE..CRYPT_HEADER_SIZE].try_into().unwrap());
                if stored != crc32fast::hash(&buf[CRYPT_HEADER_SIZE..]) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kcp: packet crc mismatch",
                    ));
                }
                Ok(CRYPT_HEADER_SIZE..buf.len())
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn open(&self, buf: &mut Vec<u8>) -> io::Result<()> {
        let range = self.open_in_place(buf)?;
        let len = range.len();
        buf.copy_within(range, 0);
        buf.truncate(len);
        Ok(())
    }

    fn transform(&self, buf: &mut [u8], decrypt: bool) {
        match self {
            Self::Null | Self::None => {}
            Self::Xor(tbl) => {
                // Upstream stops XOR at MTU_LIMIT; oversized tail stays untouched (fails CRC).
                for (b, t) in buf.iter_mut().take(MTU_LIMIT).zip(tbl.iter()) {
                    *b ^= *t;
                }
            }
            Self::Salsa20(key) => {
                use cipher::{KeyIvInit, StreamCipher};
                if buf.len() < 8 {
                    return;
                }
                let nonce: &salsa20::Nonce = (&buf[..8]).try_into().expect("salsa20 nonce");
                let mut cipher = salsa20::Salsa20::new(key.as_ref(), nonce);
                cipher.apply_keystream(&mut buf[8..]);
            }
            Self::Cfb(c) => cfb(&**c, buf, decrypt),
            Self::AesGcm(_) => unreachable!("aead path bypasses transform"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(name: &str, key: &[u8], payload: &[u8]) {
        let crypt = Crypt::new(name, key).unwrap();
        let mut buf = vec![0u8; crypt.header_size()];
        buf.extend_from_slice(payload);
        crypt.seal(&mut buf);
        let wire = buf.clone();
        crypt
            .open(&mut buf)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(buf, payload, "cipher {name} left {buf:?}");
        if name != "null" {
            let mut again = vec![0u8; crypt.header_size()];
            again.extend_from_slice(payload);
            crypt.seal(&mut again);
            assert_ne!(again, wire, "{name} reused its nonce");
        }
    }

    #[test]
    fn all_crypts_roundtrip() {
        let payload = b"kcptun wire compat \x00\xff with binary \xf0\x9f";
        for name in [
            "null",
            "none",
            "xor",
            "aes",
            "aes-256",
            "aes-128",
            "aes-192",
            "aes-128-gcm",
            "salsa20",
            "blowfish",
            "cast5",
            "3des",
            "twofish",
            "xtea",
            "tea",
            "unknown-name-maps-to-aes-256",
        ] {
            roundtrip(name, b"it's a secrect", payload);
            roundtrip(name, b"it's a secrect", b"");
            roundtrip(name, b"it's a secrect", b"odd!");
        }
    }

    #[test]
    fn crc_and_gcm_detect_tamper() {
        for name in ["aes", "none", "xor", "salsa20", "aes-128-gcm"] {
            let crypt = Crypt::new(name, b"it's a secrect").unwrap();
            let mut buf = vec![0u8; crypt.header_size()];
            buf.extend_from_slice(b"payload bytes");
            crypt.seal(&mut buf);
            let last = buf.len() - 1;
            buf[last] ^= 0x80;
            assert!(
                crypt.open(&mut buf).is_err(),
                "{name} accepted tampered packet"
            );
        }
        let crypt = Crypt::new("null", b"key").unwrap();
        let mut buf = b"payload".to_vec();
        crypt.seal(&mut buf);
        buf[0] ^= 1;
        crypt.open(&mut buf).unwrap();
    }

    #[test]
    fn short_packet_rejected() {
        for name in ["aes", "none", "xor", "aes-128-gcm"] {
            let crypt = Crypt::new(name, b"it's a secrect").unwrap();
            assert!(crypt.open(&mut vec![0u8; 3]).is_err(), "{name}");
        }
    }

    /// Byte-exact x/crypto test vectors for in-tree TEA/XTEA.
    #[test]
    fn in_tree_ciphers_match_go_vectors() {
        let key: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let mut blk = [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48];
        Tea16::new(&key).encrypt(&mut blk);
        assert_eq!(blk, [0x1c, 0x5f, 0x50, 0xd6, 0xf3, 0xd8, 0xed, 0xb9]);
        let mut blk = [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48];
        Xtea::new(&key).encrypt(&mut blk);
        assert_eq!(blk, [0x49, 0x7d, 0xf3, 0xd0, 0x72, 0x61, 0x2c, 0xb5]);

        let key2: [u8; 16] = [
            0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        let mut blk2 = [0xff, 0x00, 0xaa, 0x55, 0x12, 0x34, 0x56, 0x78];
        Tea16::new(&key2).encrypt(&mut blk2);
        assert_eq!(blk2, [0x1c, 0xc6, 0x86, 0xa3, 0x64, 0xb0, 0x6b, 0xec]);
        let mut blk2 = [0xff, 0x00, 0xaa, 0x55, 0x12, 0x34, 0x56, 0x78];
        Xtea::new(&key2).encrypt(&mut blk2);
        assert_eq!(blk2, [0x2f, 0x53, 0x4f, 0x95, 0x6f, 0xd1, 0x2a, 0x7a]);
    }

    #[test]
    fn xor_table_matches_go_pbkdf2() {
        let Crypt::Xor(tbl) = Crypt::new("xor", b"it's a secrect").unwrap() else {
            panic!("xor must build the Xor variant");
        };
        assert_eq!(tbl.len(), 1500, "table must cover the MTU limit");
        let head: [u8; 32] = tbl[..32].try_into().unwrap();
        assert_eq!(
            head,
            [
                0x0f, 0xfe, 0x89, 0x87, 0xad, 0x94, 0x75, 0x71, 0x54, 0x79, 0x1b, 0xc8, 0xfa, 0x01,
                0xb6, 0x2c, 0x6b, 0xce, 0x01, 0x06, 0xb2, 0x95, 0x40, 0x13, 0xcd, 0x52, 0x3f, 0xbc,
                0x1f, 0x7a, 0xac, 0x8c,
            ]
        );
        let tail: [u8; 16] = tbl[1484..].try_into().unwrap();
        assert_eq!(
            tail,
            [
                0xdf, 0x44, 0x60, 0x78, 0x71, 0xb1, 0x9a, 0x36, 0x2f, 0x76, 0x40, 0xdb, 0x6a, 0x16,
                0x01, 0x14,
            ]
        );
    }

    #[test]
    fn sm4_hard_errors() {
        match Crypt::new("sm4", b"key") {
            Err(e) => assert!(e.to_string().contains("sm4"), "{e}"),
            Ok(_) => panic!("sm4 must not map to AES"),
        }
    }

    #[test]
    fn wrong_key_fails_envelope() {
        for name in [
            "aes",
            "aes-128",
            "aes-192",
            "aes-128-gcm",
            "salsa20",
            "blowfish",
            "cast5",
            "3des",
            "twofish",
            "xtea",
            "tea",
            "xor",
        ] {
            let sealer = Crypt::new(name, b"it's a secrect").unwrap();
            let mut buf = vec![0u8; sealer.header_size()];
            buf.extend_from_slice(b"payload bytes");
            sealer.seal(&mut buf);
            let opener = Crypt::new(name, b"a different key").unwrap();
            assert!(
                opener.open(&mut buf).is_err(),
                "{name} opened a packet sealed under another key"
            );
        }
    }
}
