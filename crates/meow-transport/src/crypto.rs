#![allow(
    dead_code,
    reason = "shared BoringSSL primitives are consumed across optional transport features"
)]

use std::os::raw::c_uint;

use boring::aead::{AeadCtx, Algorithm};
use boring::error::ErrorStack;
use boring::hash::MessageDigest;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub(crate) struct AeadKey {
    ctx: AeadCtx,
}

impl AeadKey {
    pub(crate) fn aes_128_gcm(key: &[u8]) -> Self {
        let alg = Algorithm::aes_128_gcm();
        Self {
            ctx: AeadCtx::new_default_tag(&alg, key).expect("16-byte AES-128-GCM key"),
        }
    }

    pub(crate) fn aes_256_gcm(key: &[u8]) -> Self {
        let alg = Algorithm::aes_256_gcm();
        Self {
            ctx: AeadCtx::new_default_tag(&alg, key).expect("32-byte AES-256-GCM key"),
        }
    }

    pub(crate) fn chacha20_poly1305(key: &[u8]) -> Self {
        let alg = Algorithm::chacha20_poly1305();
        Self {
            ctx: AeadCtx::new_default_tag(&alg, key).expect("32-byte ChaCha20-Poly1305 key"),
        }
    }

    pub(crate) fn xchacha20_poly1305(key: &[u8]) -> Self {
        let alg = Algorithm::xchacha20_poly1305();
        Self {
            ctx: AeadCtx::new_default_tag(&alg, key).expect("32-byte XChaCha20-Poly1305 key"),
        }
    }

    pub(crate) fn seal_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; 16], ErrorStack> {
        let mut tag = [0u8; 16];
        self.ctx.seal_in_place(nonce, data, &mut tag, aad)?;
        Ok(tag)
    }

    pub(crate) fn open_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), ErrorStack> {
        self.ctx.open_in_place(nonce, data, tag, aad)
    }

    pub(crate) fn seal_detached_24(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; 16], ErrorStack> {
        let mut tag = [0u8; 16];
        self.ctx.seal_in_place(nonce, data, &mut tag, aad)?;
        Ok(tag)
    }

    pub(crate) fn open_detached_24(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), ErrorStack> {
        self.ctx.open_in_place(nonce, data, tag, aad)
    }
}

pub(crate) fn x25519_public_from_private(private: &[u8; 32]) -> [u8; 32] {
    let mut public = [0u8; 32];
    // SAFETY: `boring` 5.2 does not expose raw 32-byte X25519 scalar operations without
    // `EVP_PKEY` heap allocation; both slices are 32-byte stack arrays and BoringSSL's
    // `X25519_public_from_private` never mutates the thread-local error queue.
    unsafe {
        boring_sys::X25519_public_from_private(public.as_mut_ptr(), private.as_ptr());
    }
    public
}

pub(crate) fn x25519_dh(private: &[u8; 32], peer_public: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    // SAFETY: all three pointers reference disjoint 32-byte arrays; BoringSSL's `X25519`
    // returns `0` on an all-zero shared secret without pushing to the OpenSSL error queue.
    let rc =
        unsafe { boring_sys::X25519(out.as_mut_ptr(), private.as_ptr(), peer_public.as_ptr()) };
    if rc != 1 || bool::from(out.ct_eq(&[0u8; 32])) {
        return None;
    }
    Some(out)
}

pub(crate) fn pbkdf2_hmac_sha1(pass: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
    boring::pkcs5::pbkdf2_hmac(pass, salt, rounds as usize, MessageDigest::sha1(), out)
        .expect("BoringSSL PBKDF2-HMAC-SHA1");
}

pub(crate) fn md5(data: &[u8]) -> [u8; 16] {
    let digest = boring::hash::hash(MessageDigest::md5(), data).expect("BoringSSL MD5");
    digest.as_ref().try_into().expect("16-byte MD5 digest")
}

pub(crate) fn md5_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = md5(data);
    let mut out = [0u8; 32];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    String::from_utf8(out.to_vec()).expect("lowercase hex is valid ASCII")
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = boring::hash::hash(MessageDigest::sha256(), data).expect("BoringSSL SHA-256");
    digest.as_ref().try_into().expect("32-byte SHA-256 digest")
}

pub(crate) struct AesEcb {
    key: boring_sys::AES_KEY,
}

impl AesEcb {
    pub(crate) fn new(key: &[u8]) -> Self {
        assert!(
            matches!(key.len(), 16 | 24 | 32),
            "AES key must be 16, 24, or 32 bytes"
        );
        let mut aes_key = boring_sys::AES_KEY {
            rd_key: [0u32; 60],
            rounds: 0,
        };
        // SAFETY: `key.len()` is validated to 128/192/256 bits and `aes_key` is initialized.
        let rc = unsafe {
            boring_sys::AES_set_encrypt_key(key.as_ptr(), (key.len() * 8) as c_uint, &mut aes_key)
        };
        assert_eq!(rc, 0, "AES_set_encrypt_key failed");
        Self { key: aes_key }
    }

    #[inline]
    pub(crate) fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut out = [0u8; 16];
        // SAFETY: `block` and `out` are disjoint 16-byte buffers and `self.key` is initialized.
        unsafe {
            boring_sys::AES_encrypt(block.as_ptr(), out.as_mut_ptr(), &self.key);
        }
        *block = out;
    }
}

impl Drop for AesEcb {
    fn drop(&mut self) {
        self.key.rd_key.zeroize();
        self.key.rounds.zeroize();
    }
}

pub(crate) struct TdesEde3 {
    ks1: boring_sys::DES_key_schedule,
    ks2: boring_sys::DES_key_schedule,
    ks3: boring_sys::DES_key_schedule,
}

impl TdesEde3 {
    pub(crate) fn new(key: &[u8; 24]) -> Self {
        fn schedule(subkey: &[u8]) -> boring_sys::DES_key_schedule {
            let mut cblock = boring_sys::DES_cblock { bytes: [0u8; 8] };
            cblock.bytes.copy_from_slice(subkey);
            let mut ks = boring_sys::DES_key_schedule::default();
            // SAFETY: `cblock` and `ks` are valid stack structs; unchecked schedule matches
            // Go `crypto/des.NewTripleDESCipher` and RustCrypto `TdesEde3` on PBKDF2-derived keys.
            unsafe {
                boring_sys::DES_set_key_unchecked(&cblock, &mut ks);
            }
            cblock.bytes.zeroize();
            ks
        }

        Self {
            ks1: schedule(&key[0..8]),
            ks2: schedule(&key[8..16]),
            ks3: schedule(&key[16..24]),
        }
    }

    #[inline]
    pub(crate) fn encrypt_block(&self, block: &mut [u8; 8]) {
        let input = boring_sys::DES_cblock { bytes: *block };
        let mut output = boring_sys::DES_cblock { bytes: [0u8; 8] };
        // SAFETY: `input`, `output`, and the three key schedules are valid initialized structs.
        unsafe {
            boring_sys::DES_ecb3_encrypt(
                &input,
                &mut output,
                &self.ks1,
                &self.ks2,
                &self.ks3,
                boring_sys::DES_ENCRYPT,
            );
        }
        *block = output.bytes;
    }
}

impl Drop for TdesEde3 {
    fn drop(&mut self) {
        for ks in [&mut self.ks1, &mut self.ks2, &mut self.ks3] {
            for pair in &mut ks.subkeys {
                pair.zeroize();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{AeadInPlace, KeyInit};

    #[test]
    fn aead_keys_interoperate_with_reference_oracles() {
        let nonce = [0x42u8; 12];
        let aad = b"associated-header";

        let k128 = [0x11u8; 16];
        let aead128 = AeadKey::aes_128_gcm(&k128);
        let mut buf = b"aes-128-gcm payload".to_vec();
        let tag = aead128.seal_detached(&nonce, aad, &mut buf).unwrap();
        let ref128 = aes_gcm::Aes128Gcm::new_from_slice(&k128).unwrap();
        let mut check = buf.clone();
        ref128
            .decrypt_in_place_detached(
                aes_gcm::Nonce::from_slice(&nonce),
                aad,
                &mut check,
                aes_gcm::Tag::from_slice(&tag),
            )
            .unwrap();
        assert_eq!(check, b"aes-128-gcm payload");
        aead128.open_detached(&nonce, aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, b"aes-128-gcm payload");

        let k256 = [0x22u8; 32];
        let aead256 = AeadKey::aes_256_gcm(&k256);
        let mut buf = b"aes-256-gcm payload".to_vec();
        let tag = aead256.seal_detached(&nonce, aad, &mut buf).unwrap();
        let ref256 = aes_gcm::Aes256Gcm::new_from_slice(&k256).unwrap();
        let mut check = buf.clone();
        ref256
            .decrypt_in_place_detached(
                aes_gcm::Nonce::from_slice(&nonce),
                aad,
                &mut check,
                aes_gcm::Tag::from_slice(&tag),
            )
            .unwrap();
        assert_eq!(check, b"aes-256-gcm payload");

        let kchacha = [0x33u8; 32];
        let aead_cc = AeadKey::chacha20_poly1305(&kchacha);
        let mut buf = b"chacha20-poly1305 payload".to_vec();
        let tag = aead_cc.seal_detached(&nonce, aad, &mut buf).unwrap();
        let ref_cc = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&kchacha).unwrap();
        let mut check = buf.clone();
        ref_cc
            .decrypt_in_place_detached(
                chacha20poly1305::Nonce::from_slice(&nonce),
                aad,
                &mut check,
                chacha20poly1305::Tag::from_slice(&tag),
            )
            .unwrap();
        assert_eq!(check, b"chacha20-poly1305 payload");
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(aead_cc
            .open_detached(&nonce, aad, &mut buf, &bad_tag)
            .is_err());

        let kxchacha = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let xnonce: [u8; 24] = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        ];
        let xaad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let xpt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aead_xc = AeadKey::xchacha20_poly1305(&kxchacha);
        let mut xbuf = xpt.to_vec();
        let xtag = aead_xc.seal_detached_24(&xnonce, &xaad, &mut xbuf).unwrap();
        assert_eq!(
            xtag,
            [
                0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8, 0x78, 0x0a,
                0xcf, 0x49,
            ]
        );
        let mut bad_xtag = xtag;
        bad_xtag[0] ^= 1;
        assert!(aead_xc
            .open_detached_24(&xnonce, &xaad, &mut xbuf.clone(), &bad_xtag)
            .is_err());
        assert!(boring::error::ErrorStack::get().errors().is_empty());
        aead_xc
            .open_detached_24(&xnonce, &xaad, &mut xbuf, &xtag)
            .unwrap();
        assert_eq!(xbuf.as_slice(), xpt);
    }

    #[test]
    fn x25519_rfc7748_and_low_order_rejection() {
        // RFC 7748 §6.1 Alice / Bob test vector.
        let alice_priv = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let alice_pub_expected = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        let bob_priv = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80,
            0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27,
            0xff, 0x88, 0xe0, 0xeb,
        ];
        let bob_pub_expected = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        let shared_expected = [
            0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35,
            0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c,
            0x1e, 0x16, 0x17, 0x42,
        ];

        assert_eq!(x25519_public_from_private(&alice_priv), alice_pub_expected);
        assert_eq!(x25519_public_from_private(&bob_priv), bob_pub_expected);
        assert_eq!(
            *x25519_dh(&alice_priv, &bob_pub_expected).unwrap(),
            shared_expected
        );
        assert_eq!(
            *x25519_dh(&bob_priv, &alice_pub_expected).unwrap(),
            shared_expected
        );
        assert!(x25519_dh(&alice_priv, &[0u8; 32]).is_none());
    }

    #[test]
    fn pbkdf2_md5_sha256_and_block_cipher_kats() {
        // RFC 6070 PBKDF2-HMAC-SHA1 (c = 4096) + empty-password kcptun edge case.
        let mut dk = [0u8; 20];
        pbkdf2_hmac_sha1(b"password", b"salt", 4096, &mut dk);
        assert_eq!(
            dk,
            [
                0x4b, 0x00, 0x79, 0x01, 0xb7, 0x65, 0x48, 0x9a, 0xbe, 0xad, 0x49, 0xd9, 0x26, 0xf7,
                0x21, 0xd0, 0x65, 0xa4, 0x29, 0xc1,
            ]
        );
        let mut empty_dk = [0u8; 32];
        pbkdf2_hmac_sha1(b"", b"kcp-go", 4096, &mut empty_dk);
        assert_ne!(empty_dk, [0u8; 32]);

        // RFC 1321 MD5 & FIPS 180-4 SHA-256.
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );

        // NIST FIPS 197 Appendix C.1 / C.2 / C.3 AES-128/192/256 single-block vectors.
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let key32: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let mut b128 = pt;
        AesEcb::new(&key32[..16]).encrypt_block(&mut b128);
        assert_eq!(
            b128,
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a,
            ]
        );
        let mut b192 = pt;
        AesEcb::new(&key32[..24]).encrypt_block(&mut b192);
        assert_eq!(
            b192,
            [
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
                0x71, 0x91,
            ]
        );
        let mut b256 = pt;
        AesEcb::new(&key32).encrypt_block(&mut b256);
        assert_eq!(
            b256,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89,
            ]
        );

        // NIST SP 800-67 Rev 2 Appendix B.1 TDEA 3-key ECB vector (P = 5468652071756663).
        let tdes_key: [u8; 24] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
            0xef, 0x01, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
        ];
        let tdes = TdesEde3::new(&tdes_key);
        let mut tdes_blk: [u8; 8] = [0x54, 0x68, 0x65, 0x20, 0x71, 0x75, 0x66, 0x63];
        tdes.encrypt_block(&mut tdes_blk);
        assert_eq!(tdes_blk, [0xa8, 0x26, 0xfd, 0x8c, 0xe5, 0x3b, 0x85, 0x5f]);
        let mut tdes_blk2: [u8; 8] = *b"The quic";
        tdes.encrypt_block(&mut tdes_blk2);
        assert_eq!(tdes_blk2, [0x1c, 0xcf, 0x23, 0x86, 0x9d, 0x09, 0x33, 0x3e]);
    }
}
