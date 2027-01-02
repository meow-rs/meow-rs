// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Facade replacing `ring` AEAD and constant-time callsites in the vendored
//! boringtun `noise/` module using the workspace's single BoringSSL instance.
//!
//! IMPORTANT: the BLAKE2s MAC helpers in `noise/handshake.rs` use HMAC(BLAKE2s)
//! — RFC 2401 HMAC wrapping — NOT keyed-BLAKE2s (the `Blake2sMac` key
//! parameter). That code is NOT patched (it already uses the `blake2` crate,
//! not `ring`) and must NOT be changed to `Hmac`. See boringtun
//! `src/noise/handshake.rs`: "RFC 2401 HMAC+Blake2s, not to be confused with
//! *keyed* Blake2s".

use boring::aead::{AeadCtx, Algorithm};

const TAG_LEN: usize = 16;

/// ChaCha20-Poly1305 seal (in-place with separate tag).
/// Nonce layout: `nonce[0..4]` = `0x00`, `nonce[4..12]` = `counter.to_le_bytes()`.
/// Writes ciphertext into `dst[..data.len()]` and the tag into
/// `dst[data.len()..data.len() + 16]`; `dst` must be at least
/// `data.len() + 16` bytes.
#[inline]
pub(crate) fn aead_chacha20_seal_inner(
    dst: &mut [u8],
    key: &[u8],
    nonce: [u8; 12],
    data: &[u8],
    aad: &[u8],
) {
    let ctx = AeadCtx::new_default_tag(&Algorithm::chacha20_poly1305(), key)
        .expect("aead seal: key length is always 32");
    dst[..data.len()].copy_from_slice(data);
    let mut tag = [0u8; TAG_LEN];
    let written = ctx
        .seal_in_place(&nonce, &mut dst[..data.len()], &mut tag, aad)
        .expect("aead seal");
    assert_eq!(written.len(), TAG_LEN);
    dst[data.len()..data.len() + TAG_LEN].copy_from_slice(&tag);
}

/// ChaCha20-Poly1305 open (ciphertext and tag combined in `src`).
/// Writes plaintext into `dst` (must be at least `src.len() - 16` bytes;
/// a longer `dst` is fine — only the first `src.len() - 16` bytes are
/// written). Returns `Err(())` on a `src` shorter than the tag or on tag
/// mismatch (Err output is unspecified and callers must not read `dst`).
#[inline]
pub(crate) fn aead_chacha20_open_inner(
    dst: &mut [u8],
    key: &[u8],
    nonce: [u8; 12],
    src: &[u8],
    aad: &[u8],
) -> Result<(), ()> {
    let ct_len = src.len().checked_sub(TAG_LEN).ok_or(())?;
    let (ct, tag) = src.split_at(ct_len);
    let ctx = AeadCtx::new_default_tag(&Algorithm::chacha20_poly1305(), key)
        .expect("aead open: key length is always 32");
    dst[..ct_len].copy_from_slice(ct);
    ctx.open_in_place(&nonce, &mut dst[..ct_len], tag, aad)
        .map_err(|_| ())
}

/// Per-session AEAD context over BoringSSL: the key schedule is built once at
/// `Session::new`, then reused for every packet in that direction.
pub(crate) struct SessionAead(AeadCtx);

impl SessionAead {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(
            AeadCtx::new_default_tag(&Algorithm::chacha20_poly1305(), key)
                .expect("ChaCha20-Poly1305 key is always 32 bytes"),
        )
    }

    pub(crate) fn seal(&self, nonce: [u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        let mut tag = [0u8; TAG_LEN];
        let written = self
            .0
            .seal_in_place(&nonce, buf, &mut tag, aad)
            .expect("session seal never fails on a 12-byte nonce");
        assert_eq!(written.len(), TAG_LEN);
        tag
    }

    pub(crate) fn open<'a>(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        dst: &'a mut [u8],
        ct_and_tag: &[u8],
    ) -> Result<&'a mut [u8], ()> {
        let ct_len = ct_and_tag.len().checked_sub(TAG_LEN).ok_or(())?;
        let (ct, tag) = ct_and_tag.split_at(ct_len);
        dst[..ct_len].copy_from_slice(ct);
        self.0
            .open_in_place(&nonce, &mut dst[..ct_len], tag, aad)
            .map(|_| &mut dst[..ct_len])
            .map_err(|_| ())
    }

    pub(crate) fn open_detached(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        ct: &mut [u8],
        tag: &[u8],
    ) -> Result<(), ()> {
        self.0.open_in_place(&nonce, ct, tag, aad).map_err(|_| ())
    }
}

#[inline]
pub(crate) fn session_seal_in_place(
    aead: &SessionAead,
    nonce_bytes: [u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> [u8; 16] {
    aead.seal(nonce_bytes, aad, buffer)
}

#[inline]
pub(crate) fn session_open_in_place<'a>(
    aead: &SessionAead,
    nonce_bytes: [u8; 12],
    aad: &[u8],
    dst: &'a mut [u8],
    ciphertext_and_tag: &[u8],
) -> Result<&'a mut [u8], ()> {
    aead.open(nonce_bytes, aad, dst, ciphertext_and_tag)
}

#[inline]
pub(crate) fn session_decrypt_in_place(
    aead: &SessionAead,
    nonce_bytes: [u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<usize, ()> {
    let ct_len = buf.len().checked_sub(TAG_LEN).ok_or(())?;
    let (ct, tag) = buf.split_at_mut(ct_len);
    aead.open_detached(nonce_bytes, aad, ct, tag)?;
    Ok(ct_len)
}

/// XChaCha20-Poly1305 context over BoringSSL (`Algorithm::xchacha20_poly1305`)
/// for WireGuard's 24-byte-nonce cookie reply messages (`XAEAD`).
pub(crate) struct XChaCha20Aead(AeadCtx);

impl XChaCha20Aead {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(
            AeadCtx::new_default_tag(&Algorithm::xchacha20_poly1305(), key)
                .expect("XChaCha20-Poly1305 key is always 32 bytes"),
        )
    }

    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], ()> {
        let mut tag = [0u8; TAG_LEN];
        let written = self
            .0
            .seal_in_place(nonce, buf, &mut tag, aad)
            .map_err(|_| ())?;
        assert_eq!(written.len(), TAG_LEN);
        Ok(tag)
    }

    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), ()> {
        self.0.open_in_place(nonce, buf, tag, aad).map_err(|_| ())
    }
}

#[inline]
pub(crate) fn xchacha20_open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), ()> {
    XChaCha20Aead::new(key).open_in_place(nonce, aad, buf, tag)
}

/// Constant-time byte-slice equality, replacing what upstream called
/// `ring::constant_time::verify_slices_are_equal`.
/// Returns `Ok(())` if equal, `Err(())` if different or of unequal length.
// SAFETY NOTE: every callsite compares fixed-length values (16-byte MACs,
// 32-byte keys), so the length pre-check is not a timing oracle there —
// but never feed variable-length inputs through this function.
#[inline]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> Result<(), ()> {
    use subtle::ConstantTimeEq;
    if a.len() != b.len() {
        return Err(());
    }
    if a.ct_eq(b).into() {
        Ok(())
    } else {
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chacha20_seal_rfc7530_vector() {
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let mut buffer = vec![0; plaintext.len() + 16];

        aead_chacha20_seal_inner(&mut buffer, &key, nonce, plaintext, &aad);

        const EXPECTED_CIPHERTEXT: [u8; 114] = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        const EXPECTED_TAG: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];

        assert_eq!(buffer[..plaintext.len()], EXPECTED_CIPHERTEXT);
        assert_eq!(buffer[plaintext.len()..], EXPECTED_TAG);
    }

    /// draft-irtf-cfrg-xchacha-03 §A.3.1 XChaCha20-Poly1305 vector.
    #[test]
    fn xchacha20_poly1305_cfrg_vector() {
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 24] = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        ];
        const EXPECTED_CIPHERTEXT: [u8; 114] = [
            0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b, 0x95, 0x76, 0x57, 0x94, 0x93, 0xc0,
            0xe9, 0x39, 0x57, 0x2a, 0x17, 0x00, 0x25, 0x2b, 0xfa, 0xcc, 0xbe, 0xd2, 0x90, 0x2c,
            0x21, 0x39, 0x6c, 0xbb, 0x73, 0x1c, 0x7f, 0x1b, 0x0b, 0x4a, 0xa6, 0x44, 0x0b, 0xf3,
            0xa8, 0x2f, 0x4e, 0xda, 0x7e, 0x39, 0xae, 0x64, 0xc6, 0x70, 0x8c, 0x54, 0xc2, 0x16,
            0xcb, 0x96, 0xb7, 0x2e, 0x12, 0x13, 0xb4, 0x52, 0x2f, 0x8c, 0x9b, 0xa4, 0x0d, 0xb5,
            0xd9, 0x45, 0xb1, 0x1b, 0x69, 0xb9, 0x82, 0xc1, 0xbb, 0x9e, 0x3f, 0x3f, 0xac, 0x2b,
            0xc3, 0x69, 0x48, 0x8f, 0x76, 0xb2, 0x38, 0x35, 0x65, 0xd3, 0xff, 0xf9, 0x21, 0xf9,
            0x66, 0x4c, 0x97, 0x63, 0x7d, 0xa9, 0x76, 0x88, 0x12, 0xf6, 0x15, 0xc6, 0x8b, 0x13,
            0xb5, 0x2e,
        ];
        const EXPECTED_TAG: [u8; 16] = [
            0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8, 0x78, 0x0a,
            0xcf, 0x49,
        ];

        let aead = XChaCha20Aead::new(&key);
        let mut buf = plaintext.to_vec();
        let tag = aead.seal_in_place(&nonce, &aad, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), EXPECTED_CIPHERTEXT);
        assert_eq!(tag, EXPECTED_TAG);

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(aead
            .open_in_place(&nonce, &aad, &mut buf.clone(), &bad_tag)
            .is_err());
        assert!(
            boring::error::ErrorStack::get().errors().is_empty(),
            "failed XChaCha20-Poly1305 open must drain BoringSSL thread-local error queue"
        );

        xchacha20_open_in_place(&key, &nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf.as_slice(), plaintext);
    }

    #[test]
    fn nonce_counter_placement_le_bytes_4_to_12() {
        let mut dst = vec![0u8; 16];
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&1u64.to_le_bytes());
        aead_chacha20_seal_inner(&mut dst, &[0u8; 32], nonce, &[], &[]);

        let mut dst0 = vec![0u8; 16];
        aead_chacha20_seal_inner(&mut dst0, &[0u8; 32], [0u8; 12], &[], &[]);

        assert_ne!(
            dst, dst0,
            "counter=1 must produce different ciphertext than counter=0"
        );
    }

    #[test]
    fn seal_then_open_round_trip() {
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        let aad = b"aad";
        let plaintext = b"wireguard";

        let mut sealed = vec![0u8; plaintext.len() + 16];
        aead_chacha20_seal_inner(&mut sealed, &key, nonce, plaintext, aad);

        let mut opened = vec![0u8; plaintext.len()];
        aead_chacha20_open_inner(&mut opened, &key, nonce, &sealed, aad)
            .expect("must open what was sealed");
        assert_eq!(&opened, plaintext);

        let mut wrong = vec![0u8; plaintext.len()];
        assert!(
            aead_chacha20_open_inner(&mut wrong, &key, nonce, &sealed, b"other").is_err(),
            "wrong AAD must fail tag verification"
        );
    }

    #[test]
    fn open_inner_contract_after_detached_tag_rewrite() {
        let key = [0x11u8; 32];
        let nonce = [0u8; 12];
        let aad = b"ad";
        let plaintext = b"hello wireguard";

        let mut sealed = vec![0u8; plaintext.len() + 16];
        aead_chacha20_seal_inner(&mut sealed, &key, nonce, plaintext, aad);

        let mut dst = vec![0xAAu8; plaintext.len() + 8];
        aead_chacha20_open_inner(&mut dst, &key, nonce, &sealed, aad).unwrap();
        assert_eq!(&dst[..plaintext.len()], plaintext.as_slice());
        assert!(
            dst[plaintext.len()..].iter().all(|&b| b == 0xAA),
            "dst tail beyond the plaintext must be untouched"
        );

        let mut sealed_empty = vec![0u8; 16];
        aead_chacha20_seal_inner(&mut sealed_empty, &key, nonce, &[], aad);
        aead_chacha20_open_inner(&mut [], &key, nonce, &sealed_empty, aad).unwrap();

        assert!(aead_chacha20_open_inner(&mut dst, &key, nonce, &sealed[..8], aad).is_err());

        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(aead_chacha20_open_inner(&mut dst, &key, nonce, &bad, aad).is_err());
    }

    #[test]
    fn boring_session_seal_open_round_trip() {
        let key = [7u8; 32];
        let aead = SessionAead::new(&key);
        let nonce = [3u8; 12];
        let pt = b"wireguard session data";

        let mut buf = pt.to_vec();
        let tag = aead.seal(nonce, b"aad", &mut buf);
        let mut ct_and_tag = buf;
        ct_and_tag.extend_from_slice(&tag);

        let mut dst = vec![0u8; pt.len()];
        assert_eq!(
            aead.open(nonce, b"aad", &mut dst, &ct_and_tag).unwrap(),
            pt.as_slice()
        );

        let mut dst2 = vec![0u8; pt.len()];
        assert!(aead.open(nonce, b"other", &mut dst2, &ct_and_tag).is_err());

        let mut inner_sealed = vec![0u8; pt.len() + 16];
        aead_chacha20_seal_inner(&mut inner_sealed, &key, nonce, pt, b"aad");
        assert_eq!(ct_and_tag, inner_sealed);
        let mut dst4 = vec![0u8; pt.len()];
        aead_chacha20_open_inner(&mut dst4, &key, nonce, &ct_and_tag, b"aad").unwrap();
        assert_eq!(dst4, pt.as_slice());
    }

    const SESSION_KAT_KEY: [u8; 32] = [
        0x1c, 0x92, 0x40, 0xa5, 0xfb, 0x55, 0xd0, 0xaf, 0x31, 0xf7, 0x5e, 0xad, 0x3c, 0xcb, 0x62,
        0xbd, 0xf6, 0xa7, 0xc0, 0xcf, 0x8c, 0x0b, 0x4a, 0x35, 0xf1, 0x2e, 0x60, 0x11, 0xa6, 0x37,
        0x4b, 0x6e,
    ];
    const SESSION_KAT_NONCE: [u8; 12] = [0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1];
    const SESSION_KAT_PT: &[u8] = b"wireguard session data known-answer";
    const SESSION_KAT_CT_TAG: [u8; 51] = [
        0x9d, 0xe5, 0x71, 0x6c, 0xbc, 0x89, 0x67, 0x78, 0xc5, 0xe2, 0x42, 0xb2, 0xcc, 0x22, 0x06,
        0xef, 0x75, 0xb9, 0x49, 0xbc, 0x3e, 0x70, 0x20, 0x53, 0x3c, 0xc5, 0xcf, 0x8e, 0x14, 0xe1,
        0xda, 0x7c, 0xb6, 0x43, 0xb7, 0x84, 0xc9, 0x12, 0xec, 0xd9, 0x0a, 0x41, 0x7a, 0x3f, 0x85,
        0x0c, 0x0f, 0x92, 0x5b, 0xbd, 0xe2,
    ];

    #[test]
    fn session_seal_open_known_answer() {
        let aead = SessionAead::new(&SESSION_KAT_KEY);
        let mut buf = SESSION_KAT_PT.to_vec();
        let tag = session_seal_in_place(&aead, SESSION_KAT_NONCE, &[], &mut buf);
        buf.extend_from_slice(&tag);
        assert_eq!(
            buf.as_slice(),
            SESSION_KAT_CT_TAG,
            "boring session seal must reproduce the pinned ct‖tag bytes"
        );

        let mut dst = vec![0u8; SESSION_KAT_PT.len()];
        let pt = session_open_in_place(&aead, SESSION_KAT_NONCE, &[], &mut dst, &buf)
            .expect("the pinned vector opens");
        assert_eq!(pt, SESSION_KAT_PT);
    }

    #[test]
    fn constant_time_eq_basic() {
        assert!(constant_time_eq(b"hello", b"hello").is_ok());
        assert!(constant_time_eq(b"hello", b"world").is_err());
        assert!(constant_time_eq(b"hello", b"hell").is_err());
        assert!(constant_time_eq(&[], &[]).is_ok());
    }
}
