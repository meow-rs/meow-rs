//! Pure-Rust cryptographic primitives for Tailscale TS2021 (`controlbase`
//! `Noise_IK_25519_ChaChaPoly_BLAKE2s`) and DERP v2 / DISCO (`NaCl crypto_box`
//! `X25519` + `HSalsa20` + `XSalsa20-Poly1305`).

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use blake2::{Blake2s256, Digest as _};
use chacha20poly1305::aead::AeadInPlace as _;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChachaNonce, Tag as ChachaTag};
use poly1305::Poly1305;
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub mod nacl_box {
    use poly1305::universal_hash::KeyInit as _;

    use super::*;

    pub const NONCE_LEN: usize = 24;
    pub const TAG_LEN: usize = 16;

    const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

    #[inline]
    fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        state[b] ^= state[a].wrapping_add(state[d]).rotate_left(7);
        state[c] ^= state[b].wrapping_add(state[a]).rotate_left(9);
        state[d] ^= state[c].wrapping_add(state[b]).rotate_left(13);
        state[a] ^= state[d].wrapping_add(state[c]).rotate_left(18);
    }

    fn salsa20_rounds(state: &mut [u32; 16]) {
        for _ in 0..10 {
            quarter_round(state, 0, 4, 8, 12);
            quarter_round(state, 5, 9, 13, 1);
            quarter_round(state, 10, 14, 2, 6);
            quarter_round(state, 15, 3, 7, 11);

            quarter_round(state, 0, 1, 2, 3);
            quarter_round(state, 5, 6, 7, 4);
            quarter_round(state, 10, 11, 8, 9);
            quarter_round(state, 15, 12, 13, 14);
        }
    }

    /// NaCl `HSalsa20` subkey derivation (20 rounds without final state addition).
    #[must_use]
    pub fn hsalsa20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
        let mut state = [
            SIGMA[0],
            u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
            u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
            u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
            u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
            SIGMA[1],
            u32::from_le_bytes([input[0], input[1], input[2], input[3]]),
            u32::from_le_bytes([input[4], input[5], input[6], input[7]]),
            u32::from_le_bytes([input[8], input[9], input[10], input[11]]),
            u32::from_le_bytes([input[12], input[13], input[14], input[15]]),
            SIGMA[2],
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
            SIGMA[3],
        ];
        salsa20_rounds(&mut state);

        let mut out = [0u8; 32];
        for (idx, word_idx) in [0usize, 5, 10, 15, 6, 7, 8, 9].into_iter().enumerate() {
            out[idx * 4..(idx + 1) * 4].copy_from_slice(&state[word_idx].to_le_bytes());
        }
        state.zeroize();
        out
    }

    fn salsa20_block(key: &[u8; 32], nonce8: &[u8; 8], counter: u64) -> [u8; 64] {
        let init = [
            SIGMA[0],
            u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
            u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
            u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
            u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
            SIGMA[1],
            u32::from_le_bytes([nonce8[0], nonce8[1], nonce8[2], nonce8[3]]),
            u32::from_le_bytes([nonce8[4], nonce8[5], nonce8[6], nonce8[7]]),
            counter as u32,
            (counter >> 32) as u32,
            SIGMA[2],
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
            SIGMA[3],
        ];
        let mut state = init;
        salsa20_rounds(&mut state);
        let mut out = [0u8; 64];
        for i in 0..16 {
            let word = state[i].wrapping_add(init[i]);
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        state.zeroize();
        out
    }

    fn xor_xsalsa20_payload(
        subkey: &[u8; 32],
        nonce8: &[u8; 8],
        block0_tail: &[u8; 32],
        buf: &mut [u8],
    ) {
        let first = buf.len().min(32);
        for i in 0..first {
            buf[i] ^= block0_tail[i];
        }
        let mut offset = first;
        let mut counter = 1u64;
        while offset < buf.len() {
            let mut block = salsa20_block(subkey, nonce8, counter);
            let take = (buf.len() - offset).min(64);
            for i in 0..take {
                buf[offset + i] ^= block[i];
            }
            block.zeroize();
            offset += take;
            counter += 1;
        }
    }

    /// Precomputed `crypto_box_beforenm` shared key (`HSalsa20(X25519(priv, pub), 0)`).
    #[derive(Clone)]
    pub struct PrecomputedBox {
        shared_key: [u8; 32],
    }

    impl fmt::Debug for PrecomputedBox {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("PrecomputedBox([REDACTED])")
        }
    }

    impl Drop for PrecomputedBox {
        fn drop(&mut self) {
            self.shared_key.zeroize();
        }
    }

    impl PrecomputedBox {
        #[must_use]
        pub fn new(peer_pub: &[u8; 32], my_secret: &StaticSecret) -> Self {
            let peer = PublicKey::from(*peer_pub);
            let dh = my_secret.diffie_hellman(&peer);
            let shared_key = hsalsa20(dh.as_bytes(), &[0u8; 16]);
            Self { shared_key }
        }

        #[must_use]
        pub const fn from_shared_key(shared_key: [u8; 32]) -> Self {
            Self { shared_key }
        }

        #[cfg(test)]
        #[must_use]
        pub const fn shared_key_bytes(&self) -> &[u8; 32] {
            &self.shared_key
        }

        /// Encrypt and authenticate `plaintext` into `[16B Poly1305 tag || ciphertext]`.
        #[must_use]
        pub fn seal(&self, nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Vec<u8> {
            let nonce_prefix: &[u8; 16] = nonce[0..16].try_into().expect("fixed slice");
            let nonce_tail: &[u8; 8] = nonce[16..24].try_into().expect("fixed slice");

            let mut subkey = hsalsa20(&self.shared_key, nonce_prefix);
            let mut block0 = salsa20_block(&subkey, nonce_tail, 0);
            let poly_key: [u8; 32] = block0[0..32].try_into().expect("fixed slice");
            let block0_tail: [u8; 32] = block0[32..64].try_into().expect("fixed slice");

            let mut out = vec![0u8; TAG_LEN + plaintext.len()];
            out[TAG_LEN..].copy_from_slice(plaintext);
            xor_xsalsa20_payload(&subkey, nonce_tail, &block0_tail, &mut out[TAG_LEN..]);

            let tag = Poly1305::new((&poly_key).into()).compute_unpadded(&out[TAG_LEN..]);
            out[0..TAG_LEN].copy_from_slice(&tag);

            subkey.zeroize();
            block0.zeroize();
            out
        }

        /// Authenticate and decrypt `[16B Poly1305 tag || ciphertext]` in constant time.
        pub fn open(&self, nonce: &[u8; NONCE_LEN], boxed: &[u8]) -> Result<Vec<u8>, &'static str> {
            if boxed.len() < TAG_LEN {
                return Err("nacl_box: message shorter than 16-byte tag");
            }
            let nonce_prefix: &[u8; 16] = nonce[0..16].try_into().expect("fixed slice");
            let nonce_tail: &[u8; 8] = nonce[16..24].try_into().expect("fixed slice");

            let mut subkey = hsalsa20(&self.shared_key, nonce_prefix);
            let mut block0 = salsa20_block(&subkey, nonce_tail, 0);
            let poly_key: [u8; 32] = block0[0..32].try_into().expect("fixed slice");
            let block0_tail: [u8; 32] = block0[32..64].try_into().expect("fixed slice");

            let expected_tag =
                Poly1305::new((&poly_key).into()).compute_unpadded(&boxed[TAG_LEN..]);
            let tag_ok: bool = expected_tag.as_slice().ct_eq(&boxed[0..TAG_LEN]).into();
            if !tag_ok {
                subkey.zeroize();
                block0.zeroize();
                return Err("nacl_box: poly1305 authentication failed");
            }

            let mut plaintext = boxed[TAG_LEN..].to_vec();
            xor_xsalsa20_payload(&subkey, nonce_tail, &block0_tail, &mut plaintext);

            subkey.zeroize();
            block0.zeroize();
            Ok(plaintext)
        }
    }
}

pub mod controlbase {
    use chacha20poly1305::KeyInit as _;
    use hmac::{Mac as _, SimpleHmac};

    use super::*;

    pub const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
    pub const PROLOGUE_PREFIX: &str = "Tailscale Control Protocol v";

    pub const MSG_TYPE_INITIATION: u8 = 1;
    pub const MSG_TYPE_RESPONSE: u8 = 2;
    pub const MSG_TYPE_ERROR: u8 = 3;
    pub const MSG_TYPE_RECORD: u8 = 4;

    pub const HEADER_LEN: usize = 3;
    pub const INITIATION_HEADER_LEN: usize = 5;
    pub const INITIATION_LEN: usize = 101;
    pub const RESPONSE_LEN: usize = 51;
    pub const AEAD_OVERHEAD: usize = 16;
    pub const MAX_FRAME_SIZE: usize = 4096;
    pub const MAX_CIPHERTEXT_SIZE: usize = MAX_FRAME_SIZE - HEADER_LEN;
    pub const MAX_PLAINTEXT_SIZE: usize = MAX_CIPHERTEXT_SIZE - AEAD_OVERHEAD;

    type HmacBlake2s = SimpleHmac<Blake2s256>;

    fn blake2s_hash(data: &[u8]) -> [u8; 32] {
        let mut h = Blake2s256::new();
        h.update(data);
        h.finalize().into()
    }

    fn mix_hash(h: &mut [u8; 32], data: &[u8]) {
        let mut digest = Blake2s256::new();
        digest.update(&h[..]);
        digest.update(data);
        *h = digest.finalize().into();
    }

    fn hkdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
        let mut extract = <HmacBlake2s as hmac::Mac>::new_from_slice(ck)
            .expect("HMAC-BLAKE2s accepts 32-byte salt");
        extract.update(ikm);
        let mut prk: [u8; 32] = extract.finalize().into_bytes().into();

        let mut expand1 = <HmacBlake2s as hmac::Mac>::new_from_slice(&prk)
            .expect("HMAC-BLAKE2s accepts 32-byte prk");
        expand1.update(&[0x01]);
        let out1: [u8; 32] = expand1.finalize().into_bytes().into();

        let mut expand2 = <HmacBlake2s as hmac::Mac>::new_from_slice(&prk)
            .expect("HMAC-BLAKE2s accepts 32-byte prk");
        expand2.update(&out1);
        expand2.update(&[0x02]);
        let out2: [u8; 32] = expand2.finalize().into_bytes().into();

        prk.zeroize();
        (out1, out2)
    }

    fn mix_dh(ck: &mut [u8; 32], secret: &StaticSecret, pubkey: &[u8; 32]) -> io::Result<[u8; 32]> {
        let shared = secret.diffie_hellman(&PublicKey::from(*pubkey));
        if shared.as_bytes().ct_eq(&[0u8; 32]).into() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "controlbase: rejected low-order X25519 point",
            ));
        }
        let (next_ck, k) = hkdf2(ck, shared.as_bytes());
        *ck = next_ck;
        Ok(k)
    }

    fn encrypt_and_hash(
        h: &mut [u8; 32],
        key: &[u8; 32],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> io::Result<()> {
        debug_assert_eq!(out.len(), plaintext.len() + AEAD_OVERHEAD);
        let cipher = ChaCha20Poly1305::new(key.into());
        out[..plaintext.len()].copy_from_slice(plaintext);
        let tag = cipher
            .encrypt_in_place_detached(&ChachaNonce::default(), h, &mut out[..plaintext.len()])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "controlbase: seal failed"))?;
        out[plaintext.len()..].copy_from_slice(&tag);
        mix_hash(h, out);
        Ok(())
    }

    fn decrypt_and_hash(
        h: &mut [u8; 32],
        key: &[u8; 32],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> io::Result<()> {
        if ciphertext.len() != out.len() + AEAD_OVERHEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "controlbase: invalid handshake ciphertext length",
            ));
        }
        let cipher = ChaCha20Poly1305::new(key.into());
        out.copy_from_slice(&ciphertext[..out.len()]);
        let tag = ChachaTag::from_slice(&ciphertext[out.len()..]);
        cipher
            .decrypt_in_place_detached(&ChachaNonce::default(), h, out, tag)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "controlbase: handshake authentication failed",
                )
            })?;
        mix_hash(h, ciphertext);
        Ok(())
    }

    /// TS2021 `controlbase` transport AEAD nonce: 4 zero bytes followed by the
    /// **big-endian** 64-bit packet counter (`u64::MAX` is reserved/invalid).
    pub fn transport_nonce(counter: u64) -> io::Result<[u8; 12]> {
        if counter == u64::MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "controlbase: transport cipher counter exhausted",
            ));
        }
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_be_bytes());
        Ok(nonce)
    }

    pub struct ControlCipherPair {
        tx_cipher: ChaCha20Poly1305,
        rx_cipher: ChaCha20Poly1305,
        handshake_hash: [u8; 32],
    }

    impl ControlCipherPair {
        #[must_use]
        pub const fn handshake_hash(&self) -> &[u8; 32] {
            &self.handshake_hash
        }
    }

    /// Deferred client handshake state matching `controlbase.ClientDeferred`.
    pub struct ClientHandshake {
        version: u16,
        h: [u8; 32],
        ck: [u8; 32],
        machine_secret: StaticSecret,
        ephemeral_secret: StaticSecret,
    }

    impl ClientHandshake {
        pub fn initiate(
            machine_secret: StaticSecret,
            control_pub: &[u8; 32],
            version: u16,
        ) -> io::Result<([u8; INITIATION_LEN], Self)> {
            let mut h = blake2s_hash(PROTOCOL_NAME);
            let mut ck = h;

            let prologue = format!("{PROLOGUE_PREFIX}{version}");
            mix_hash(&mut h, prologue.as_bytes());
            mix_hash(&mut h, control_pub);

            let ephemeral_secret = StaticSecret::random();
            let ephemeral_pub = PublicKey::from(&ephemeral_secret).to_bytes();
            let machine_pub = PublicKey::from(&machine_secret).to_bytes();

            let mut msg = [0u8; INITIATION_LEN];
            msg[0..2].copy_from_slice(&version.to_be_bytes());
            msg[2] = MSG_TYPE_INITIATION;
            msg[3..5]
                .copy_from_slice(&((INITIATION_LEN - INITIATION_HEADER_LEN) as u16).to_be_bytes());
            msg[5..37].copy_from_slice(&ephemeral_pub);

            mix_hash(&mut h, &ephemeral_pub);
            let mut k_es = mix_dh(&mut ck, &ephemeral_secret, control_pub)?;
            encrypt_and_hash(&mut h, &k_es, &machine_pub, &mut msg[37..85])?;
            k_es.zeroize();

            let mut k_ss = mix_dh(&mut ck, &machine_secret, control_pub)?;
            encrypt_and_hash(&mut h, &k_ss, &[], &mut msg[85..101])?;
            k_ss.zeroize();

            Ok((
                msg,
                Self {
                    version,
                    h,
                    ck,
                    machine_secret,
                    ephemeral_secret,
                },
            ))
        }

        pub fn finalize(mut self, resp: &[u8; RESPONSE_LEN]) -> io::Result<ControlCipherPair> {
            let _ = self.version;
            if resp[0] != MSG_TYPE_RESPONSE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "controlbase: unexpected handshake response type {}",
                        resp[0]
                    ),
                ));
            }
            let payload_len = u16::from_be_bytes([resp[1], resp[2]]) as usize;
            if payload_len != RESPONSE_LEN - HEADER_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("controlbase: invalid handshake response length {payload_len}"),
                ));
            }
            let mut server_ephemeral = [0u8; 32];
            server_ephemeral.copy_from_slice(&resp[3..35]);

            mix_hash(&mut self.h, &server_ephemeral);
            let mut k_ee = mix_dh(&mut self.ck, &self.ephemeral_secret, &server_ephemeral)?;
            k_ee.zeroize();
            let mut k_se = mix_dh(&mut self.ck, &self.machine_secret, &server_ephemeral)?;
            decrypt_and_hash(&mut self.h, &k_se, &resp[35..51], &mut [])?;
            k_se.zeroize();

            let (mut k1, mut k2) = hkdf2(&self.ck, &[]);
            self.ck.zeroize();
            let tx_cipher = ChaCha20Poly1305::new((&k1).into());
            let rx_cipher = ChaCha20Poly1305::new((&k2).into());
            k1.zeroize();
            k2.zeroize();

            Ok(ControlCipherPair {
                tx_cipher,
                rx_cipher,
                handshake_hash: self.h,
            })
        }
    }

    /// Server-side `Noise_IK` responder (used by the deterministic in-process
    /// TS2021 test harness to verify full wire interoperability).
    pub fn server_accept(
        control_secret: &StaticSecret,
        init: &[u8; INITIATION_LEN],
    ) -> io::Result<([u8; RESPONSE_LEN], [u8; 32], u16, ControlCipherPair)> {
        let version = u16::from_be_bytes([init[0], init[1]]);
        if init[2] != MSG_TYPE_INITIATION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("controlbase: unexpected initiation msg type {}", init[2]),
            ));
        }
        let payload_len = u16::from_be_bytes([init[3], init[4]]) as usize;
        if payload_len != INITIATION_LEN - INITIATION_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "controlbase: invalid initiation payload length",
            ));
        }

        let control_pub = PublicKey::from(control_secret).to_bytes();
        let mut h = blake2s_hash(PROTOCOL_NAME);
        let mut ck = h;
        let prologue = format!("{PROLOGUE_PREFIX}{version}");
        mix_hash(&mut h, prologue.as_bytes());
        mix_hash(&mut h, &control_pub);

        let mut client_ephemeral = [0u8; 32];
        client_ephemeral.copy_from_slice(&init[5..37]);
        mix_hash(&mut h, &client_ephemeral);

        let mut k_es = mix_dh(&mut ck, control_secret, &client_ephemeral)?;
        let mut client_machine_pub = [0u8; 32];
        decrypt_and_hash(&mut h, &k_es, &init[37..85], &mut client_machine_pub)?;
        k_es.zeroize();

        let mut k_ss = mix_dh(&mut ck, control_secret, &client_machine_pub)?;
        decrypt_and_hash(&mut h, &k_ss, &init[85..101], &mut [])?;
        k_ss.zeroize();

        let server_ephemeral_secret = StaticSecret::random();
        let server_ephemeral_pub = PublicKey::from(&server_ephemeral_secret).to_bytes();
        let mut resp = [0u8; RESPONSE_LEN];
        resp[0] = MSG_TYPE_RESPONSE;
        resp[1..3].copy_from_slice(&((RESPONSE_LEN - HEADER_LEN) as u16).to_be_bytes());
        resp[3..35].copy_from_slice(&server_ephemeral_pub);

        mix_hash(&mut h, &server_ephemeral_pub);
        let mut k_ee = mix_dh(&mut ck, &server_ephemeral_secret, &client_ephemeral)?;
        k_ee.zeroize();
        let mut k_se = mix_dh(&mut ck, &server_ephemeral_secret, &client_machine_pub)?;
        encrypt_and_hash(&mut h, &k_se, &[], &mut resp[35..51])?;
        k_se.zeroize();

        let (mut k1, mut k2) = hkdf2(&ck, &[]);
        ck.zeroize();
        // Server's rx is client's tx (`k1`), server's tx is client's rx (`k2`).
        let rx_cipher = ChaCha20Poly1305::new((&k1).into());
        let tx_cipher = ChaCha20Poly1305::new((&k2).into());
        k1.zeroize();
        k2.zeroize();

        Ok((
            resp,
            client_machine_pub,
            version,
            ControlCipherPair {
                tx_cipher,
                rx_cipher,
                handshake_hash: h,
            },
        ))
    }

    /// Framed `AsyncRead + AsyncWrite` Noise transport stream (`msgTypeRecord = 0x04`).
    pub struct ControlBaseStream<S> {
        inner: S,
        tx_cipher: ChaCha20Poly1305,
        rx_cipher: ChaCha20Poly1305,
        tx_nonce: u64,
        rx_nonce: u64,
        rx_failed: bool,
        tx_failed: bool,

        rx_raw: Vec<u8>,
        rx_plain: Vec<u8>,
        rx_plain_pos: usize,

        tx_frame: Vec<u8>,
        tx_frame_pos: usize,
        tx_staged_plain_len: usize,
    }

    impl<S> ControlBaseStream<S> {
        pub fn new(inner: S, ciphers: ControlCipherPair, prefetched_rx: Vec<u8>) -> Self {
            Self {
                inner,
                tx_cipher: ciphers.tx_cipher,
                rx_cipher: ciphers.rx_cipher,
                tx_nonce: 0,
                rx_nonce: 0,
                rx_failed: false,
                tx_failed: false,
                rx_raw: prefetched_rx,
                rx_plain: Vec::new(),
                rx_plain_pos: 0,
                tx_frame: Vec::new(),
                tx_frame_pos: 0,
                tx_staged_plain_len: 0,
            }
        }

        fn try_decrypt_next_frame(&mut self) -> io::Result<bool> {
            if self.rx_raw.len() < HEADER_LEN {
                return Ok(false);
            }
            let msg_type = self.rx_raw[0];
            let ct_len = u16::from_be_bytes([self.rx_raw[1], self.rx_raw[2]]) as usize;
            if msg_type != MSG_TYPE_RECORD {
                self.rx_failed = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("controlbase: unexpected frame type {msg_type}"),
                ));
            }
            if !(AEAD_OVERHEAD..=MAX_CIPHERTEXT_SIZE).contains(&ct_len) {
                self.rx_failed = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("controlbase: invalid record ciphertext length {ct_len}"),
                ));
            }
            let total = HEADER_LEN + ct_len;
            if self.rx_raw.len() < total {
                return Ok(false);
            }

            let nonce = match transport_nonce(self.rx_nonce) {
                Ok(n) => n,
                Err(e) => {
                    self.rx_failed = true;
                    return Err(e);
                }
            };
            self.rx_nonce = self.rx_nonce.saturating_add(1);

            let pt_len = ct_len - AEAD_OVERHEAD;
            self.rx_plain.clear();
            self.rx_plain
                .extend_from_slice(&self.rx_raw[HEADER_LEN..HEADER_LEN + pt_len]);
            let mut tag_bytes = [0u8; AEAD_OVERHEAD];
            tag_bytes.copy_from_slice(&self.rx_raw[HEADER_LEN + pt_len..total]);
            self.rx_raw.drain(..total);

            if self
                .rx_cipher
                .decrypt_in_place_detached(
                    ChachaNonce::from_slice(&nonce),
                    &[],
                    &mut self.rx_plain,
                    ChachaTag::from_slice(&tag_bytes),
                )
                .is_err()
            {
                self.rx_plain.zeroize();
                self.rx_plain.clear();
                self.rx_failed = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "controlbase: record AEAD authentication failed",
                ));
            }
            self.rx_plain_pos = 0;
            Ok(true)
        }

        fn flush_tx_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
        where
            S: AsyncWrite + Unpin,
        {
            while self.tx_frame_pos < self.tx_frame.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &self.tx_frame[self.tx_frame_pos..])
                {
                    Poll::Ready(Ok(0)) => {
                        self.tx_failed = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "controlbase: underlying stream closed mid-frame",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.tx_frame_pos += n;
                    }
                    Poll::Ready(Err(e)) => {
                        if self.tx_frame_pos > 0 {
                            self.tx_failed = true;
                        }
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.tx_frame.clear();
            self.tx_frame_pos = 0;
            Poll::Ready(Ok(()))
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for ControlBaseStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = &mut *self;
            if this.rx_failed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "controlbase: read side closed after protocol error",
                )));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            loop {
                if this.rx_plain_pos < this.rx_plain.len() {
                    let avail = &this.rx_plain[this.rx_plain_pos..];
                    let take = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..take]);
                    this.rx_plain_pos += take;
                    if this.rx_plain_pos == this.rx_plain.len() {
                        this.rx_plain.clear();
                        this.rx_plain_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }

                match this.try_decrypt_next_frame() {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }

                let mut scratch = [0u8; MAX_FRAME_SIZE];
                let mut rb = ReadBuf::new(&mut scratch);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let filled = rb.filled();
                        if filled.is_empty() {
                            if !this.rx_raw.is_empty() {
                                this.rx_failed = true;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "controlbase: truncated encrypted record at EOF",
                                )));
                            }
                            return Poll::Ready(Ok(()));
                        }
                        this.rx_raw.extend_from_slice(filled);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for ControlBaseStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = &mut *self;
            if this.tx_failed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "controlbase: write side closed after partial-frame failure",
                )));
            }
            if !this.tx_frame.is_empty() {
                match this.flush_tx_frame(cx) {
                    Poll::Ready(Ok(())) => {
                        let acked = this.tx_staged_plain_len;
                        this.tx_staged_plain_len = 0;
                        if acked > 0 {
                            return Poll::Ready(Ok(acked.min(buf.len())));
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }

            let chunk_len = buf.len().min(MAX_PLAINTEXT_SIZE);
            let ct_len = chunk_len + AEAD_OVERHEAD;
            let nonce = match transport_nonce(this.tx_nonce) {
                Ok(n) => n,
                Err(e) => {
                    this.tx_failed = true;
                    return Poll::Ready(Err(e));
                }
            };
            this.tx_nonce = this.tx_nonce.saturating_add(1);

            this.tx_frame.clear();
            this.tx_frame.reserve(HEADER_LEN + ct_len);
            this.tx_frame.push(MSG_TYPE_RECORD);
            this.tx_frame
                .extend_from_slice(&(ct_len as u16).to_be_bytes());
            this.tx_frame.extend_from_slice(&buf[..chunk_len]);
            let Ok(tag) = this.tx_cipher.encrypt_in_place_detached(
                ChachaNonce::from_slice(&nonce),
                &[],
                &mut this.tx_frame[HEADER_LEN..HEADER_LEN + chunk_len],
            ) else {
                this.tx_frame.clear();
                this.tx_failed = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "controlbase: record seal failed",
                )));
            };
            this.tx_frame.extend_from_slice(&tag);
            this.tx_frame_pos = 0;
            this.tx_staged_plain_len = chunk_len;

            match this.flush_tx_frame(cx) {
                Poll::Ready(Ok(())) => {
                    this.tx_staged_plain_len = 0;
                    Poll::Ready(Ok(chunk_len))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => {
                    // Frame is already sealed and staged; return `Ok(chunk_len)`
                    // so retry callers cannot present a different slice while
                    // `poll_flush` / subsequent writes finish draining `tx_frame`.
                    this.tx_staged_plain_len = 0;
                    Poll::Ready(Ok(chunk_len))
                }
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = &mut *self;
            if this.tx_failed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "controlbase: write side closed after partial-frame failure",
                )));
            }
            if !this.tx_frame.is_empty() {
                match this.flush_tx_frame(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.as_mut().poll_flush(cx) {
                Poll::Ready(Ok(())) => Pin::new(&mut self.get_mut().inner).poll_shutdown(cx),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::controlbase::*;
    use super::nacl_box::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use x25519_dalek::{PublicKey, StaticSecret};

    /// Official Daniel J. Bernstein "Cryptography in NaCl" Section 7 `crypto_box`
    /// test vector (Alice <-> Bob Curve25519 + HSalsa20 + XSalsa20-Poly1305).
    #[test]
    fn nacl_box_matches_official_djb_test_vector() {
        let alice_sk = StaticSecret::from(
            <[u8; 32]>::try_from(
                hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                    .unwrap()
                    .as_slice(),
            )
            .unwrap(),
        );
        let bob_sk = StaticSecret::from(
            <[u8; 32]>::try_from(
                hex::decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                    .unwrap()
                    .as_slice(),
            )
            .unwrap(),
        );
        let alice_pk = PublicKey::from(&alice_sk).to_bytes();
        let bob_pk = PublicKey::from(&bob_sk).to_bytes();
        assert_eq!(
            hex::encode(alice_pk),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            hex::encode(bob_pk),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );

        let alice_box = PrecomputedBox::new(&bob_pk, &alice_sk);
        let bob_box = PrecomputedBox::new(&alice_pk, &bob_sk);
        assert_eq!(
            hex::encode(alice_box.shared_key_bytes()),
            "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389"
        );

        let nonce: [u8; 24] = hex::decode("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")
            .unwrap()
            .try_into()
            .unwrap();
        let msg = hex::decode(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ff\
             ce5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb3\
             10e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fd\
             e048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f9377638486\
             45e0705",
        )
        .unwrap();
        let expected_boxed = hex::decode(
            "f3ffc7703f9400e52a7dfb4b3d3305d9\
             8e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186a\
             c0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738\
             b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da\
             99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74\
             e355a5",
        )
        .unwrap();

        let mut boxed = alice_box.seal(&nonce, &msg);
        assert_eq!(boxed, expected_boxed);
        let opened = bob_box.open(&nonce, &boxed).unwrap();
        assert_eq!(opened, msg);

        boxed[0] ^= 0x01;
        assert!(bob_box.open(&nonce, &boxed).is_err());
    }

    #[test]
    fn controlbase_nonce_is_big_endian_at_offset_four() {
        let n = transport_nonce(0x0102_0304_0506_0708).unwrap();
        assert_eq!(
            n,
            [0, 0, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
        assert!(transport_nonce(u64::MAX).is_err());
    }

    #[tokio::test]
    async fn controlbase_handshake_and_multi_frame_stream_roundtrip() {
        let client_sk = StaticSecret::random();
        let client_pk = PublicKey::from(&client_sk).to_bytes();
        let server_sk = StaticSecret::random();
        let server_pk = PublicKey::from(&server_sk).to_bytes();

        let (init, client_hs) = ClientHandshake::initiate(client_sk, &server_pk, 154).unwrap();
        let (resp, got_client_pk, got_ver, server_ciphers) =
            server_accept(&server_sk, &init).unwrap();
        assert_eq!(got_client_pk, client_pk);
        assert_eq!(got_ver, 154);

        let client_ciphers = client_hs.finalize(&resp).unwrap();
        assert_eq!(
            client_ciphers.handshake_hash(),
            server_ciphers.handshake_hash()
        );

        let (a, b) = tokio::io::duplex(16 * 1024);
        let mut client_stream = ControlBaseStream::new(a, client_ciphers, Vec::new());
        let mut server_stream = ControlBaseStream::new(b, server_ciphers, Vec::new());

        let payload = vec![0x5Au8; 10_000];
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            client_stream.write_all(&payload).await.unwrap();
            client_stream.flush().await.unwrap();
            let mut reply = [0u8; 5];
            client_stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"world");
        });

        let mut received = vec![0u8; 10_000];
        server_stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        server_stream.write_all(b"world").await.unwrap();
        server_stream.flush().await.unwrap();

        writer.await.unwrap();
    }
}
