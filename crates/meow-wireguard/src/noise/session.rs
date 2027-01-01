// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::PacketData;
use crate::noise::errors::WireGuardError;
use parking_lot::Mutex;
use portable_atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub(crate) struct SessionCrypto {
    pub(crate) receiving_index: u32,
    sending_index: u32,
    receiver_ctx: crate::crypto::SessionAead,
    sender_ctx: crate::crypto::SessionAead,
    sending_key_counter: AtomicU64,
    receiving_key_counter: Mutex<ReceivingKeyCounterValidator>,
}

/// One noise session. The struct itself only wraps the shared
/// [`SessionCrypto`] plus per-ring ownership metadata (`seq` for strict
/// monotonic session promotion, `is_initiator` so an unconfirmed responder
/// handshake never clobbers an active initiator session's rekey ownership).
pub struct Session {
    pub(crate) crypto: Arc<SessionCrypto>,
    seq: u64,
    is_initiator: bool,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "Session: {}<- ->{}",
            self.crypto.receiving_index, self.crypto.sending_index
        )
    }
}

/// WireGuard §6.2 message-count limits: initiate rekey after 2^60 messages
/// and hard-reject any counter >= 2^64 - 2^4 - 1 on both TX and RX so nonces
/// never wrap and replay-window arithmetic can never overflow `u64`.
pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 4);

/// Where encrypted data resides in a data packet
const DATA_OFFSET: usize = 16;
/// The overhead of the AEAD
const AEAD_SIZE: usize = 16;

// Receiving buffer constants
const WORD_SIZE: u64 = 64;
const N_WORDS: u64 = 16; // Suffice to reorder 64*16 = 1024 packets; can be increased at will
const N_BITS: u64 = WORD_SIZE * N_WORDS;

#[derive(Debug, Clone, Default)]
struct ReceivingKeyCounterValidator {
    /// In order to avoid replays while allowing for some reordering of the packets, we keep a
    /// bitmap of received packets, and the value of the highest counter
    next: u64,
    /// Used to estimate packet loss
    receive_cnt: u64,
    bitmap: [u64; N_WORDS as usize],
}

impl ReceivingKeyCounterValidator {
    #[inline(always)]
    fn set_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] |= 1 << bit;
    }

    #[inline(always)]
    fn clear_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] &= !(1u64 << bit);
    }

    /// Clear the word that contains idx
    #[inline(always)]
    fn clear_word(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        self.bitmap[word] = 0;
    }

    /// Returns true if bit is set, false otherwise
    #[inline(always)]
    fn check_bit(&self, idx: u64) -> bool {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        ((self.bitmap[word] >> bit) & 1) == 1
    }

    /// Returns true if the counter was not yet received, and is not too far back
    #[inline(always)]
    fn will_accept(&self, counter: u64) -> Result<(), WireGuardError> {
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::InvalidCounter);
        }
        if counter >= self.next {
            return Ok(());
        }
        if self.next.saturating_sub(N_BITS) > counter {
            return Err(WireGuardError::InvalidCounter);
        }
        if self.check_bit(counter) {
            Err(WireGuardError::DuplicateCounter)
        } else {
            Ok(())
        }
    }

    /// Marks the counter as received, and returns true if it is still good (in case during
    /// decryption something changed)
    #[inline(always)]
    fn mark_did_receive(&mut self, counter: u64) -> Result<(), WireGuardError> {
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::InvalidCounter);
        }
        if self.next.saturating_sub(N_BITS) > counter {
            return Err(WireGuardError::InvalidCounter);
        }
        if counter == self.next {
            self.set_bit(counter);
            self.next += 1;
            return Ok(());
        }
        if counter < self.next {
            if self.check_bit(counter) {
                return Err(WireGuardError::InvalidCounter);
            }
            self.set_bit(counter);
            return Ok(());
        }
        if counter - self.next >= N_BITS {
            self.bitmap.fill(0);
        } else {
            let mut i = self.next;
            while !i.is_multiple_of(WORD_SIZE) && i < counter {
                self.clear_bit(i);
                i += 1;
            }
            while counter - i > WORD_SIZE {
                self.clear_word(i);
                i = (i + WORD_SIZE) & 0u64.wrapping_sub(WORD_SIZE);
            }
            while i < counter {
                self.clear_bit(i);
                i += 1;
            }
        }
        self.set_bit(counter);
        self.next = counter + 1;
        Ok(())
    }
}

impl Session {
    pub(super) fn new(
        local_index: u32,
        peer_index: u32,
        receiving_key: [u8; 32],
        sending_key: [u8; 32],
        is_initiator: bool,
    ) -> Session {
        Session {
            crypto: Arc::new(SessionCrypto {
                receiving_index: local_index,
                sending_index: peer_index,
                receiver_ctx: crate::crypto::SessionAead::new(&receiving_key),
                sender_ctx: crate::crypto::SessionAead::new(&sending_key),
                sending_key_counter: AtomicU64::new(0),
                receiving_key_counter: Mutex::new(Default::default()),
            }),
            seq: 0,
            is_initiator,
        }
    }

    pub(super) fn set_seq(&mut self, seq: u64) {
        self.seq = seq;
    }

    pub(super) fn seq(&self) -> u64 {
        self.seq
    }

    pub(super) fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    pub(super) fn sending_counter(&self) -> u64 {
        self.crypto.sending_counter()
    }

    pub(super) fn local_index(&self) -> usize {
        self.crypto.receiving_index as usize
    }

    /// src - an IP packet from the interface
    /// dst - pre-allocated space to hold the encapsulating UDP packet to send over the network
    /// returns the formatted packet slice, or `Err` on undersized `dst` or exhausted counter
    pub(super) fn format_packet_data<'a>(
        &self,
        src: &[u8],
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        self.crypto.format_packet_data(src, dst)
    }

    /// packet - a data packet we received from the network
    /// dst - pre-allocated space to hold the encapsulated IP packet, to send to the interface
    ///       dst will always take less space than src
    /// return the size of the encapsulated packet on success
    pub(super) fn receive_packet_data<'a>(
        &self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        self.crypto.receive_packet_data(packet, dst)
    }

    pub(super) fn receive_packet_data_in_place(
        &self,
        receiver_idx: u32,
        counter: u64,
        ct_and_tag: &mut [u8],
    ) -> Result<usize, WireGuardError> {
        self.crypto
            .receive_packet_data_in_place(receiver_idx, counter, ct_and_tag)
    }

    /// Returns the estimated downstream packet loss for this session
    pub(super) fn current_packet_cnt(&self) -> (u64, u64) {
        self.crypto.current_packet_cnt()
    }
}

impl SessionCrypto {
    fn receiving_counter_quick_check(&self, counter: u64) -> Result<(), WireGuardError> {
        let counter_validator = self.receiving_key_counter.lock();
        counter_validator.will_accept(counter)
    }

    fn receiving_counter_mark(&self, counter: u64) -> Result<(), WireGuardError> {
        let mut counter_validator = self.receiving_key_counter.lock();
        let ret = counter_validator.mark_did_receive(counter);
        if ret.is_ok() {
            counter_validator.receive_cnt += 1;
        }
        ret
    }

    pub(crate) fn sending_counter(&self) -> u64 {
        self.sending_key_counter.load(Ordering::Relaxed)
    }

    /// Block-reserve `n` sending counters, returning `Some(base)` while the
    /// reservation stays below `REJECT_AFTER_MESSAGES`, or `None` if reserving
    /// `n` would reach/exceed the §6.2 message cap.
    pub(crate) fn reserve_tx_counters(&self, n: usize) -> Option<u64> {
        let count = n as u64;
        let mut cur = self.sending_key_counter.load(Ordering::Relaxed);
        loop {
            let next = cur.checked_add(count)?;
            if next > REJECT_AFTER_MESSAGES {
                return None;
            }
            match self.sending_key_counter.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(cur),
                Err(actual) => cur = actual,
            }
        }
    }

    fn format_packet_data<'a>(
        &self,
        src: &[u8],
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        if dst.len() < src.len() + super::DATA_OVERHEAD_SZ {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        let counter = self
            .reserve_tx_counters(1)
            .ok_or(WireGuardError::InvalidCounter)?;
        let n = self.format_packet_data_at(src, dst, counter)?;
        Ok(&mut dst[..n])
    }

    pub(crate) fn format_packet_data_at(
        &self,
        src: &[u8],
        dst: &mut [u8],
        counter: u64,
    ) -> Result<usize, WireGuardError> {
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::InvalidCounter);
        }
        if dst.len() < src.len() + super::DATA_OVERHEAD_SZ {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        let (message_type, rest) = dst.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (counter_field, data) = rest.split_at_mut(8);

        message_type.copy_from_slice(&super::DATA.to_le_bytes());
        receiver_index.copy_from_slice(&self.sending_index.to_le_bytes());
        counter_field.copy_from_slice(&counter.to_le_bytes());

        let n = {
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&counter.to_le_bytes());
            data[..src.len()].copy_from_slice(src);
            let tag = crate::crypto::session_seal_in_place(
                &self.sender_ctx,
                nonce,
                &[],
                &mut data[..src.len()],
            );
            data[src.len()..src.len() + AEAD_SIZE].copy_from_slice(&tag);
            src.len() + AEAD_SIZE
        };

        Ok(DATA_OFFSET + n)
    }

    fn receive_packet_data<'a>(
        &self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        if packet.receiver_idx != self.receiving_index {
            return Err(WireGuardError::WrongIndex);
        }
        let ct_len = packet.encrypted_encapsulated_packet.len();
        let pt_len = ct_len
            .checked_sub(AEAD_SIZE)
            .ok_or(WireGuardError::InvalidPacket)?;
        if dst.len() < pt_len {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        self.receiving_counter_quick_check(packet.counter)?;

        let ret = {
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&packet.counter.to_le_bytes());
            crate::crypto::session_open_in_place(
                &self.receiver_ctx,
                nonce,
                &[],
                dst,
                packet.encrypted_encapsulated_packet,
            )
            .map_err(|_| WireGuardError::InvalidAeadTag)?
        };

        self.receiving_counter_mark(packet.counter)?;
        Ok(ret)
    }

    pub(crate) fn receive_packet_data_in_place(
        &self,
        receiver_idx: u32,
        counter: u64,
        ct_and_tag: &mut [u8],
    ) -> Result<usize, WireGuardError> {
        let pt_len = self.open_packet_data_in_place(receiver_idx, counter, ct_and_tag)?;
        self.receiving_counter_mark(counter)?;
        Ok(pt_len)
    }

    /// Worker half of `receive_packet_data_in_place` — runs AEAD open without
    /// advancing the replay window so out-of-order worker completion cannot
    /// counterfeit duplicate/past-window rejections; callers invoke `mark_rx`
    /// in wire order during the post-pass.
    pub(crate) fn open_packet_data_in_place(
        &self,
        receiver_idx: u32,
        counter: u64,
        ct_and_tag: &mut [u8],
    ) -> Result<usize, WireGuardError> {
        if receiver_idx != self.receiving_index {
            return Err(WireGuardError::WrongIndex);
        }
        self.receiving_counter_quick_check(counter)?;

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        crate::crypto::session_decrypt_in_place(&self.receiver_ctx, nonce, &[], ct_and_tag)
            .map_err(|_| WireGuardError::InvalidAeadTag)
    }

    pub(crate) fn mark_rx(&self, counter: u64) -> Result<(), WireGuardError> {
        self.receiving_counter_mark(counter)
    }

    fn current_packet_cnt(&self) -> (u64, u64) {
        let counter_validator = self.receiving_key_counter.lock();
        (counter_validator.next, counter_validator.receive_cnt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replay_counter() {
        let mut c: ReceivingKeyCounterValidator = Default::default();

        assert!(c.mark_did_receive(0).is_ok());
        assert!(c.mark_did_receive(0).is_err());
        assert!(c.mark_did_receive(1).is_ok());
        assert!(c.mark_did_receive(1).is_err());
        assert!(c.mark_did_receive(63).is_ok());
        assert!(c.mark_did_receive(63).is_err());
        assert!(c.mark_did_receive(15).is_ok());
        assert!(c.mark_did_receive(15).is_err());

        for i in 64..N_BITS + 128 {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3).is_ok());
        for i in 0..=N_BITS * 2 {
            assert!(matches!(
                c.will_accept(i),
                Err(WireGuardError::InvalidCounter)
            ));
            assert!(c.mark_did_receive(i).is_err());
        }
        for i in N_BITS * 2 + 1..N_BITS * 3 {
            assert!(c.will_accept(i).is_ok());
        }
        assert!(matches!(
            c.will_accept(N_BITS * 3),
            Err(WireGuardError::DuplicateCounter)
        ));

        for i in (N_BITS * 2 + 1..N_BITS * 3).rev() {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72 + 125).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 63).is_ok());

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_err());
    }

    #[test]
    fn session_cached_ctx_round_trip() {
        let a = Session::new(1, 11, [9u8; 32], [7u8; 32], true);
        let b = Session::new(11, 1, [7u8; 32], [9u8; 32], false);
        let mut first = None;
        for i in 0..100u64 {
            let src = format!("packet-{i}").into_bytes();
            let mut dst = vec![0u8; src.len() + crate::noise::DATA_OVERHEAD_SZ];
            let wire_len = a.format_packet_data(&src, &mut dst).unwrap().len();
            if i == 0 {
                first = Some(dst[..wire_len].to_vec());
            }
            let r_idx = u32::from_le_bytes(dst[4..8].try_into().unwrap());
            let counter = u64::from_le_bytes(dst[8..16].try_into().unwrap());
            assert_eq!(r_idx, 11);
            assert_eq!(counter, i);
            let pt_len = b
                .receive_packet_data_in_place(r_idx, counter, &mut dst[DATA_OFFSET..wire_len])
                .expect("cached ctx opens");
            assert_eq!(&dst[DATA_OFFSET..DATA_OFFSET + pt_len], &src[..]);
        }
        let mut dup = first.expect("kept the first datagram");
        let wire_len = dup.len();
        let r_idx = u32::from_le_bytes(dup[4..8].try_into().unwrap());
        let counter = u64::from_le_bytes(dup[8..16].try_into().unwrap());
        assert!(b
            .receive_packet_data_in_place(r_idx, counter, &mut dup[DATA_OFFSET..wire_len])
            .is_err());
    }

    #[test]
    fn tx_reserve_counters_disjoint() {
        let s = Session::new(1, 11, [9u8; 32], [7u8; 32], true);
        let bases = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    bases
                        .lock()
                        .push(s.crypto.reserve_tx_counters(16).expect("below limit"));
                });
            }
        });
        let mut bases = bases.into_inner();
        bases.sort_unstable();
        assert_eq!(bases, [0, 16, 32, 48]);
    }

    #[test]
    fn format_packet_data_at_equivalence() {
        let a_fetch = Session::new(1, 11, [9u8; 32], [7u8; 32], true);
        let a_at = Session::new(1, 11, [9u8; 32], [7u8; 32], true);
        for counter in 0..32u64 {
            let src = format!("packet-{counter}").into_bytes();
            let mut d1 = vec![0u8; src.len() + crate::noise::DATA_OVERHEAD_SZ];
            let mut d2 = vec![0u8; src.len() + crate::noise::DATA_OVERHEAD_SZ];
            let n1 = a_fetch.format_packet_data(&src, &mut d1).unwrap().len();
            let n2 = a_at
                .crypto
                .format_packet_data_at(&src, &mut d2, counter)
                .unwrap();
            assert_eq!(n1, n2);
            assert_eq!(&d1[..n1], &d2[..n2], "counter {counter} diverged");
        }
    }

    #[test]
    fn format_packet_data_at_round_trip() {
        let a = Session::new(1, 11, [9u8; 32], [7u8; 32], true);
        let b = Session::new(11, 1, [7u8; 32], [9u8; 32], false);
        let mut datagrams: Vec<Vec<u8>> = Vec::new();
        for i in 0..100u64 {
            let src = format!("packet-{i}").into_bytes();
            let mut dst = vec![0u8; src.len() + crate::noise::DATA_OVERHEAD_SZ];
            let n = a.crypto.format_packet_data_at(&src, &mut dst, i).unwrap();
            dst.truncate(n);
            datagrams.push(dst);
        }
        for step in 0..100u64 {
            let i = ((step * 37 + 13) % 100) as usize;
            let mut dst = std::mem::take(&mut datagrams[i]);
            let wire_len = dst.len();
            let r_idx = u32::from_le_bytes(dst[4..8].try_into().unwrap());
            let counter = u64::from_le_bytes(dst[8..16].try_into().unwrap());
            assert_eq!(r_idx, 11);
            assert_eq!(counter, i as u64);
            let pt_len = b
                .receive_packet_data_in_place(r_idx, counter, &mut dst[DATA_OFFSET..wire_len])
                .expect("caller-counter seal opens");
            let expect = format!("packet-{i}").into_bytes();
            assert_eq!(&dst[DATA_OFFSET..DATA_OFFSET + pt_len], &expect[..]);
        }
    }
}
