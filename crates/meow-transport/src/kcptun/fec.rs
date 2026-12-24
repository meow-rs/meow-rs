use std::collections::{HashMap, HashSet};
use std::time::Instant;

use reed_solomon_erasure::galois_8::ReedSolomon;

use super::crypt::MTU_LIMIT;

// Wire layout (LE): seqid(4) | type(2) | len(2, includes itself) | payload; RS spans len..end.
pub(crate) const FEC_HEADER_SIZE: usize = 6;
pub(crate) const FEC_HEADER_SIZE_PLUS2: usize = FEC_HEADER_SIZE + 2;

pub(crate) const TYPE_DATA: u16 = 0xf1;
pub(crate) const TYPE_PARITY: u16 = 0xf2;

/// Max generation lag retained before window eviction.
const MAX_SHARD_SETS: usize = 3;

fn itimediff(a: u32, b: u32) -> i32 {
    (a.wrapping_sub(b)) as i32
}

pub(crate) struct FecEncoder {
    data_shards: usize,
    parity_shards: usize,
    shard_size: usize,
    /// Wrap ceiling (largest multiple of `shard_size` <= `u32::MAX`) so generations never split across wrap.
    paws: u32,
    next: u32,

    shard_count: usize,
    max_size: usize,
    header_offset: usize,
    payload_offset: usize,

    shard_cache: Vec<Vec<u8>>,
    /// `None` marks the first packet discontinuous (relevant when `data_shards == 1`).
    ts_latest: Option<Instant>,
    codec: ReedSolomon,
}

impl FecEncoder {
    pub(crate) fn new(
        data_shards: usize,
        parity_shards: usize,
        header_offset: usize,
    ) -> Option<Self> {
        if data_shards == 0 || parity_shards == 0 || data_shards.saturating_add(parity_shards) > 256
        {
            return None;
        }
        let codec = ReedSolomon::new(data_shards, parity_shards).ok()?;
        let shard_size = data_shards + parity_shards;
        Some(Self {
            data_shards,
            parity_shards,
            shard_size,
            paws: u32::MAX / shard_size as u32 * shard_size as u32,
            next: 0,
            shard_count: 0,
            max_size: 0,
            header_offset,
            payload_offset: header_offset + FEC_HEADER_SIZE,
            shard_cache: (0..shard_size).map(|_| vec![0u8; MTU_LIMIT]).collect(),
            ts_latest: None,
            codec,
        })
    }

    /// Seals `buf` (prefixed by `header_offset + FEC_HEADER_SIZE_PLUS2` scratch bytes) and returns parity packets on a continuous generation.
    pub(crate) fn encode(&mut self, buf: &mut [u8], rto_ms: u64) -> Vec<Vec<u8>> {
        buf[self.header_offset..self.header_offset + 4].copy_from_slice(&self.next.to_le_bytes());
        buf[self.header_offset + 4..self.payload_offset].copy_from_slice(&TYPE_DATA.to_le_bytes());
        self.next = self.next.wrapping_add(1) % self.paws;

        let payload_len = buf.len() - self.payload_offset;
        buf[self.payload_offset..self.payload_offset + 2]
            .copy_from_slice(&(payload_len as u16).to_le_bytes());

        let sz = buf.len();
        let row = &mut self.shard_cache[self.shard_count];
        // `clear` + `extend` preserves capacity across packet sizes (unlike `truncate`).
        row.clear();
        row.extend_from_slice(&buf[..sz]);
        self.shard_count += 1;
        self.max_size = self.max_size.max(sz);

        let mut parity = Vec::new();
        let now = Instant::now();
        if self.shard_count == self.data_shards {
            // Discontinuous generations skip parity emission but still advance seqids.
            let continuous = self
                .ts_latest
                .is_some_and(|t| now.duration_since(t).as_millis() < rto_ms as u128);
            if continuous {
                let max_size = self.max_size;
                let payload_offset = self.payload_offset;
                let mut shards: Vec<&mut [u8]> = Vec::with_capacity(self.shard_size);
                for row in &mut self.shard_cache {
                    row.resize(max_size, 0);
                    shards.push(&mut row[payload_offset..max_size]);
                }
                if self.codec.encode(&mut shards).is_ok() {
                    drop(shards);
                    for k in self.data_shards..self.shard_size {
                        let row = &mut self.shard_cache[k];
                        row[self.header_offset..self.header_offset + 4]
                            .copy_from_slice(&self.next.to_le_bytes());
                        row[self.header_offset + 4..self.payload_offset]
                            .copy_from_slice(&TYPE_PARITY.to_le_bytes());
                        self.next = self.next.wrapping_add(1) % self.paws;
                        parity.push(row[..max_size].to_vec());
                    }
                } else {
                    self.skip_parity();
                }
            } else {
                self.skip_parity();
            }
            self.shard_count = 0;
            self.max_size = 0;
        }
        self.ts_latest = Some(now);
        parity
    }

    fn skip_parity(&mut self) {
        self.next = self.next.wrapping_add(self.parity_shards as u32) % self.paws;
    }
}

struct FecPacket<'a>(&'a [u8]);

impl FecPacket<'_> {
    fn seqid(&self) -> u32 {
        u32::from_le_bytes(self.0[..4].try_into().unwrap())
    }
    fn flag(&self) -> u16 {
        u16::from_le_bytes(self.0[4..6].try_into().unwrap())
    }
}

#[derive(Default)]
struct ShardSet {
    seqids: HashSet<u32>,
    packets: Vec<Vec<u8>>,
    /// Ignores trailing parities once decoded (prevents duplicate recovery when `parity_shards >= data_shards`).
    completed: bool,
}

struct AutoTune {
    pulses: [(bool, u32); 258],
    head: usize,
    tail: usize,
    count: usize,
}

impl AutoTune {
    fn new() -> Self {
        Self {
            pulses: [(false, 0); 258],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn sample(&mut self, bit: bool, seq: u32) {
        self.pulses[self.tail] = (bit, seq);
        self.tail = (self.tail + 1) % 258;
        if self.count < 258 {
            self.count += 1;
        } else {
            self.head = (self.head + 1) % 258;
        }
    }

    fn find_period(&self, bit: bool) -> Option<usize> {
        if self.count < 3 {
            return None;
        }
        let mut sorted: Vec<(bool, u32)> = (0..self.count)
            .map(|i| self.pulses[(self.head + i) % 258])
            .collect();
        // `itimediff` is not a total order (breaks `sort_by`), so sort by forward distance from serial min.
        let origin = sorted.iter().map(|&(_, s)| s).fold(sorted[0].1, |acc, s| {
            if itimediff(s, acc) < 0 {
                s
            } else {
                acc
            }
        });
        sorted.sort_by_key(|&(_, s)| s.wrapping_sub(origin));

        // Scan past historical gaps and return the newest complete contiguous transition period.
        let mut found = None;
        let mut left: Option<usize> = None;
        for i in 1..sorted.len() {
            let (prev_bit, prev_seq) = sorted[i - 1];
            let (cur_bit, cur_seq) = sorted[i];
            if prev_seq.wrapping_add(1) != cur_seq {
                left = None;
                continue;
            }
            match left {
                None if prev_bit != bit && cur_bit == bit => {
                    left = Some(i);
                }
                Some(start) if prev_bit == bit && cur_bit != bit => {
                    found = Some(i - start);
                    left = None;
                }
                _ => {}
            }
        }
        found
    }
}

/// Defaults invalid/zero shard counts to 1+1 so autotune can still latch onto a peer's FEC parameters.
pub(crate) struct FecDecoder {
    data_shards: usize,
    parity_shards: usize,
    shard_size: usize,
    paws: u32,
    should_tune: bool,

    shard_set: HashMap<u32, ShardSet>,
    newest_shard_id: u32,
    has_newest: bool,
    auto_tune: AutoTune,
    codec: ReedSolomon,
}

impl FecDecoder {
    pub(crate) fn new(data_shards: usize, parity_shards: usize) -> Self {
        // Clamp invalid or >256 shard counts to 1+1 so `paws` math cannot overflow and autotune stays active.
        let (ds, ps) = if data_shards == 0
            || parity_shards == 0
            || data_shards.saturating_add(parity_shards) > 256
        {
            (1, 1)
        } else {
            (data_shards, parity_shards)
        };
        let codec = ReedSolomon::new(ds, ps).expect("bounded shard counts build");
        let shard_size = ds + ps;
        Self {
            data_shards: ds,
            parity_shards: ps,
            shard_size,
            paws: u32::MAX / shard_size as u32 * shard_size as u32,
            should_tune: false,
            shard_set: HashMap::new(),
            newest_shard_id: 0,
            has_newest: false,
            auto_tune: AutoTune::new(),
            codec,
        }
    }

    /// Decodes one decrypted packet; returns recovered `len‖payload` shards (caller feeds `r[2..2+len]` to KCP).
    pub(crate) fn decode(&mut self, pkt: &[u8]) -> Vec<Vec<u8>> {
        if pkt.len() < FEC_HEADER_SIZE_PLUS2 {
            return Vec::new();
        }
        let f = FecPacket(pkt);
        self.auto_tune.sample(f.flag() == TYPE_DATA, f.seqid());

        if f.seqid() >= self.paws {
            return Vec::new();
        }

        if (f.seqid() % self.shard_size as u32) < self.data_shards as u32 {
            if f.flag() != TYPE_DATA {
                self.should_tune = true;
            }
        } else if f.flag() != TYPE_PARITY {
            self.should_tune = true;
        }

        if self.should_tune {
            let auto_ds = self.auto_tune.find_period(true);
            let auto_ps = self.auto_tune.find_period(false);
            if let (Some(ds), Some(ps)) = (auto_ds, auto_ps) {
                // Match constructor's <=256 limit so legal 256-shard peers still tune.
                if ds > 0 && ps > 0 && ds + ps <= 256 {
                    if ds != self.data_shards || ps != self.parity_shards {
                        self.data_shards = ds;
                        self.parity_shards = ps;
                        self.shard_size = ds + ps;
                        self.shard_set.clear();
                        if let Ok(codec) = ReedSolomon::new(ds, ps) {
                            self.codec = codec;
                        }
                        self.paws = u32::MAX / self.shard_size as u32 * self.shard_size as u32;
                        self.newest_shard_id = f.seqid() / self.shard_size as u32;
                        self.has_newest = true;
                    }
                    self.should_tune = false;
                }
            }
            return Vec::new();
        }

        let shard_id = f.seqid() / self.shard_size as u32;
        let max_lag = MAX_SHARD_SETS as i32 * self.shard_size as i32;
        if self.has_newest {
            let lag = itimediff(
                self.newest_shard_id.wrapping_mul(self.shard_size as u32),
                shard_id.wrapping_mul(self.shard_size as u32),
            );
            // Drop stale generations and the i32::MIN antipode before inserting into `shard_set`.
            if lag > max_lag || lag == i32::MIN {
                return Vec::new();
            }
            if lag < 0 {
                self.newest_shard_id = shard_id;
            }
        } else {
            self.newest_shard_id = shard_id;
            self.has_newest = true;
        }

        let shard = self.shard_set.entry(shard_id).or_default();
        if shard.completed || shard.seqids.contains(&f.seqid()) {
            return Vec::new();
        }
        shard.seqids.insert(f.seqid());
        shard.packets.push(pkt.to_vec());

        let mut recovered = Vec::new();
        if shard.packets.len() >= self.data_shards {
            let num_data = shard
                .packets
                .iter()
                .filter(|p| u16::from_le_bytes(p[4..6].try_into().unwrap()) == TYPE_DATA)
                .count();
            shard.completed = true;
            shard.seqids.clear();
            if num_data < self.data_shards {
                let mut shards: Vec<Option<Vec<u8>>> = vec![None; self.shard_size];
                let mut present_data = vec![false; self.shard_size];
                let mut maxlen = 0usize;
                for pkt in shard.packets.drain(..) {
                    let seqid = u32::from_le_bytes(pkt[..4].try_into().unwrap());
                    let flag = u16::from_le_bytes(pkt[4..6].try_into().unwrap());
                    let idx = (seqid % self.shard_size as u32) as usize;
                    if flag == TYPE_DATA {
                        present_data[idx] = true;
                    }
                    maxlen = maxlen.max(pkt.len() - FEC_HEADER_SIZE);
                    shards[idx] = Some(pkt[FEC_HEADER_SIZE..].to_vec());
                }
                for d in shards.iter_mut().flatten() {
                    d.resize(maxlen, 0);
                }
                if self.codec.reconstruct_data(&mut shards).is_ok() {
                    for (k, row) in shards.iter_mut().enumerate().take(self.data_shards) {
                        if !present_data[k] {
                            if let Some(d) = row.take() {
                                recovered.push(d);
                            }
                        }
                    }
                }
            } else {
                shard.packets.clear();
            }
        }

        let shard_size = self.shard_size as u32;
        let newest = self.newest_shard_id;
        self.shard_set.retain(|&sid, _| {
            let d = itimediff(
                newest.wrapping_mul(shard_size),
                sid.wrapping_mul(shard_size),
            );
            (0..=max_lag).contains(&d)
        });

        recovered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_encoder(ds: usize, ps: usize) -> FecEncoder {
        FecEncoder::new(ds, ps, 0).unwrap()
    }

    fn data_packet(payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; FEC_HEADER_SIZE_PLUS2];
        pkt.extend_from_slice(payload);
        pkt
    }

    fn shard_payloads(pkt: &[u8]) -> &[u8] {
        let len = u16::from_le_bytes(pkt[6..8].try_into().unwrap()) as usize;
        &pkt[8..6 + len]
    }

    #[test]
    fn disabled_when_shards_zero() {
        assert!(FecEncoder::new(0, 0, 0).is_none());
        assert!(FecEncoder::new(10, 0, 0).is_none());
        assert!(FecEncoder::new(0, 3, 0).is_none());
        assert!(FecEncoder::new(200, 100, 0).is_none());
    }

    #[test]
    fn roundtrip_no_loss() {
        let mut enc = make_encoder(3, 2);
        let mut dec = FecDecoder::new(3, 2);
        for i in 0..6u8 {
            let mut pkt = data_packet(&[i; 17]);
            let parity = enc.encode(&mut pkt, 1000);
            assert_eq!(parity.len(), if i % 3 == 2 { 2 } else { 0 });
            assert!(dec.decode(&pkt).is_empty());
            for p in &parity {
                assert!(dec.decode(p).is_empty());
            }
            assert_eq!(shard_payloads(&pkt), &[i; 17]);
        }
    }

    #[test]
    fn recovers_lost_data_shard() {
        let mut enc = make_encoder(4, 2);
        let mut dec = FecDecoder::new(4, 2);
        let mut packets = Vec::new();
        let mut parity = Vec::new();
        for i in 0..4u8 {
            let mut pkt = data_packet(&vec![i + 1; 100 + i as usize]);
            parity.extend(enc.encode(&mut pkt, 1000));
            packets.push(pkt);
        }
        assert_eq!(parity.len(), 2);
        let mut recovered = Vec::new();
        for pkt in packets.iter().skip(2).chain(parity.iter()) {
            recovered.extend(dec.decode(pkt));
        }
        recovered.extend(dec.decode(&packets[0]));
        assert_eq!(recovered.len(), 2);
        let len = u16::from_le_bytes(recovered[1][..2].try_into().unwrap()) as usize;
        assert_eq!(&recovered[1][2..len], &vec![2u8; 101][..]);
    }

    #[test]
    fn duplicate_and_short_packets_ignored() {
        let mut dec = FecDecoder::new(3, 2);
        let mut enc = make_encoder(3, 2);
        let mut pkt = data_packet(&[7u8; 20]);
        enc.encode(&mut pkt, 1000);
        assert!(dec.decode(&pkt).is_empty());
        assert!(dec.decode(&pkt).is_empty());
        assert!(dec.decode(&[0u8; 5]).is_empty());
    }

    #[test]
    fn decoder_autotunes_to_peer_ratio() {
        let mut enc = make_encoder(2, 1);
        let mut dec = FecDecoder::new(4, 2);
        for gen in 0..2u8 {
            let mut a = data_packet(&[gen; 33]);
            let mut b = data_packet(&[gen + 10; 33]);
            assert!(enc.encode(&mut a, 1000).is_empty());
            let par = enc.encode(&mut b, 1000);
            assert_eq!(par.len(), 1);
            assert!(dec.decode(&a).is_empty());
            assert!(dec.decode(&b).is_empty());
            for p in &par {
                dec.decode(p);
            }
        }

        let mut pkt = data_packet(&[9u8; 33]);
        assert!(enc.encode(&mut pkt, 1000).is_empty());
        let mut dropped = data_packet(&[8u8; 33]);
        let parity = enc.encode(&mut dropped, 1000);
        assert_eq!(parity.len(), 1);

        let mut recovered = dec.decode(&pkt);
        for p in &parity {
            recovered.extend(dec.decode(p));
        }
        assert_eq!(recovered.len(), 1, "tuned decoder must recover a loss");
        let len = u16::from_le_bytes(recovered[0][..2].try_into().unwrap()) as usize;
        assert_eq!(&recovered[0][2..len], &[8u8; 33][..]);
    }

    #[test]
    fn completed_generation_skips_trailing_parities_when_ps_ge_ds() {
        let mut enc = make_encoder(2, 3);
        let mut dec = FecDecoder::new(2, 3);
        let mut w0 = data_packet(b"warm0");
        let _ = enc.encode(&mut w0, 1000);
        let mut w1 = data_packet(b"warm1");
        let wp = enc.encode(&mut w1, 1000);
        assert!(dec.decode(&w0).is_empty());
        assert!(dec.decode(&w1).is_empty());
        for p in &wp {
            assert!(
                dec.decode(p).is_empty(),
                "trailing parity after lossless gen must not reconstruct"
            );
        }

        let mut d0 = data_packet(b"hello-0");
        let _ = enc.encode(&mut d0, 1000);
        let mut d1 = data_packet(b"hello-1");
        let parities = enc.encode(&mut d1, 1000);
        assert_eq!(parities.len(), 3);
        assert!(dec.decode(&d0).is_empty());
        let first = dec.decode(&parities[0]);
        assert_eq!(first.len(), 1);
        assert!(
            dec.decode(&parities[1]).is_empty(),
            "second parity must not trigger duplicate reconstruction"
        );
        assert!(
            dec.decode(&parities[2]).is_empty(),
            "third parity must not trigger duplicate reconstruction"
        );
    }

    #[test]
    fn autotune_recovers_past_historical_seqid_gap() {
        let mut enc = make_encoder(3, 2);
        let mut dec = FecDecoder::new(2, 1);
        // Feed a burst with an early dropped packet (gap) followed by two contiguous generations.
        let mut pkts = Vec::new();
        for i in 0..9u8 {
            let mut p = data_packet(&[i; 16]);
            let par = enc.encode(&mut p, 1000);
            pkts.push(p);
            pkts.extend(par);
        }
        // Drop packet #1 to introduce a gap at the front of the ring buffer.
        for (idx, p) in pkts.iter().enumerate() {
            if idx == 1 {
                continue;
            }
            let _ = dec.decode(p);
        }
        assert_eq!((dec.data_shards, dec.parity_shards), (3, 2));
        assert!(!dec.should_tune);
    }
}
