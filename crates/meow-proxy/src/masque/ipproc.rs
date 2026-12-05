//! Per-packet IP validation and TTL processing at the MASQUE tunnel
//! boundary — spec §5's forwarding contract. Both directions validate
//! structure; only the outbound (stack → tunnel) direction decrements
//! TTL/Hop Limit, exactly once per packet, because the driver's retry
//! path re-encodes the already-processed queue head. Validation is
//! read-only; the decrement mutations run only after validation passes,
//! so a rejected packet is never half-mutated.

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpRejection {
    /// Header or payload shorter than its own length fields require.
    Truncated,
    /// Neither IPv4 nor IPv6, or version/length fields inconsistent.
    BadHeader,
    /// IPv4 MF/offset set, or an IPv6 Fragment header present — first
    /// version drops all fragments, no reassembly.
    Fragment,
    /// IPv6 payload length zero — jumbograms are out of scope.
    Jumbogram,
    /// TTL/Hop Limit was `<= 1` at the tunnel boundary.
    TtlExhausted,
    /// Inbound destination is not one of the session's inner addresses.
    ForeignDestination,
    /// Bytes follow the declared end of the packet — one DATAGRAM
    /// carries exactly one packet, so trailing bytes are a malformed
    /// wire image, never padding.
    Trailing,
    /// Larger than the frozen inner MTU — no lawful path carried this.
    MtuExceeded,
}

impl IpRejection {
    pub(crate) fn index(self) -> usize {
        match self {
            Self::Truncated => 0,
            Self::BadHeader => 1,
            Self::Fragment => 2,
            Self::Jumbogram => 3,
            Self::TtlExhausted => 4,
            Self::ForeignDestination => 5,
            Self::Trailing => 6,
            Self::MtuExceeded => 7,
        }
    }
}

pub(crate) const IP_REJECTION_KINDS: usize = 8;

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (pairs, remainder) = data.as_chunks::<2>();
    for pair in pairs {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn validate_v4(pkt: &[u8]) -> Result<usize, IpRejection> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return Err(IpRejection::BadHeader);
    }
    let ihl = usize::from(pkt[0] & 0x0f);
    if ihl < 5 {
        return Err(IpRejection::BadHeader);
    }
    let hdr_len = ihl * 4;
    if hdr_len > pkt.len() {
        return Err(IpRejection::Truncated);
    }
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total < hdr_len || total > pkt.len() {
        return Err(IpRejection::BadHeader);
    }
    if total != pkt.len() {
        return Err(IpRejection::Trailing);
    }
    // MF is bit 13 of the flags+offset word, offset the low 13 bits —
    // one mask catches both, and either means a fragment.
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if frag & 0x3fff != 0 {
        return Err(IpRejection::Fragment);
    }
    Ok(hdr_len)
}

fn validate_v6(pkt: &[u8]) -> Result<(), IpRejection> {
    if pkt.len() < 40 || pkt[0] >> 4 != 6 {
        return Err(IpRejection::BadHeader);
    }
    let plen = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    if plen == 0 {
        return Err(IpRejection::Jumbogram);
    }
    if plen + 40 > pkt.len() {
        return Err(IpRejection::Truncated);
    }
    if plen + 40 != pkt.len() {
        return Err(IpRejection::Trailing);
    }
    // Extension-header boundary walk: each step advances by at least 8
    // bytes inside the declared payload, so the chain terminates at the
    // upper-layer header or the first malformed bound. A Fragment
    // header anywhere in the chain rejects the packet.
    let end = 40 + plen;
    let mut next = pkt[6];
    let mut off = 40usize;
    loop {
        match next {
            0 | 43 | 60 => {
                if off + 2 > end {
                    return Err(IpRejection::Truncated);
                }
                let hlen = (usize::from(pkt[off + 1]) + 1) * 8;
                if off + hlen > end {
                    return Err(IpRejection::Truncated);
                }
                next = pkt[off];
                off += hlen;
            }
            51 => {
                if off + 2 > end {
                    return Err(IpRejection::Truncated);
                }
                let hlen = (usize::from(pkt[off + 1]) + 2) * 4;
                if off + hlen > end {
                    return Err(IpRejection::Truncated);
                }
                next = pkt[off];
                off += hlen;
            }
            44 => return Err(IpRejection::Fragment),
            _ => break,
        }
    }
    Ok(())
}

/// Stack → tunnel: validate, then decrement TTL/Hop Limit once. The
/// caller guarantees once-per-packet processing (the queue head is
/// mutated in place, so a flow-control retry re-reads the finished
/// packet rather than re-entering here). IPv4's header checksum is
/// recomputed over the full IHL; transport checksums do not cover the
/// TTL field and stay untouched.
pub(crate) fn process_outbound(pkt: &mut [u8]) -> Result<(), IpRejection> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => {
            let hdr_len = validate_v4(pkt)?;
            let ttl = pkt[8];
            if ttl <= 1 {
                return Err(IpRejection::TtlExhausted);
            }
            pkt[8] = ttl - 1;
            pkt[10] = 0;
            pkt[11] = 0;
            let sum = checksum(&pkt[..hdr_len]);
            pkt[10..12].copy_from_slice(&sum.to_be_bytes());
            Ok(())
        }
        Some(6) => {
            validate_v6(pkt)?;
            let hop = pkt[7];
            if hop <= 1 {
                return Err(IpRejection::TtlExhausted);
            }
            pkt[7] = hop - 1;
            Ok(())
        }
        _ => Err(IpRejection::BadHeader),
    }
}

/// Tunnel → stack: structural validation, the frozen-MTU ceiling and
/// the session-address check only — inbound never decrements a second
/// time, and this path does not mutate or copy the packet. `max_len`
/// is the frozen inner MTU once the session publishes Ready; `None`
/// before the freeze skips the ceiling check.
pub(crate) fn validate_inbound(
    pkt: &[u8],
    inner: &[Option<IpAddr>; 2],
    max_len: Option<usize>,
) -> Result<(), IpRejection> {
    if max_len.is_some_and(|max| pkt.len() > max) {
        return Err(IpRejection::MtuExceeded);
    }
    let dst = match pkt.first().map(|b| b >> 4) {
        Some(4) => {
            if pkt.len() < 20 {
                return Err(IpRejection::Truncated);
            }
            validate_v4(pkt)?;
            IpAddr::from([pkt[16], pkt[17], pkt[18], pkt[19]])
        }
        Some(6) => {
            if pkt.len() < 40 {
                return Err(IpRejection::Truncated);
            }
            validate_v6(pkt)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[24..40]);
            IpAddr::from(octets)
        }
        _ => return Err(IpRejection::BadHeader),
    };
    let ours = match dst {
        IpAddr::V4(_) => inner[0],
        IpAddr::V6(_) => inner[1],
    };
    if ours != Some(dst) {
        return Err(IpRejection::ForeignDestination);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn v4_packet(ttl: u8, total: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; total as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = ttl;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt
    }

    fn v6_packet(hop: u8, next: u8, plen: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + plen as usize];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&plen.to_be_bytes());
        pkt[6] = next;
        pkt[7] = hop;
        let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt
    }

    fn inner_addrs() -> [Option<IpAddr>; 2] {
        [
            Some(IpAddr::from([10, 0, 0, 2])),
            Some("2001:db8::1".parse().unwrap()),
        ]
    }

    /// One DATAGRAM carries exactly one packet: bytes past the declared
    /// length are not padding, they are a malformed wire image — drop.
    #[test]
    fn inbound_rejects_trailing_bytes() {
        let inner = inner_addrs();
        // v4: total length 20 but 28 bytes on the wire.
        let mut v4 = v4_packet(64, 20);
        v4.extend_from_slice(&[0u8; 8]);
        assert!(validate_inbound(&v4, &inner, None).is_err());
        // v6: payload length covers 8 bytes but 16 follow the header.
        let mut v6 = v6_packet(64, 6, 8);
        v6.extend_from_slice(&[0u8; 8]);
        assert!(validate_inbound(&v6, &inner, None).is_err());
        // Exact-length packets still pass.
        assert!(validate_inbound(&v4_packet(64, 20), &inner, None).is_ok());
        assert!(validate_inbound(&v6_packet(64, 6, 8), &inner, None).is_ok());
    }

    /// The frozen-MTU ceiling: inbound packets larger than the frozen
    /// inner MTU cannot be lawfully transported — drop oversized, pass
    /// exact-fit. `None` (pre-freeze) skips the check entirely.
    #[test]
    fn inbound_enforces_frozen_mtu_when_set() {
        let inner = inner_addrs();
        let pkt = v4_packet(64, 20);
        assert!(validate_inbound(&pkt, &inner, Some(20)).is_ok());
        assert!(validate_inbound(&pkt, &inner, Some(19)).is_err());
        let big = v4_packet(64, 1500);
        assert!(validate_inbound(&big, &inner, None).is_ok());
        assert!(validate_inbound(&big, &inner, Some(1280)).is_err());
    }

    #[test]
    fn outbound_v4_decrements_and_fixes_checksum() {
        let mut pkt = v4_packet(64, 20);
        process_outbound(&mut pkt).unwrap();
        assert_eq!(pkt[8], 63);
        let sum = u16::from_be_bytes([pkt[10], pkt[11]]);
        assert_ne!(sum, 0);
        pkt[10] = 0;
        pkt[11] = 0;
        assert_eq!(checksum(&pkt[..20]), sum);
    }

    #[test]
    fn outbound_v4_options_cover_full_ihl() {
        let mut pkt = v4_packet(64, 24);
        pkt[0] = 0x46; // IHL 6 — one option word
        pkt[2..4].copy_from_slice(&24u16.to_be_bytes());
        pkt[20..24].copy_from_slice(&[1, 1, 1, 1]);
        process_outbound(&mut pkt).unwrap();
        assert_eq!(pkt[8], 63);
    }

    #[test]
    fn outbound_v4_ttl_one_drops() {
        let mut pkt = v4_packet(1, 20);
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::TtlExhausted));
    }

    #[test]
    fn outbound_v4_fragment_drops() {
        let mut pkt = v4_packet(64, 20);
        pkt[6] = 0x20; // MF set
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::Fragment));
        let mut pkt = v4_packet(64, 20);
        pkt[7] = 0x01; // nonzero offset
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::Fragment));
    }

    #[test]
    fn outbound_v4_bad_lengths_drop() {
        let mut pkt = v4_packet(64, 20);
        pkt[2..4].copy_from_slice(&10u16.to_be_bytes()); // total < header
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::BadHeader));
        let mut pkt = v4_packet(64, 20);
        pkt[0] = 0x44; // IHL below minimum
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::BadHeader));
        let mut pkt = v4_packet(64, 20);
        pkt[2..4].copy_from_slice(&100u16.to_be_bytes()); // total beyond buffer
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::BadHeader));
    }

    #[test]
    fn outbound_v6_decrements_hop_limit() {
        let mut pkt = v6_packet(64, 6, 8);
        process_outbound(&mut pkt).unwrap();
        assert_eq!(pkt[7], 63);
    }

    #[test]
    fn outbound_v6_hop_one_drops() {
        let mut pkt = v6_packet(1, 6, 8);
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::TtlExhausted));
    }

    #[test]
    fn outbound_v6_fragment_header_drops() {
        // Fragment header chained after hop-by-hop: hbh len 0 → 8 bytes,
        // its next field points at 44.
        let mut pkt = v6_packet(64, 0, 16);
        pkt[40] = 44;
        pkt[41] = 0;
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::Fragment));
    }

    #[test]
    fn outbound_v6_ext_chain_passes() {
        // hop-by-hop (8 bytes) → dest-opts (8 bytes) → TCP.
        let mut pkt = v6_packet(64, 0, 16);
        pkt[40] = 60; // hbh next = dest-opts
        pkt[41] = 0;
        pkt[48] = 6; // dest-opts next = TCP
        pkt[49] = 0;
        process_outbound(&mut pkt).unwrap();
        assert_eq!(pkt[7], 63);
    }

    #[test]
    fn outbound_v6_ext_overrun_drops() {
        let mut pkt = v6_packet(64, 0, 8);
        pkt[41] = 5; // claims 48 bytes in an 8-byte payload
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::Truncated));
    }

    #[test]
    fn outbound_v6_jumbogram_drops() {
        let mut pkt = v6_packet(64, 6, 0);
        pkt.truncate(40);
        assert_eq!(process_outbound(&mut pkt), Err(IpRejection::Jumbogram));
    }

    #[test]
    fn inbound_foreign_destination_drops() {
        let pkt = v4_packet(64, 20);
        let inner = [Some(IpAddr::from([10, 0, 0, 9])), None];
        assert_eq!(
            validate_inbound(&pkt, &inner, None),
            Err(IpRejection::ForeignDestination)
        );
    }

    #[test]
    fn inbound_matching_passes_without_decrement() {
        let pkt = v4_packet(64, 20);
        let inner = [Some(IpAddr::from([10, 0, 0, 2])), None];
        validate_inbound(&pkt, &inner, None).unwrap();
        assert_eq!(pkt[8], 64);
    }

    #[test]
    fn inbound_v6_matching_passes() {
        let pkt = v6_packet(64, 6, 8);
        let inner = [
            None,
            Some(IpAddr::from("2001:db8::1".parse::<Ipv6Addr>().unwrap())),
        ];
        validate_inbound(&pkt, &inner, None).unwrap();
    }

    #[test]
    fn inbound_truncated_drops() {
        let pkt = v4_packet(64, 20);
        let inner = [Some(IpAddr::from([10, 0, 0, 2])), None];
        assert_eq!(
            validate_inbound(&pkt[..10], &inner, None),
            Err(IpRejection::Truncated)
        );
    }
}
