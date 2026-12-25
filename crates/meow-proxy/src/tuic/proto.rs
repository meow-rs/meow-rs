//! TUIC v5 wire framing (RFC 5705 exporter auth, Connect/Packet/Dissociate/Heartbeat).
//!
//! Wire format follows the public TUIC v5 protocol description:
//! version `0x05`, commands `0x00..=0x04`, big-endian address and fragment fields.
//! The Rust reference implementations iway (MIT) and shoes (MIT) were used only
//! to cross-check the layout; this implementation is original.

use super::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Protocol version byte.
pub const VERSION: u8 = 0x05;
/// Authenticate command.
pub const CMD_AUTHENTICATE: u8 = 0x00;
/// Connect (TCP) command.
pub const CMD_CONNECT: u8 = 0x01;
/// Packet (UDP) command.
pub const CMD_PACKET: u8 = 0x02;
/// Dissociate command.
pub const CMD_DISSOCIATE: u8 = 0x03;
/// Heartbeat command.
pub const CMD_HEARTBEAT: u8 = 0x04;

/// Fixed Packet header bytes before the address field.
const PACKET_FIXED_LEN: usize = 10;

/// TUIC target address carried in Connect/Packet commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// IPv4/IPv6 literal and port.
    Ip(SocketAddr),
    /// Domain name and port; the server resolves it.
    Domain(String, u16),
}

impl Target {
    /// Build a target from a host string (IP literal or domain) and port.
    pub fn from_host_port(host: &str, port: u16) -> Result<Self> {
        let host = host.trim();
        if host.is_empty() {
            return Err(Error::protocol("empty TUIC target host"));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::Ip(SocketAddr::new(ip, port)));
        }
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::Ip(SocketAddr::new(ip, port)));
        }
        if host.len() > 255 {
            return Err(Error::protocol("TUIC target domain exceeds 255 bytes"));
        }
        Ok(Self::Domain(host.to_string(), port))
    }

    /// Parse `host:port` (IPv6 brackets supported).
    pub fn parse(text: &str) -> Result<Self> {
        if let Ok(addr) = text.parse::<SocketAddr>() {
            return Ok(Self::Ip(addr));
        }
        let Some((host, port)) = text.rsplit_once(':') else {
            return Err(Error::protocol(format!("invalid TUIC target: {text}")));
        };
        let port = port
            .parse::<u16>()
            .map_err(|_| Error::protocol(format!("invalid TUIC target port: {text}")))?;
        Self::from_host_port(host, port)
    }

    /// Render the target as `host:port` for logs and metadata.
    pub fn authority(&self) -> String {
        match self {
            Self::Ip(addr) => addr.to_string(),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }

    /// Encode the TUIC address field.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Ip(SocketAddr::V4(addr)) => {
                out.push(0x01);
                out.extend_from_slice(&addr.ip().octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            Self::Ip(SocketAddr::V6(addr)) => {
                out.push(0x02);
                out.extend_from_slice(&addr.ip().octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            Self::Domain(host, port) => {
                let bytes = host.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(Error::protocol("TUIC target domain must be 1..=255 bytes"));
                }
                out.push(0x00);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Convert an IP target to a SocketAddr; domain targets return `None`.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Ip(addr) => Some(*addr),
            Self::Domain(_, _) => None,
        }
    }
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
    if input.len() < count {
        return Err(Error::protocol("truncated TUIC frame"));
    }
    let (value, rest) = input.split_at(count);
    *input = rest;
    Ok(value)
}

/// Decode a TUIC address field. `0xff` (None) returns `Ok(None)`.
pub(crate) fn decode_address(input: &mut &[u8]) -> Result<Option<Target>> {
    let kind = take(input, 1)?[0];
    let target = match kind {
        0xff => return Ok(None),
        0x00 => {
            let len = take(input, 1)?[0] as usize;
            if len == 0 {
                return Err(Error::protocol("empty TUIC address domain"));
            }
            let raw = take(input, len)?;
            let host = std::str::from_utf8(raw)
                .map_err(|_| Error::protocol("TUIC address domain is not UTF-8"))?;
            let port = u16::from_be_bytes(
                take(input, 2)?
                    .try_into()
                    .map_err(|_| Error::protocol("truncated TUIC port"))?,
            );
            Target::Domain(host.to_string(), port)
        }
        0x01 => {
            let octets: [u8; 4] = take(input, 4)?
                .try_into()
                .map_err(|_| Error::protocol("truncated TUIC IPv4"))?;
            let port = u16::from_be_bytes(
                take(input, 2)?
                    .try_into()
                    .map_err(|_| Error::protocol("truncated TUIC port"))?,
            );
            Target::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 => {
            let octets: [u8; 16] = take(input, 16)?
                .try_into()
                .map_err(|_| Error::protocol("truncated TUIC IPv6"))?;
            let port = u16::from_be_bytes(
                take(input, 2)?
                    .try_into()
                    .map_err(|_| Error::protocol("truncated TUIC port"))?,
            );
            Target::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => {
            return Err(Error::protocol(format!(
                "invalid TUIC address type: 0x{other:02x}"
            )));
        }
    };
    Ok(Some(target))
}

/// Build an `Authenticate` command frame.
pub fn authenticate_frame(uuid: &[u8; 16], token: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 16 + 32);
    out.push(VERSION);
    out.push(CMD_AUTHENTICATE);
    out.extend_from_slice(uuid);
    out.extend_from_slice(token);
    out
}

/// Build a `Connect` command frame.
pub fn connect_frame(target: &Target) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2 + 1 + 16 + 2);
    out.push(VERSION);
    out.push(CMD_CONNECT);
    target.encode(&mut out)?;
    Ok(out)
}

/// Build a `Dissociate` command frame.
pub fn dissociate_frame(session_id: u16) -> [u8; 4] {
    [
        VERSION,
        CMD_DISSOCIATE,
        (session_id >> 8) as u8,
        session_id as u8,
    ]
}

/// Build a `Heartbeat` command frame.
pub fn heartbeat_frame() -> [u8; 2] {
    [VERSION, CMD_HEARTBEAT]
}

/// Parsed `Packet` fragment.
#[derive(Debug, PartialEq, Eq)]
pub struct PacketFragment<'a> {
    /// UDP association id.
    pub session_id: u16,
    /// Per-association packet id.
    pub packet_id: u16,
    /// Total fragments in this packet.
    pub frag_total: u8,
    /// This fragment's index (`0..frag_total`).
    pub frag_id: u8,
    /// Target/source address; present on the first fragment, `None` on later ones.
    pub target: Option<Target>,
    /// Payload slice for this fragment.
    pub payload: &'a [u8],
}

/// Parse a `Packet` command frame from a QUIC datagram.
pub fn decode_packet(input: &[u8]) -> Result<PacketFragment<'_>> {
    let mut rest = input;
    if take(&mut rest, 2)? != [VERSION, CMD_PACKET] {
        return Err(Error::protocol("invalid TUIC packet command"));
    }
    if rest.len() < PACKET_FIXED_LEN - 2 {
        return Err(Error::protocol("short TUIC packet"));
    }
    let session_id = u16::from_be_bytes(
        take(&mut rest, 2)?
            .try_into()
            .map_err(|_| Error::protocol("truncated TUIC session id"))?,
    );
    let packet_id = u16::from_be_bytes(
        take(&mut rest, 2)?
            .try_into()
            .map_err(|_| Error::protocol("truncated TUIC packet id"))?,
    );
    let frag_total = take(&mut rest, 1)?[0];
    let frag_id = take(&mut rest, 1)?[0];
    let size = u16::from_be_bytes(
        take(&mut rest, 2)?
            .try_into()
            .map_err(|_| Error::protocol("truncated TUIC packet size"))?,
    ) as usize;
    let target = decode_address(&mut rest)?;
    if rest.len() != size {
        return Err(Error::protocol("TUIC packet payload size mismatch"));
    }
    if frag_id == 0 && target.is_none() {
        return Err(Error::protocol("TUIC first fragment has no address"));
    }
    if frag_total == 0 || frag_id >= frag_total {
        return Err(Error::protocol("invalid TUIC fragment range"));
    }
    Ok(PacketFragment {
        session_id,
        packet_id,
        frag_total,
        frag_id,
        target,
        payload: rest,
    })
}

/// Encode one UDP payload into `Packet` fragments no larger than `mtu` bytes.
pub fn encode_packets(
    session_id: u16,
    packet_id: u16,
    target: &Target,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut address = Vec::with_capacity(259);
    target.encode(&mut address)?;
    let fixed = PACKET_FIXED_LEN + address.len();
    let chunk = mtu
        .checked_sub(fixed)
        .filter(|n| *n > 0)
        .ok_or_else(|| Error::protocol("TUIC datagram MTU too small for address"))?;
    let frag_total = payload.len().div_ceil(chunk).max(1);
    if frag_total > 255 || payload.len() > 65535 {
        return Err(Error::protocol("TUIC UDP payload too large"));
    }
    let mut packets = Vec::with_capacity(frag_total);
    for frag_id in 0..frag_total {
        let start = frag_id * chunk;
        let end = (start + chunk).min(payload.len());
        let part = &payload[start..end];
        let mut out = Vec::with_capacity(PACKET_FIXED_LEN + address.len() + part.len());
        out.push(VERSION);
        out.push(CMD_PACKET);
        out.extend_from_slice(&session_id.to_be_bytes());
        out.extend_from_slice(&packet_id.to_be_bytes());
        out.push(frag_total as u8);
        out.push(frag_id as u8);
        out.extend_from_slice(&(part.len() as u16).to_be_bytes());
        if frag_id == 0 {
            out.extend_from_slice(&address);
        } else {
            out.push(0xff);
        }
        out.extend_from_slice(part);
        packets.push(out);
    }
    Ok(packets)
}

/// Encode one UDP payload as a single non-fragmented `Packet` command (used
/// by `udp-relay-mode: quic`, where the QUIC stream carries the whole frame).
pub fn encode_packet_single(
    session_id: u16,
    packet_id: u16,
    target: &Target,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() > 65535 {
        return Err(Error::Io(meow_common::per_packet_payload_budget_error(
            "tuic udp: payload too large",
        )));
    }
    let mut address = Vec::with_capacity(259);
    target.encode(&mut address)?;
    let mut out = Vec::with_capacity(PACKET_FIXED_LEN + address.len() + payload.len());
    out.push(VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(1);
    out.push(0);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&address);
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_round_trips_all_variants() {
        let targets = [
            Target::Ip("127.0.0.1:53".parse().unwrap()),
            Target::Ip("[2001:db8::1]:443".parse().unwrap()),
            Target::Domain("example.com".into(), 8443),
        ];
        for target in targets {
            let mut out = Vec::new();
            target.encode(&mut out).unwrap();
            let mut input = out.as_slice();
            let decoded = decode_address(&mut input).unwrap().unwrap();
            assert_eq!(decoded, target);
            assert!(input.is_empty());
        }
    }

    #[test]
    fn packets_fragment_and_decode() {
        let target = Target::Domain("example.com".into(), 53);
        let payload = vec![0xabu8; 3000];
        let packets = encode_packets(7, 9, &target, &payload, 1200).unwrap();
        assert!(packets.len() > 1);
        let mut restored = Vec::new();
        for (idx, packet) in packets.iter().enumerate() {
            let frag = decode_packet(packet).unwrap();
            assert_eq!(frag.session_id, 7);
            assert_eq!(frag.packet_id, 9);
            assert_eq!(frag.frag_total as usize, packets.len());
            assert_eq!(frag.frag_id as usize, idx);
            if idx == 0 {
                assert_eq!(frag.target, Some(target.clone()));
            } else {
                assert_eq!(frag.target, None);
            }
            restored.extend_from_slice(frag.payload);
        }
        assert_eq!(restored, payload);
    }

    #[test]
    fn empty_payload_is_one_fragment() {
        let target = Target::Ip("127.0.0.1:53".parse().unwrap());
        let packets = encode_packets(1, 1, &target, &[], 1200).unwrap();
        assert_eq!(packets.len(), 1);
        let frag = decode_packet(&packets[0]).unwrap();
        assert_eq!(frag.frag_total, 1);
        assert!(frag.payload.is_empty());
    }

    #[test]
    fn small_dgram_budget_fragments_and_reassembles() {
        let target = Target::Ip("127.0.0.1:53".parse().unwrap());
        let payload = vec![0x5au8; 200];
        let packets = encode_packets(3, 4, &target, &payload, 60).unwrap();
        assert!(packets.len() > 1, "budget must fragment the payload");
        assert!(
            packets.iter().all(|packet| packet.len() <= 60),
            "every frame fits the writable dgram budget"
        );
        let mut restored = Vec::new();
        for packet in packets {
            let frag = decode_packet(&packet).unwrap();
            restored.extend_from_slice(frag.payload);
        }
        assert_eq!(restored, payload);
        assert!(
            encode_packets(3, 4, &target, &payload, 12).is_err(),
            "a budget too small for the address header is rejected"
        );
    }

    #[test]
    fn rejects_malformed_frames() {
        assert!(decode_packet(&[5, 2]).is_err());
        assert!(decode_packet(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 53]).is_err());
        assert!(decode_packet(&[5, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0xff]).is_err());
        assert!(Target::from_host_port("", 1).is_err());
        assert!(Target::from_host_port(&"x".repeat(256), 1).is_err());
    }

    #[test]
    fn command_frames_have_expected_prefixes() {
        let uuid = [0x11u8; 16];
        let token = [0x22u8; 32];
        let auth = authenticate_frame(&uuid, &token);
        assert_eq!(&auth[..2], &[5, 0]);
        assert_eq!(auth.len(), 50);
        let connect = connect_frame(&Target::Ip("127.0.0.1:80".parse().unwrap())).unwrap();
        assert_eq!(&connect[..2], &[5, 1]);
        assert_eq!(dissociate_frame(0x1234), [5, 3, 0x12, 0x34]);
        assert_eq!(heartbeat_frame(), [5, 4]);
    }
}
