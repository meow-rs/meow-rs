//! `uot.AddrParser` per-packet layout: `ATYP(u8) | Addr(var) | Port(u16be)` (ATYP 0/1/2 is UoT's table, not SOCKS5).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use meow_common::error::{MeowError, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const UOT_ATYP_IPV4: u8 = 0x00;
pub(crate) const UOT_ATYP_IPV6: u8 = 0x01;
pub(crate) const UOT_ATYP_DOMAIN: u8 = 0x02;

/// SOCKS5 address-family bytes — the **one-shot UoT request** header only
/// (the per-packet header uses the uot family table above).
#[cfg(any(feature = "anytls", feature = "tuic"))]
pub(crate) const SOCKS5_ATYP_IPV4: u8 = 0x01;
#[cfg(any(feature = "anytls", feature = "tuic"))]
pub(crate) const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
#[cfg(any(feature = "anytls", feature = "tuic"))]
pub(crate) const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// Encode the one-shot UoT bind request: `isConnect = 0` followed by the
/// session's nominal destination in SOCKS5 form. Shared by AnyTLS and TUIC
/// `udp-over-stream` (both target `sp.v2.udp-over-tcp.arpa`). In non-connect
/// mode the server ignores this address (it routes per packet), but upstream
/// still sends it and its serializer rejects an empty address, so mirror
/// mihomo and send the resolved destination — falling back to the hostname
/// when the metadata has no IP yet.
#[cfg(any(feature = "anytls", feature = "tuic"))]
pub(crate) fn encode_uot_bind_request(metadata: &meow_common::Metadata) -> Vec<u8> {
    let mut buf = Vec::with_capacity(24);
    buf.push(0); // isConnect = false
    match metadata.dst_ip {
        Some(IpAddr::V4(v4)) => {
            buf.push(SOCKS5_ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => {
                buf.push(SOCKS5_ATYP_IPV4);
                buf.extend_from_slice(&v4.octets());
            }
            None => {
                buf.push(SOCKS5_ATYP_IPV6);
                buf.extend_from_slice(&v6.octets());
            }
        },
        None => {
            let host = metadata.host.as_bytes();
            if host.is_empty() || host.len() > 255 {
                buf.push(SOCKS5_ATYP_IPV4);
                buf.extend_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
            } else {
                buf.push(SOCKS5_ATYP_DOMAIN);
                buf.push(host.len() as u8);
                buf.extend_from_slice(host);
            }
        }
    }
    buf.extend_from_slice(&metadata.dst_port.to_be_bytes());
    buf
}

/// Append a per-packet uot address header (`uot.AddrParser` bytes).
pub(crate) fn encode_uot_addr(buf: &mut Vec<u8>, addr: &SocketAddr) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            buf.push(UOT_ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        // Unmap ::ffff:0:0/96 to IPv4 before serializing to match upstream.
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => {
                buf.push(UOT_ATYP_IPV4);
                buf.extend_from_slice(&v4.octets());
            }
            None => {
                buf.push(UOT_ATYP_IPV6);
                buf.extend_from_slice(&v6.octets());
            }
        },
    }
    buf.extend_from_slice(&addr.port().to_be_bytes());
}

/// Encodes a domain target (`host.len() <= 255`); anytls and TUIC emit it.
#[cfg(any(feature = "anytls", feature = "tuic", test))]
pub(crate) fn encode_uot_addr_domain(buf: &mut Vec<u8>, host: &str, port: u16) {
    let host_bytes = host.as_bytes();
    debug_assert!(
        host_bytes.len() <= u8::MAX as usize,
        "domain length checked by caller"
    );
    buf.push(UOT_ATYP_DOMAIN);
    buf.push(u8::try_from(host_bytes.len()).expect("domain length checked by caller"));
    buf.extend_from_slice(host_bytes);
    buf.extend_from_slice(&port.to_be_bytes());
}

/// Non-IP domain replies degrade to `0.0.0.0:<port>`, matching `trojan.rs`.
pub(crate) async fn read_uot_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<SocketAddr> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await.map_err(MeowError::Io)?;
    let ip = match atyp[0] {
        UOT_ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader
                .read_exact(&mut octets)
                .await
                .map_err(MeowError::Io)?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        UOT_ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader
                .read_exact(&mut octets)
                .await
                .map_err(MeowError::Io)?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        UOT_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await.map_err(MeowError::Io)?;
            let mut domain = vec![0u8; len[0] as usize];
            reader
                .read_exact(&mut domain)
                .await
                .map_err(MeowError::Io)?;
            std::str::from_utf8(&domain)
                .ok()
                .and_then(|d| d.parse::<IpAddr>().ok())
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        }
        other => {
            return Err(MeowError::Proxy(format!(
                "uot: unknown address type {other:#x}"
            )));
        }
    };
    let mut port = [0u8; 2];
    reader.read_exact(&mut port).await.map_err(MeowError::Io)?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port)))
}

/// Drains oversized payloads in a `#[cold]` helper so the async future stays small.
pub(crate) async fn read_uot_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<usize> {
    let mut len_bytes = [0u8; 2];
    reader
        .read_exact(&mut len_bytes)
        .await
        .map_err(MeowError::Io)?;
    let length = usize::from(u16::from_be_bytes(len_bytes));
    let to_copy = length.min(buf.len());
    if to_copy > 0 {
        reader
            .read_exact(&mut buf[..to_copy])
            .await
            .map_err(MeowError::Io)?;
    }
    let remaining = length - to_copy;
    if remaining > 0 {
        drain_uot_excess(reader, remaining).await?;
    }
    Ok(to_copy)
}

#[cold]
async fn drain_uot_excess<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut remaining: usize,
) -> Result<()> {
    let mut sink = vec![0u8; remaining.min(8192)];
    while remaining > 0 {
        let chunk = remaining.min(sink.len());
        reader
            .read_exact(&mut sink[..chunk])
            .await
            .map_err(MeowError::Io)?;
        remaining -= chunk;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_header_encodes_uot_family_bytes() {
        let mut buf = Vec::new();
        encode_uot_addr(&mut buf, &"1.2.3.4:80".parse().unwrap());
        assert_eq!(buf, vec![UOT_ATYP_IPV4, 1, 2, 3, 4, 0, 80]);

        let mut buf = Vec::new();
        encode_uot_addr(&mut buf, &"[::1]:80".parse().unwrap());
        assert_eq!(buf[0], UOT_ATYP_IPV6);
        assert_eq!(buf.len(), 1 + 16 + 2);

        let mut buf = Vec::new();
        encode_uot_addr(&mut buf, &"[::ffff:1.2.3.4]:80".parse().unwrap());
        assert_eq!(buf, vec![UOT_ATYP_IPV4, 1, 2, 3, 4, 0, 80]);
    }

    #[tokio::test]
    async fn read_uot_addr_round_trips_encode() {
        for addr in ["1.2.3.4:53", "[2001:db8::1]:443"] {
            let addr: SocketAddr = addr.parse().unwrap();
            let mut buf = Vec::new();
            encode_uot_addr(&mut buf, &addr);
            let mut reader: &[u8] = &buf;
            assert_eq!(read_uot_addr(&mut reader).await.unwrap(), addr);
        }
    }

    #[tokio::test]
    async fn encode_uot_addr_domain_wire_layout() {
        let mut buf = Vec::new();
        encode_uot_addr_domain(&mut buf, "back.internal", 8388);
        assert_eq!(
            buf[..2],
            [UOT_ATYP_DOMAIN, 13],
            "atyp + one-byte host length"
        );
        assert_eq!(&buf[2..15], b"back.internal");
        assert_eq!(&buf[15..], &8388u16.to_be_bytes());

        let mut reader: &[u8] = &buf;
        assert_eq!(
            read_uot_addr(&mut reader).await.unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8388)
        );

        let mut buf = Vec::new();
        encode_uot_addr_domain(&mut buf, "203.0.113.9", 5300);
        let mut reader: &[u8] = &buf;
        assert_eq!(
            read_uot_addr(&mut reader).await.unwrap(),
            "203.0.113.9:5300".parse().unwrap(),
            "IP-literal domain form round-trips to the literal"
        );
    }

    #[tokio::test]
    async fn read_uot_addr_handles_domain_form() {
        let mut wire = vec![UOT_ATYP_DOMAIN, 11];
        wire.extend_from_slice(b"example.com");
        wire.extend_from_slice(&443u16.to_be_bytes());
        let mut reader: &[u8] = &wire;
        assert_eq!(
            read_uot_addr(&mut reader).await.unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443)
        );

        let mut wire = vec![UOT_ATYP_DOMAIN, 7];
        wire.extend_from_slice(b"1.2.3.4");
        wire.extend_from_slice(&53u16.to_be_bytes());
        let mut reader: &[u8] = &wire;
        assert_eq!(
            read_uot_addr(&mut reader).await.unwrap(),
            "1.2.3.4:53".parse::<SocketAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn read_uot_addr_rejects_unknown_family() {
        let mut reader: &[u8] = &[0x09, 0, 0, 0, 0, 0, 0];
        let Err(err) = read_uot_addr(&mut reader).await else {
            panic!("unknown address family must error");
        };
        assert!(err.to_string().contains("unknown address type"), "{err}");
    }

    #[test]
    fn read_uot_payload_future_does_not_embed_8kib_drain_buffer() {
        let mut slice: &[u8] = &[];
        let mut buf = [0u8; 64];
        let fut = read_uot_payload(&mut slice, &mut buf);
        assert!(
            std::mem::size_of_val(&fut) < 1024,
            "read_uot_payload future is {} bytes (must not embed an 8 KiB stack buffer)",
            std::mem::size_of_val(&fut)
        );
    }
}
