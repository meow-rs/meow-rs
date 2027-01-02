use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::anytls::{AnyTlsError, Result};

pub const UOT_V2_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";
pub const UOT_LEGACY_DOMAIN: &str = "sp.udp-over-tcp.arpa";

const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;

const UOT_ATYP_IPV4: u8 = 0x00;
const UOT_ATYP_IPV6: u8 = 0x01;
const UOT_ATYP_DOMAIN: u8 = 0x02;

const MAX_UDP_PACKET_SIZE: usize = 65535;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UotAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl UotAddr {
    pub fn host(&self) -> String {
        match self {
            Self::Ip(addr) => addr.ip().to_string(),
            Self::Domain(host, _) => host.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub fn is_uot_v2(&self) -> bool {
        matches!(
            self,
            Self::Domain(host, 0)
                if host.trim_end_matches('.').eq_ignore_ascii_case(UOT_V2_DOMAIN)
        )
    }

    pub fn is_uot_rejected(&self) -> bool {
        match self {
            Self::Domain(host, port) => {
                let norm = host.trim_end_matches('.');
                norm.eq_ignore_ascii_case(UOT_LEGACY_DOMAIN)
                    || (norm.eq_ignore_ascii_case(UOT_V2_DOMAIN) && *port != 0)
            }
            Self::Ip(_) => false,
        }
    }
}

impl std::fmt::Display for UotAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{addr}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

async fn read_exact<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> Result<()> {
    reader.read_exact(buf).await.map_err(AnyTlsError::Io)?;
    Ok(())
}

async fn read_port<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u16> {
    let mut port = [0u8; 2];
    read_exact(reader, &mut port).await?;
    Ok(u16::from_be_bytes(port))
}

pub(crate) fn parse_socks_addr_prefix(buf: &[u8]) -> Result<Option<(UotAddr, usize)>> {
    let Some(&atyp) = buf.first() else {
        return Ok(None);
    };
    match atyp {
        SOCKS5_ATYP_IPV4 => {
            if buf.len() < 7 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Some((UotAddr::Ip(SocketAddr::from((ip, port))), 7)))
        }
        SOCKS5_ATYP_IPV6 => {
            if buf.len() < 19 {
                return Ok(None);
            }
            let ip_bytes: [u8; 16] = buf[1..17].try_into().expect("16-byte ipv6 slice");
            let ip = Ipv6Addr::from(ip_bytes);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Some((UotAddr::Ip(SocketAddr::from((ip, port))), 19)))
        }
        SOCKS5_ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let len = usize::from(buf[1]);
            if len == 0 {
                return Err(AnyTlsError::Protocol("invalid domain length".into()));
            }
            let total = 2 + len + 2;
            if buf.len() < total {
                return Ok(None);
            }
            let domain = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|e| AnyTlsError::Protocol(format!("invalid domain name: {e}")))?
                .to_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok(Some((UotAddr::Domain(domain, port), total)))
        }
        other => Err(AnyTlsError::Protocol(format!(
            "unknown address type: {other}"
        ))),
    }
}

pub async fn read_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<UotAddr> {
    let mut atyp = [0u8; 1];
    read_exact(reader, &mut atyp).await?;
    match atyp[0] {
        SOCKS5_ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            read_exact(reader, &mut ip).await?;
            Ok(UotAddr::Ip(SocketAddr::from((
                Ipv4Addr::from(ip),
                read_port(reader).await?,
            ))))
        }
        SOCKS5_ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            read_exact(reader, &mut ip).await?;
            Ok(UotAddr::Ip(SocketAddr::from((
                Ipv6Addr::from(ip),
                read_port(reader).await?,
            ))))
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact(reader, &mut len).await?;
            if len[0] == 0 {
                return Err(AnyTlsError::Protocol("invalid domain length".into()));
            }
            let mut domain = vec![0u8; len[0] as usize];
            read_exact(reader, &mut domain).await?;
            let domain = String::from_utf8(domain)
                .map_err(|e| AnyTlsError::Protocol(format!("invalid domain name: {e}")))?;
            Ok(UotAddr::Domain(domain, read_port(reader).await?))
        }
        other => Err(AnyTlsError::Protocol(format!(
            "unknown address type: {other}"
        ))),
    }
}

pub async fn read_uot_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<UotAddr> {
    let mut atyp = [0u8; 1];
    read_exact(reader, &mut atyp).await?;
    match atyp[0] {
        UOT_ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            read_exact(reader, &mut ip).await?;
            Ok(UotAddr::Ip(SocketAddr::from((
                Ipv4Addr::from(ip),
                read_port(reader).await?,
            ))))
        }
        UOT_ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            read_exact(reader, &mut ip).await?;
            Ok(UotAddr::Ip(SocketAddr::from((
                Ipv6Addr::from(ip),
                read_port(reader).await?,
            ))))
        }
        UOT_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact(reader, &mut len).await?;
            if len[0] == 0 {
                return Err(AnyTlsError::Protocol("invalid domain length".into()));
            }
            let mut domain = vec![0u8; len[0] as usize];
            read_exact(reader, &mut domain).await?;
            let domain = String::from_utf8(domain)
                .map_err(|e| AnyTlsError::Protocol(format!("invalid domain name: {e}")))?;
            Ok(UotAddr::Domain(domain, read_port(reader).await?))
        }
        other => Err(AnyTlsError::Protocol(format!(
            "unknown uot address type: {other}"
        ))),
    }
}

async fn skip_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let mut atyp = [0u8; 1];
    read_exact(reader, &mut atyp).await?;
    let addr_len = match atyp[0] {
        SOCKS5_ATYP_IPV4 => 4,
        SOCKS5_ATYP_IPV6 => 16,
        SOCKS5_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact(reader, &mut len).await?;
            len[0] as usize
        }
        other => {
            return Err(AnyTlsError::Protocol(format!(
                "unknown address type: {other}"
            )));
        }
    };
    let mut skip = [0u8; 257];
    read_exact(reader, &mut skip[..addr_len + 2]).await?;
    Ok(())
}

pub async fn read_uot_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(bool, Option<UotAddr>)> {
    let mut is_connect = [0u8; 1];
    read_exact(reader, &mut is_connect).await?;
    if is_connect[0] != 0 {
        Ok((true, Some(read_socks_addr(reader).await?)))
    } else {
        skip_socks_addr(reader).await?;
        Ok((false, None))
    }
}

pub async fn read_uot_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Bytes> {
    let mut len = [0u8; 2];
    read_exact(reader, &mut len).await?;
    let len = u16::from_be_bytes(len) as usize;
    if len == 0 {
        return Ok(Bytes::new());
    }
    let mut data = vec![0u8; len];
    read_exact(reader, &mut data).await?;
    Ok(Bytes::from(data))
}

pub fn encode_uot_addr(buf: &mut BytesMut, addr: &SocketAddr) {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => {
            buf.put_u8(UOT_ATYP_IPV4);
            buf.put_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => {
                buf.put_u8(UOT_ATYP_IPV4);
                buf.put_slice(&v4.octets());
            }
            None => {
                buf.put_u8(UOT_ATYP_IPV6);
                buf.put_slice(&v6.octets());
            }
        },
    }
    buf.put_u16(addr.port());
}

pub fn encode_uot_packet_simple(payload: &[u8]) -> Result<Bytes> {
    if payload.len() > MAX_UDP_PACKET_SIZE {
        return Err(AnyTlsError::Protocol(format!(
            "UDP packet too large: {} bytes",
            payload.len()
        )));
    }
    let mut buf = BytesMut::with_capacity(2 + payload.len());
    buf.put_u16(payload.len() as u16);
    buf.put_slice(payload);
    Ok(buf.freeze())
}

pub fn encode_uot_packet_from(payload: &[u8], src: &SocketAddr) -> Result<Bytes> {
    if payload.len() > MAX_UDP_PACKET_SIZE {
        return Err(AnyTlsError::Protocol(format!(
            "UDP packet too large: {} bytes",
            payload.len()
        )));
    }
    let mut buf = BytesMut::with_capacity(24 + payload.len());
    encode_uot_addr(&mut buf, src);
    buf.put_u16(payload.len() as u16);
    buf.put_slice(payload);
    Ok(buf.freeze())
}

pub fn is_eof(err: &AnyTlsError) -> bool {
    matches!(err, AnyTlsError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn uot_framing_and_markers() {
        let mut dom = vec![SOCKS5_ATYP_DOMAIN, UOT_V2_DOMAIN.len() as u8];
        dom.extend_from_slice(UOT_V2_DOMAIN.as_bytes());
        dom.extend_from_slice(&0u16.to_be_bytes());
        let addr = read_socks_addr(&mut &dom[..]).await.unwrap();
        assert!(addr.is_uot_v2() && !addr.is_uot_rejected());

        assert!(UotAddr::Domain(UOT_V2_DOMAIN.into(), 53).is_uot_rejected());
        assert!(UotAddr::Domain(UOT_LEGACY_DOMAIN.into(), 0).is_uot_rejected());

        // Bind placeholder skip + packet round-trip.
        let mut wire = vec![0x00, 0x03, 0x00, 0x04, 0x00];
        let (is_conn, dst) = read_uot_request(&mut &wire[..]).await.unwrap();
        assert!(!is_conn && dst.is_none());
        wire.extend_from_slice(&encode_uot_packet_simple(b"hi").unwrap());
        assert_eq!(&read_uot_packet(&mut &wire[5..]).await.unwrap()[..], b"hi");

        let reply =
            encode_uot_packet_from(b"pong", &"[::ffff:192.0.2.1]:53".parse().unwrap()).unwrap();
        let mut cur: &[u8] = &reply;
        assert_eq!(
            read_uot_addr(&mut cur).await.unwrap(),
            UotAddr::Ip("192.0.2.1:53".parse().unwrap())
        );
        assert_eq!(&read_uot_packet(&mut cur).await.unwrap()[..], b"pong");
    }
}
