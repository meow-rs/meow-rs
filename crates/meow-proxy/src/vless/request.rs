//! Bounded VLESS request reader for Vision server inbounds.
//!
//! Reads each field into fixed stack buffers with `read_exact` so the reader
//! never reads speculatively into the following Vision padding frame and
//! performs zero heap allocation.

use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

use super::header::VlessAddr;

pub const XTLS_RPRX_VISION_FLOW: &str = "xtls-rprx-vision";

const VERSION_VLESS: u8 = 0x00;
const COMMAND_TCP: u8 = 0x01;
const COMMAND_UDP: u8 = 0x02;
const COMMAND_MUX: u8 = 0x03;
const ADDR_IPV4: u8 = 0x01;
const ADDR_DOMAIN: u8 = 0x02;
const ADDR_IPV6: u8 = 0x03;
const VISION_ADDON_LEN: usize = 18;
const VISION_ADDON_PREFIX: [u8; 2] = [0x0a, 0x10];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessRequest {
    pub uuid: [u8; 16],
    pub command: VlessRequestCommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlessRequestCommand {
    Tcp { port: u16, target: VlessAddr },
    Mux,
}

#[derive(Debug)]
pub enum VlessRequestError {
    Io(io::Error),
    UnexpectedEof,
    InvalidVersion(u8),
    MissingVisionFlow,
    InvalidVisionFlow,
    UnsupportedUdp,
    UnknownCommand(u8),
    InvalidAddressType(u8),
    PortZero,
    EmptyDomain,
    InvalidDomain,
}

impl fmt::Display for VlessRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "vless request io: {error}"),
            Self::UnexpectedEof => write!(f, "vless request truncated"),
            Self::InvalidVersion(version) => {
                write!(f, "vless request version {version:#04x} is not 0x00")
            }
            Self::MissingVisionFlow => write!(f, "vless request does not declare a flow"),
            Self::InvalidVisionFlow => {
                write!(f, "vless request flow is not exactly xtls-rprx-vision")
            }
            Self::UnsupportedUdp => {
                write!(f, "xtls-rprx-vision does not accept bare VLESS UDP")
            }
            Self::UnknownCommand(command) => {
                write!(f, "vless request command {command:#04x} is unknown")
            }
            Self::InvalidAddressType(atype) => {
                write!(f, "vless request address type {atype:#04x} is unknown")
            }
            Self::PortZero => write!(f, "vless TCP destination port 0 is invalid"),
            Self::EmptyDomain => write!(f, "vless TCP destination domain is empty"),
            Self::InvalidDomain => write!(f, "vless TCP destination is not a valid hostname"),
        }
    }
}

impl std::error::Error for VlessRequestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

async fn read_exact_req<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), VlessRequestError> {
    reader.read_exact(buf).await.map(|_| ()).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            VlessRequestError::UnexpectedEof
        } else {
            VlessRequestError::Io(e)
        }
    })
}

async fn read_u8_req<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u8, VlessRequestError> {
    let mut b = [0u8; 1];
    read_exact_req(reader, &mut b).await?;
    Ok(b[0])
}

/// Read one Vision VLESS request without ever consuming a byte of the first
/// padding frame. Every read is sized to the exact wire field using fixed
/// stack buffers.
pub async fn read_vless_request<R>(reader: &mut R) -> Result<VlessRequest, VlessRequestError>
where
    R: AsyncRead + Unpin,
{
    let version = read_u8_req(reader).await?;
    if version != VERSION_VLESS {
        return Err(VlessRequestError::InvalidVersion(version));
    }

    let mut uuid = [0u8; 16];
    read_exact_req(reader, &mut uuid).await?;

    let addons_len = read_u8_req(reader).await?;
    if addons_len == 0 {
        return Err(VlessRequestError::MissingVisionFlow);
    }
    if usize::from(addons_len) != VISION_ADDON_LEN {
        return Err(VlessRequestError::InvalidVisionFlow);
    }
    let mut addons = [0u8; VISION_ADDON_LEN];
    read_exact_req(reader, &mut addons).await?;
    if addons[..VISION_ADDON_PREFIX.len()] != VISION_ADDON_PREFIX
        || &addons[VISION_ADDON_PREFIX.len()..] != XTLS_RPRX_VISION_FLOW.as_bytes()
    {
        return Err(VlessRequestError::InvalidVisionFlow);
    }

    let command = match read_u8_req(reader).await? {
        COMMAND_MUX => VlessRequestCommand::Mux,
        COMMAND_UDP => return Err(VlessRequestError::UnsupportedUdp),
        COMMAND_TCP => {
            let mut port_bytes = [0u8; 2];
            read_exact_req(reader, &mut port_bytes).await?;
            let port = u16::from_be_bytes(port_bytes);
            if port == 0 {
                return Err(VlessRequestError::PortZero);
            }
            let target = match read_u8_req(reader).await? {
                ADDR_IPV4 => {
                    let mut ip = [0u8; 4];
                    read_exact_req(reader, &mut ip).await?;
                    VlessAddr::Ipv4(ip)
                }
                ADDR_IPV6 => {
                    let mut ip = [0u8; 16];
                    read_exact_req(reader, &mut ip).await?;
                    VlessAddr::Ipv6(ip)
                }
                ADDR_DOMAIN => {
                    let domain_len = usize::from(read_u8_req(reader).await?);
                    if domain_len == 0 {
                        return Err(VlessRequestError::EmptyDomain);
                    }
                    let mut domain = [0u8; 255];
                    read_exact_req(reader, &mut domain[..domain_len]).await?;
                    let domain = std::str::from_utf8(&domain[..domain_len])
                        .map_err(|_| VlessRequestError::InvalidDomain)?;
                    if !meow_common::is_valid_host(domain) {
                        return Err(VlessRequestError::InvalidDomain);
                    }
                    VlessAddr::domain(domain).expect("wire domain length is at most 255")
                }
                other => return Err(VlessRequestError::InvalidAddressType(other)),
            };
            VlessRequestCommand::Tcp { port, target }
        }
        other => return Err(VlessRequestError::UnknownCommand(other)),
    };

    Ok(VlessRequest { uuid, command })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless::golden::vectors;

    const UUID: [u8; 16] = vectors::GOLDEN_UUID;

    fn vision_addons() -> Vec<u8> {
        let mut addons = vec![0x12, 0x0a, 0x10];
        addons.extend_from_slice(XTLS_RPRX_VISION_FLOW.as_bytes());
        addons
    }

    fn domain_addr(name: &str) -> Vec<u8> {
        let mut addr = vec![name.len() as u8];
        addr.extend_from_slice(name.as_bytes());
        addr
    }

    fn encode_request(uuid: &[u8; 16], command: u8, target: Option<(u16, u8, &[u8])>) -> Vec<u8> {
        let mut out = vec![0x00];
        out.extend_from_slice(uuid);
        out.extend_from_slice(&vision_addons());
        out.push(command);
        if let Some((port, atype, addr)) = target {
            out.extend_from_slice(&port.to_be_bytes());
            out.push(atype);
            out.extend_from_slice(addr);
        }
        out
    }

    async fn decode_one(mut bytes: &[u8]) -> Result<VlessRequest, VlessRequestError> {
        read_vless_request(&mut bytes).await
    }

    #[tokio::test]
    async fn golden_01_tcp_request_parses_and_leaves_first_frame_unread() {
        let bytes = vectors::decode(vectors::TCP_REQUEST_FIRST_UPLINK_FRAME);
        let mut slice: &[u8] = &bytes;
        let request = read_vless_request(&mut slice).await.unwrap();
        assert_eq!(request.uuid, UUID);
        assert_eq!(
            request.command,
            VlessRequestCommand::Tcp {
                port: 443,
                target: VlessAddr::domain("example.com").unwrap(),
            }
        );
        assert_eq!(slice.len(), bytes.len() - 52, "frame bytes stay unread");
        assert_eq!(&slice[..16], &UUID);
    }

    #[tokio::test]
    async fn golden_02_empty_first_frame_request_is_identical() {
        let bytes = vectors::decode(vectors::TCP_REQUEST_EMPTY_FIRST_FRAME);
        let mut slice: &[u8] = &bytes;
        let request = read_vless_request(&mut slice).await.unwrap();
        assert_eq!(request.uuid, UUID);
        assert!(matches!(
            request.command,
            VlessRequestCommand::Tcp { port: 443, .. }
        ));
        assert_eq!(slice.len(), bytes.len() - 52);
    }

    #[tokio::test]
    async fn mux_request_ends_after_the_command_byte() {
        let bytes = encode_request(&UUID, 0x03, None);
        assert_eq!(bytes.len(), 37);
        let request = decode_one(&bytes).await.unwrap();
        assert!(matches!(request.command, VlessRequestCommand::Mux));
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_targets_parse() {
        let v4 = encode_request(&[1; 16], 0x01, Some((8080, 0x01, &[127, 0, 0, 1])));
        let request = decode_one(&v4).await.unwrap();
        assert_eq!(
            request.command,
            VlessRequestCommand::Tcp {
                port: 8080,
                target: VlessAddr::Ipv4([127, 0, 0, 1])
            }
        );

        let v6 = encode_request(&[1; 16], 0x01, Some((8080, 0x03, &[0x20; 16])));
        let request = decode_one(&v6).await.unwrap();
        assert_eq!(
            request.command,
            VlessRequestCommand::Tcp {
                port: 8080,
                target: VlessAddr::Ipv6([0x20; 16])
            }
        );
    }

    #[tokio::test]
    async fn max_valid_domain_and_overlong_label_behave_correctly() {
        let bad = vec![b'a'; 255];
        let mut addr = vec![255u8];
        addr.extend_from_slice(&bad);
        let bytes = encode_request(&UUID, 0x01, Some((443, 0x02, &addr)));
        assert!(matches!(
            decode_one(&bytes).await,
            Err(VlessRequestError::InvalidDomain)
        ));

        let name = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(name.len(), 253);
        let bytes = encode_request(&UUID, 0x01, Some((443, 0x02, &domain_addr(&name))));
        let request = decode_one(&bytes).await.unwrap();
        assert_eq!(
            request.command,
            VlessRequestCommand::Tcp {
                port: 443,
                target: VlessAddr::domain(&name).unwrap()
            }
        );
    }

    #[tokio::test]
    async fn rejects_wrong_version_and_flow_addons() {
        let mut bytes = encode_request(&UUID, 0x03, None);
        bytes[0] = 0x01;
        assert!(matches!(
            decode_one(&bytes).await,
            Err(VlessRequestError::InvalidVersion(0x01))
        ));

        let mut missing = vec![0x00];
        missing.extend_from_slice(&UUID);
        missing.extend_from_slice(&[0x00, 0x03]);
        assert!(matches!(
            decode_one(&missing).await,
            Err(VlessRequestError::MissingVisionFlow)
        ));

        for len in [1u8, 17, 19, 0xff] {
            let mut bad_len = vec![0x00];
            bad_len.extend_from_slice(&UUID);
            bad_len.push(len);
            bad_len.extend(std::iter::repeat_n(0x0a, len as usize));
            bad_len.push(0x03);
            assert!(matches!(
                decode_one(&bad_len).await,
                Err(VlessRequestError::InvalidVisionFlow)
            ));
        }

        for (prefix, flow) in [
            ([0x0a, 0x11], *b"xtls-rprx-vision"),
            ([0x0a, 0x10], *b"xtls-rprx-visioN"),
            ([0x12, 0x10], *b"xtls-rprx-vision"),
        ] {
            let mut bad = vec![0x00];
            bad.extend_from_slice(&UUID);
            bad.push(0x12);
            bad.extend_from_slice(&prefix);
            bad.extend_from_slice(&flow);
            bad.push(0x03);
            assert!(matches!(
                decode_one(&bad).await,
                Err(VlessRequestError::InvalidVisionFlow)
            ));
        }
    }

    #[tokio::test]
    async fn rejects_udp_unknown_commands_port_zero_and_bad_addresses() {
        for (command, expect_udp) in [(0x02u8, true), (0x00, false), (0x04, false), (0xff, false)] {
            let bytes = encode_request(&UUID, command, Some((443, 0x01, &[1, 1, 1, 1])));
            let result = decode_one(&bytes).await;
            if expect_udp {
                assert!(matches!(result, Err(VlessRequestError::UnsupportedUdp)));
            } else {
                assert!(matches!(result, Err(VlessRequestError::UnknownCommand(_))));
            }
        }

        let zero_port = encode_request(&UUID, 0x01, Some((0, 0x01, &[1, 1, 1, 1])));
        assert!(matches!(
            decode_one(&zero_port).await,
            Err(VlessRequestError::PortZero)
        ));

        let bad_atype = encode_request(&UUID, 0x01, Some((443, 0x09, &[1, 1, 1, 1])));
        assert!(matches!(
            decode_one(&bad_atype).await,
            Err(VlessRequestError::InvalidAddressType(0x09))
        ));

        let empty_domain = encode_request(&UUID, 0x01, Some((443, 0x02, &[0x00])));
        assert!(matches!(
            decode_one(&empty_domain).await,
            Err(VlessRequestError::EmptyDomain)
        ));

        let bad_utf8 = encode_request(&UUID, 0x01, Some((443, 0x02, &[3, 0xff, 0xfe, 0xfd])));
        assert!(matches!(
            decode_one(&bad_utf8).await,
            Err(VlessRequestError::InvalidDomain)
        ));

        let bad_host = encode_request(&UUID, 0x01, Some((443, 0x02, &[4, b'?', b'?', b'?', b'?'])));
        assert!(matches!(
            decode_one(&bad_host).await,
            Err(VlessRequestError::InvalidDomain)
        ));
    }

    #[tokio::test]
    async fn truncation_at_every_offset_reports_unexpected_eof() {
        let bytes = encode_request(&UUID, 0x01, Some((443, 0x02, &domain_addr("example.com"))));
        for cut in 0..bytes.len() {
            let mut slice: &[u8] = &bytes[..cut];
            let result = read_vless_request(&mut slice).await;
            assert!(
                matches!(result, Err(VlessRequestError::UnexpectedEof)),
                "cut {cut}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn read_vless_request_tolerates_single_byte_delivery() {
        use tokio::io::AsyncWriteExt;
        let bytes = encode_request(&UUID, 0x01, Some((443, 0x02, &domain_addr("example.com"))));
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let feed = bytes.clone();
        let producer = tokio::spawn(async move {
            for &byte in &feed {
                writer.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let request = read_vless_request(&mut reader).await.unwrap();
        assert_eq!(request.uuid, UUID);
        producer.await.unwrap();
    }
}
