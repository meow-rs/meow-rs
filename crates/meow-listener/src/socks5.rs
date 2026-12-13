use crate::sniffer::SnifferRuntime;
use meow_common::{AuthConfig, ConnType, InboundRouteOverride, Metadata, Network};
use meow_tunnel::{route_inbound_tcp_owned, Tunnel};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

const SOCKS5_VERSION: u8 = 0x05;
const NO_AUTH: u8 = 0x00;
const USER_PASS_AUTH: u8 = 0x02;
const NO_ACCEPTABLE_METHODS: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REP_SUCCESS: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;

struct HandshakeBuf {
    buf: [u8; 512],
    pos: usize,
    cap: usize,
}

impl HandshakeBuf {
    fn new() -> Self {
        Self {
            buf: [0u8; 512],
            pos: 0,
            cap: 0,
        }
    }

    async fn take<R: tokio::io::AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        n: usize,
    ) -> io::Result<&[u8]> {
        if n > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "handshake read exceeds buffer capacity",
            ));
        }
        if self.cap - self.pos < n {
            if self.pos > 0 {
                self.buf.copy_within(self.pos..self.cap, 0);
                self.cap -= self.pos;
                self.pos = 0;
            }
            while self.cap < n {
                let r = stream.read(&mut self.buf[self.cap..]).await?;
                if r == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "early eof"));
                }
                self.cap += r;
            }
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn zeroize_consumed(&mut self) {
        self.buf[..self.pos].fill(0);
    }

    fn leftover(&self) -> &[u8] {
        &self.buf[self.pos..self.cap]
    }
}

enum HandshakeOutcome {
    Connect {
        metadata: Metadata,
    },
    UdpAssociate {
        requested_ip: Option<IpAddr>,
        requested_port: u16,
        in_user: Option<String>,
    },
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
pub async fn handle_socks5(
    tunnel: &Tunnel,
    mut stream: TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
    routing_mark: Option<u32>,
) {
    let mut hbuf = HandshakeBuf::new();
    let hs = tokio::time::timeout(
        crate::DEFAULT_HANDSHAKE_TIMEOUT,
        negotiate_socks5(
            &mut stream,
            &mut hbuf,
            src_addr,
            auth,
            in_name,
            in_port,
            route_override,
        ),
    )
    .await;

    let outcome = match hs {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(e)) => {
            debug!("SOCKS5 error from {}: {}", src_addr, e);
            return;
        }
        Err(_) => {
            debug!("SOCKS5 error from {}: SOCKS5 handshake timed out", src_addr);
            return;
        }
    };

    match outcome {
        HandshakeOutcome::Connect { mut metadata } => {
            if hbuf.leftover().is_empty() {
                if let Some(rt) = sniffer {
                    rt.sniff(&stream, &mut metadata).await;
                }
                debug!("SOCKS5 CONNECT to {}", metadata.remote_address());
                route_inbound_tcp_owned(tunnel.inner(), stream, metadata, &[]).await;
            } else {
                let leftover = hbuf.leftover();
                if let Some(rt) = sniffer {
                    rt.sniff_with_prefix(leftover, &stream, &mut metadata).await;
                }
                debug!("SOCKS5 CONNECT to {}", metadata.remote_address());
                route_inbound_tcp_owned(tunnel.inner(), stream, metadata, leftover).await;
            }
        }
        HandshakeOutcome::UdpAssociate {
            requested_ip,
            requested_port,
            in_user,
        } => {
            let mut inbound = Metadata {
                in_name: in_name.into(),
                in_port,
                in_user: in_user.as_deref().map(Into::into),
                ..Default::default()
            };
            if let Some(ov) = route_override {
                ov.apply(&mut inbound);
            }
            if let Err(e) = crate::socks5_udp::handle_udp_associate(
                tunnel,
                stream,
                src_addr,
                requested_ip,
                requested_port,
                &inbound,
                routing_mark,
            )
            .await
            {
                debug!("SOCKS5 UDP ASSOCIATE error from {}: {}", src_addr, e);
            }
        }
    }
}

async fn negotiate_socks5<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    hbuf: &mut HandshakeBuf,
    src_addr: SocketAddr,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
) -> Result<HandshakeOutcome, Box<dyn std::error::Error + Send + Sync>> {
    let header = hbuf.take(stream, 2).await?;
    if header[0] != SOCKS5_VERSION {
        return Err("invalid SOCKS version".into());
    }
    let nmethods = header[1] as usize;
    let methods = hbuf.take(stream, nmethods).await?;

    let in_user: Option<String> = if let Some(auth) = auth
        .filter(|a| !a.credentials.is_empty())
        .filter(|a| !a.should_skip(&src_addr.ip()))
    {
        if !methods.contains(&USER_PASS_AUTH) {
            stream
                .write_all(&[SOCKS5_VERSION, NO_ACCEPTABLE_METHODS])
                .await?;
            return Err("client does not support username/password auth".into());
        }
        stream.write_all(&[SOCKS5_VERSION, USER_PASS_AUTH]).await?;

        let sub_hdr = hbuf.take(stream, 2).await?;
        if sub_hdr[0] != 0x01 {
            return Err("invalid auth sub-negotiation version".into());
        }
        let ulen = sub_hdr[1] as usize;
        let mut user_copy = [0u8; 255];
        user_copy[..ulen].copy_from_slice(hbuf.take(stream, ulen).await?);

        let plen = hbuf.take(stream, 1).await?[0] as usize;
        let auth_result = {
            let pass_raw = hbuf.take(stream, plen).await?;
            match (
                std::str::from_utf8(&user_copy[..ulen]),
                std::str::from_utf8(pass_raw),
            ) {
                (Err(_), _) => Err("invalid SOCKS5 username encoding".to_string()),
                (_, Err(_)) => Err("invalid SOCKS5 password encoding".to_string()),
                (Ok(username), Ok(password)) => {
                    if auth.credentials.verify(username, password) {
                        Ok(username.to_string())
                    } else {
                        Err(format!("SOCKS5 auth failed for user {username:?}"))
                    }
                }
            }
        };
        hbuf.zeroize_consumed();
        user_copy[..ulen].fill(0);

        match auth_result {
            Ok(user) => {
                stream.write_all(&[0x01, 0x00]).await?;
                Some(user)
            }
            Err(msg) => {
                stream.write_all(&[0x01, 0x01]).await?;
                return Err(msg.into());
            }
        }
    } else {
        if !methods.contains(&NO_AUTH) {
            stream
                .write_all(&[SOCKS5_VERSION, NO_ACCEPTABLE_METHODS])
                .await?;
            return Err("client does not support no-auth SOCKS5".into());
        }
        stream.write_all(&[SOCKS5_VERSION, NO_AUTH]).await?;
        None
    };

    let req = hbuf.take(stream, 4).await?;
    if req[0] != SOCKS5_VERSION {
        return Err("invalid SOCKS version in request".into());
    }
    let cmd = req[1];
    let atyp = req[3];

    let (host, dst_ip, dst_port) = match atyp {
        ATYP_IPV4 => {
            let raw = hbuf.take(stream, 6).await?;
            let ip = IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]));
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            ("", Some(ip), port)
        }
        ATYP_DOMAIN => {
            let dlen = hbuf.take(stream, 1).await?[0] as usize;
            let raw = hbuf.take(stream, dlen + 2).await?;
            let host =
                std::str::from_utf8(&raw[..dlen]).map_err(|_| "invalid domain name encoding")?;
            let port = u16::from_be_bytes([raw[dlen], raw[dlen + 1]]);
            (host, None, port)
        }
        ATYP_IPV6 => {
            let raw = hbuf.take(stream, 18).await?;
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&raw[..16]);
            let ip = IpAddr::V6(Ipv6Addr::from(addr));
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            ("", Some(ip), port)
        }
        _ => return Err(format!("unsupported address type: {atyp}").into()),
    };

    if cmd == CMD_UDP_ASSOCIATE {
        return Ok(HandshakeOutcome::UdpAssociate {
            requested_ip: dst_ip,
            requested_port: dst_port,
            in_user,
        });
    }

    if cmd != CMD_CONNECT {
        let reply = [SOCKS5_VERSION, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        stream.write_all(&reply).await?;
        return Err(format!("unsupported SOCKS5 command: {cmd}").into());
    }

    if dst_ip.is_none() && !meow_common::is_valid_host(host) {
        let reply = [
            SOCKS5_VERSION,
            REP_GENERAL_FAILURE,
            0x00,
            ATYP_IPV4,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        stream.write_all(&reply).await?;
        return Err(format!("SOCKS5 CONNECT to non-hostname {host:?}").into());
    }

    let mut metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Socks5,
        src_ip: Some(src_addr.ip()),
        src_port: src_addr.port(),
        dst_ip,
        dst_port,
        host: Metadata::lower_host(host),
        in_name: in_name.into(),
        in_port,
        in_user: in_user.as_deref().map(Into::into),
        ..Default::default()
    };
    if let Some(ov) = route_override {
        ov.apply(&mut metadata);
    }

    let reply = [
        SOCKS5_VERSION,
        REP_SUCCESS,
        0x00,
        ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    stream.write_all(&reply).await?;

    Ok(HandshakeOutcome::Connect { metadata })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_buf_preserves_pipelined_payload_and_lowercases_domain() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let writer = tokio::spawn(async move {
            let mut pkt = vec![SOCKS5_VERSION, 1, NO_AUTH];
            pkt.extend_from_slice(&[SOCKS5_VERSION, CMD_CONNECT, 0x00, ATYP_DOMAIN, 11]);
            pkt.extend_from_slice(b"Example.COM");
            pkt.extend_from_slice(&443u16.to_be_bytes());
            pkt.extend_from_slice(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
            client.write_all(&pkt).await.unwrap();

            let mut rep = [0u8; 12];
            client.read_exact(&mut rep).await.unwrap();
            assert_eq!(&rep[..2], &[SOCKS5_VERSION, NO_AUTH]);
            assert_eq!(&rep[2..4], &[SOCKS5_VERSION, REP_SUCCESS]);
        });

        let mut hbuf = HandshakeBuf::new();
        let src: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let outcome = negotiate_socks5(&mut server, &mut hbuf, src, None, "mixed", 1080, None)
            .await
            .unwrap();
        match outcome {
            HandshakeOutcome::Connect { metadata } => {
                assert_eq!(metadata.host.as_str(), "example.com");
                assert_eq!(metadata.dst_port, 443);
                assert_eq!(metadata.dst_ip, None);
            }
            HandshakeOutcome::UdpAssociate { .. } => panic!("expected Connect"),
        }
        assert_eq!(
            hbuf.leftover(),
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_buf_reassembles_single_byte_dribbles() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            let bytes = [
                SOCKS5_VERSION,
                1,
                NO_AUTH,
                SOCKS5_VERSION,
                CMD_CONNECT,
                0x00,
                ATYP_IPV4,
                127,
                0,
                0,
                1,
                0x1F,
                0x90,
                b'!',
            ];
            for b in bytes {
                client.write_all(&[b]).await.unwrap();
                tokio::task::yield_now().await;
            }
            let mut rep = [0u8; 12];
            client.read_exact(&mut rep).await.unwrap();
        });

        let mut hbuf = HandshakeBuf::new();
        let src: SocketAddr = "127.0.0.1:54322".parse().unwrap();
        let outcome = negotiate_socks5(&mut server, &mut hbuf, src, None, "socks", 1080, None)
            .await
            .unwrap();
        match outcome {
            HandshakeOutcome::Connect { metadata } => {
                assert_eq!(metadata.dst_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
                assert_eq!(metadata.dst_port, 8080);
            }
            HandshakeOutcome::UdpAssociate { .. } => panic!("expected Connect"),
        }
        let mut rest = hbuf.leftover().to_vec();
        writer.await.unwrap();
        server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"!");
    }

    #[tokio::test]
    async fn handshake_buf_wipes_rfc1929_credentials_and_guards_capacity() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let mut hbuf = HandshakeBuf::new();
        let err = hbuf
            .take(&mut server, hbuf.buf.len() + 1)
            .await
            .expect_err("oversized take must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let creds = meow_common::Credentials::new(std::collections::HashMap::from([(
            "alice".into(),
            "s3cr3t-pass!".into(),
        )]));
        let auth = AuthConfig::new(std::sync::Arc::new(creds), Vec::new());

        let writer = tokio::spawn(async move {
            client
                .write_all(&[SOCKS5_VERSION, 1, USER_PASS_AUTH])
                .await
                .unwrap();
            let mut mrep = [0u8; 2];
            client.read_exact(&mut mrep).await.unwrap();
            assert_eq!(mrep, [SOCKS5_VERSION, USER_PASS_AUTH]);

            let mut sub = vec![0x01, 5];
            sub.extend_from_slice(b"alice");
            sub.push(12);
            sub.extend_from_slice(b"s3cr3t-pass!");
            sub.extend_from_slice(&[
                SOCKS5_VERSION,
                CMD_CONNECT,
                0x00,
                ATYP_IPV4,
                127,
                0,
                0,
                1,
                0x00,
                0x50,
            ]);
            client.write_all(&sub).await.unwrap();

            let mut arep = [0u8; 12];
            client.read_exact(&mut arep).await.unwrap();
            assert_eq!(&arep[..2], &[0x01, 0x00]);
            assert_eq!(&arep[2..4], &[SOCKS5_VERSION, REP_SUCCESS]);
        });

        let src: SocketAddr = "127.0.0.1:54323".parse().unwrap();
        let outcome = negotiate_socks5(
            &mut server,
            &mut hbuf,
            src,
            Some(&auth),
            "socks",
            1080,
            None,
        )
        .await
        .unwrap();
        match outcome {
            HandshakeOutcome::Connect { metadata } => {
                assert_eq!(metadata.in_user.as_deref(), Some("alice"));
            }
            HandshakeOutcome::UdpAssociate { .. } => panic!("expected Connect"),
        }
        assert!(
            !hbuf.buf.windows(12).any(|w| w == b"s3cr3t-pass!"),
            "plaintext password must be wiped from HandshakeBuf after auth"
        );
        writer.await.unwrap();
    }
}
