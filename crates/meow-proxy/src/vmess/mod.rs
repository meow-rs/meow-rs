mod body;
mod conn;
pub mod header;
mod kdf;
mod packet;

use async_trait::async_trait;
use meow_common::{
    AdapterType, MeowError, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result,
};
use smol_str::SmolStr;
use std::sync::Arc;
use tracing::debug;

use crate::transport_chain::TransportChain;
pub use header::Security;

pub struct VmessAdapter {
    name: SmolStr,
    server: SmolStr,
    port: u16,
    addr_str: SmolStr,
    cmd_key: [u8; 16],
    security: Security,
    udp: bool,
    coerced_alter_id: u64,
    transport: Arc<TransportChain>,
    dialer: Arc<dyn crate::dialer::TcpDialer>,
    health: ProxyHealth,
    /// sing-mux compatible connection multiplexing (optional).
    #[cfg(feature = "mux")]
    mux: Option<Arc<crate::mux::MuxClient>>,
}

impl VmessAdapter {
    #[allow(
        clippy::too_many_arguments,
        reason = "dialer param for pluggable TcpDialer"
    )]
    pub fn new(
        name: &str,
        server: &str,
        port: u16,
        uuid_bytes: [u8; 16],
        security: Security,
        udp: bool,
        transport: TransportChain,
        dialer: Arc<dyn crate::dialer::TcpDialer>,
    ) -> Self {
        Self {
            name: SmolStr::from(name),
            server: SmolStr::from(server),
            port,
            addr_str: SmolStr::from(format!("{server}:{port}")),
            cmd_key: header::cmd_key(&uuid_bytes),
            security,
            udp,
            coerced_alter_id: 0,
            transport: Arc::new(transport),
            dialer,
            health: ProxyHealth::new(),
            #[cfg(feature = "mux")]
            mux: None,
        }
    }

    /// Record the non-zero legacy `alterId` that config parsing coerced to 0
    /// so response-header decode failures can explicitly tell the caller that
    /// legacy VMess (`alterId > 0`) is unsupported (issue #1044).
    pub fn with_coerced_alter_id(mut self, alter_id: u64) -> Self {
        self.coerced_alter_id = alter_id;
        self
    }

    /// Enable connection multiplexing.  Two wire protocols share one
    /// connection pool (protocol picked by the `protocol` mux option):
    ///
    /// * sing-mux (smux/yamux/h2mux) — the session's VMess request targets
    ///   the reserved mux destination (sp.mux.sing-box.arpa:444) and a mux
    ///   request header follows; server must be sing-box / mihomo with
    ///   multiplex enabled on the VMess inbound.
    /// * muxcool — the session's VMess request itself is the signaling
    ///   (CommandMux 0x03, no address); server must be Xray, or sing-box /
    ///   mihomo (sing-vmess routes CommandMux to HandleMuxConnection, no
    ///   inbound config needed).
    #[cfg(feature = "mux")]
    pub fn with_mux(mut self, options: crate::mux::MuxOptions) -> Self {
        use crate::mux::{MuxClient, MUX_DESTINATION_FQDN, MUX_DESTINATION_PORT};
        use std::sync::Arc as StdArc;

        let transport = Arc::clone(&self.transport);
        let server = self.server.clone();
        let cmd_key = self.cmd_key;
        let security = self.security;
        let port = self.port;
        let protocol = options.protocol;
        let dialer = Arc::clone(&self.dialer);
        let coerced_alter_id = self.coerced_alter_id;

        let dial: crate::mux::DialFn = StdArc::new(move || {
            let transport = Arc::clone(&transport);
            let server = server.clone();
            let dialer = Arc::clone(&dialer);
            Box::pin(async move {
                let sealed = match protocol {
                    crate::mux::Protocol::MuxCool => {
                        header::seal_mux_request_header(&cmd_key, security)
                    }
                    _ => {
                        let metadata = Metadata {
                            host: MUX_DESTINATION_FQDN.into(),
                            dst_port: MUX_DESTINATION_PORT,
                            ..Default::default()
                        };
                        header::seal_request_header(&cmd_key, security, &metadata, false)
                    }
                }
                .map_err(MeowError::Proxy)?;
                // Mux session dial — `internal: false`: a shared mux conn
                // exists to serve user streams regardless of which dial
                // triggered its establishment.
                dial_vmess(
                    &transport,
                    &server,
                    port,
                    dialer.as_ref(),
                    sealed,
                    security,
                    false,
                    coerced_alter_id,
                )
                .await
            })
        });
        self.mux = Some(MuxClient::new(dial, options));
        self
    }

    /// Dial a raw TCP + transport-chain stream to the VMess server, run the
    /// VMess request header exchange for the given destination, and return
    /// the encrypted duplex.
    async fn dial_to(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let sealed = header::seal_request_header(&self.cmd_key, self.security, metadata, false)
            .map_err(MeowError::Proxy)?;
        dial_vmess(
            &self.transport,
            &self.server,
            self.port,
            self.dialer.as_ref(),
            sealed,
            self.security,
            metadata.is_internal(),
            self.coerced_alter_id,
        )
        .await
    }
}

/// Dial a raw TCP + transport-chain stream to the VMess server, run the
/// VMess request header exchange for the given destination, and return the
/// encrypted duplex.  Shared by the plain dial path and the sing-mux
/// session dialer (which targets the reserved mux destination).
#[allow(
    clippy::too_many_arguments,
    reason = "shared dial helper threading transport, dialer, header, and coerced alterId diagnostic"
)]
async fn dial_vmess(
    transport: &TransportChain,
    server: &str,
    port: u16,
    dialer: &dyn crate::dialer::TcpDialer,
    sealed: header::SealedHeader,
    security: Security,
    internal: bool,
    coerced_alter_id: u64,
) -> Result<Box<dyn ProxyConn>> {
    // A user dial straight to the server shares a multiplexed (gRPC/xhttp)
    // connection; probes and `dialer-proxy` chains keep their own.
    let shared = !internal && !dialer.is_proxy();
    if shared {
        if let Some(stream) = transport.reuse().await {
            let stream = write_header(stream, &sealed).await?;
            return Ok(relay(stream, &sealed, security, coerced_alter_id));
        }
    }
    let stream = dialer
        .dial(server, port, internal)
        .await
        .map_err(MeowError::Io)?;
    vmess_over(
        transport,
        stream,
        sealed,
        security,
        shared,
        coerced_alter_id,
    )
    .await
}

/// Apply the transport chain and run the VMess request exchange on
/// `stream`, which must already terminate at this adapter's server —
/// `dial_tcp` obtains it from `dialer.dial`, `connect_over` receives it
/// from the relay chain.
async fn vmess_over(
    transport: &TransportChain,
    stream: Box<dyn meow_transport::Stream>,
    sealed: header::SealedHeader,
    security: Security,
    shared: bool,
    coerced_alter_id: u64,
) -> Result<Box<dyn ProxyConn>> {
    let stream = send_request(transport, stream, &sealed, shared).await?;
    Ok(relay(stream, &sealed, security, coerced_alter_id))
}

/// The encrypted duplex over a stream the request header went out on.
fn relay(
    stream: Box<dyn meow_transport::Stream>,
    sealed: &header::SealedHeader,
    security: Security,
    coerced_alter_id: u64,
) -> Box<dyn ProxyConn> {
    // The relay builds each half's body cipher internally — one AEAD key
    // schedule per direction, and a swapped pairing is unrepresentable
    // (issue #533).
    let duplex = conn::spawn_vmess_relay(
        stream,
        security,
        sealed.req_key,
        sealed.req_iv,
        sealed.resp_v,
        coerced_alter_id,
    );
    Box::new(crate::stream_conn::StreamConn(Box::new(duplex)))
}

/// Apply the transport chain and write the sealed VMess request header.
/// `shared` offers a multiplexed connection the chain opens for reuse.
async fn send_request(
    transport: &TransportChain,
    stream: Box<dyn meow_transport::Stream>,
    sealed: &header::SealedHeader,
    shared: bool,
) -> Result<Box<dyn meow_transport::Stream>> {
    let connected = if shared {
        transport.connect_shared(stream).await
    } else {
        transport.connect(stream).await
    };
    let stream = connected.map_err(|e| match e {
        // Io/RelayHop chains carry errno + capability classification that
        // dead-marking reads — do not stringify them away (issue #668).
        e @ (MeowError::Io(_) | MeowError::RelayHopFailed { .. }) => e,
        e => MeowError::Proxy(format!("vmess transport: {e}")),
    })?;
    write_header(stream, sealed).await
}

async fn write_header(
    mut stream: Box<dyn meow_transport::Stream>,
    sealed: &header::SealedHeader,
) -> Result<Box<dyn meow_transport::Stream>> {
    use tokio::io::AsyncWriteExt;

    stream
        .write_all(&sealed.bytes)
        .await
        .map_err(MeowError::Io)?;
    stream.flush().await.map_err(MeowError::Io)?;
    Ok(stream)
}

#[async_trait]
impl ProxyAdapter for VmessAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Vmess
    }

    fn addr(&self) -> &str {
        &self.addr_str
    }

    fn support_udp(&self) -> bool {
        // Mirrors `dial_udp`: a UDP-capable mux session, else the native
        // CommandUDP path gated by the config's `udp:` flag.
        self.udp || {
            #[cfg(feature = "mux")]
            {
                self.mux.as_ref().is_some_and(|mux| mux.supports_udp())
            }
            #[cfg(not(feature = "mux"))]
            {
                false
            }
        }
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        debug!(
            "VMess connecting to {} via {}",
            metadata.remote_address(),
            self.addr_str
        );

        #[cfg(feature = "mux")]
        if let Some(mux) = &self.mux {
            let conn = mux.open_stream_for(metadata, "vmess").await?;
            return Ok(Box::new(conn));
        }

        self.dial_to(metadata).await
    }

    /// Run the transport chain + VMess request exchange over an existing
    /// stream (relay chain).  Mux pooling is bypassed — the relay-supplied
    /// stream is single-use and cannot be re-dialled.
    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        metadata: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        #[cfg(feature = "mux")]
        if self.mux.is_some() {
            debug!("VMess mux bypassed on relay-supplied stream (single-use)");
        }
        let sealed = header::seal_request_header(&self.cmd_key, self.security, metadata, false)
            .map_err(MeowError::Proxy)?;
        vmess_over(
            &self.transport,
            Box::new(stream),
            sealed,
            self.security,
            false,
            self.coerced_alter_id,
        )
        .await
    }

    #[cfg_attr(not(feature = "mux"), allow(unused_variables))]
    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        #[cfg(feature = "mux")]
        if let Some(mux) = &self.mux {
            if let Some(conn) = mux.open_packet_stream_for(metadata, "vmess").await? {
                debug!(
                    "VMess mux UDP connecting to {} via {}",
                    metadata.remote_address(),
                    self.addr_str
                );
                return Ok(conn);
            }
        }

        if !self.udp {
            return Err(MeowError::NotSupported(
                "vmess UDP is disabled for this proxy (set `udp: true`)".into(),
            ));
        }
        debug!(
            "VMess native UDP to {} via {}",
            metadata.remote_address(),
            self.addr_str
        );
        let sealed = header::seal_request_header(&self.cmd_key, self.security, metadata, true)
            .map_err(MeowError::Proxy)?;
        let remote = std::net::SocketAddr::new(
            metadata
                .dst_ip
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            metadata.dst_port,
        );
        // VMess encodes any nonempty host as the request target, even when
        // rule matching also populated dst_ip.
        let delegated = !metadata.host.is_empty();
        // A user dial straight to the server shares a multiplexed
        // (gRPC/xhttp) connection like `dial_vmess` — a UDP-over-TCP tunnel
        // is a plain bidirectional stream, so it multiplexes identically
        // (VLESS's `dial_udp` shares through `dial_stream` the same way).
        let shared = !metadata.is_internal() && !self.dialer.is_proxy();
        if shared {
            if let Some(stream) = self.transport.reuse().await {
                let stream = write_header(stream, &sealed).await?;
                return Ok(Box::new(packet::VmessPacketConn::new(
                    stream,
                    &sealed,
                    self.security,
                    remote,
                    delegated,
                    self.coerced_alter_id,
                )));
            }
        }
        let stream = self
            .dialer
            .dial(&self.server, self.port, metadata.is_internal())
            .await
            .map_err(MeowError::Io)?;
        let stream = send_request(&self.transport, stream, &sealed, shared).await?;
        Ok(Box::new(packet::VmessPacketConn::new(
            stream,
            &sealed,
            self.security,
            remote,
            delegated,
            self.coerced_alter_id,
        )))
    }

    /// Issue #695: close every pooled mux session and forget the shared
    /// gRPC/xhttp connection, so the next dial opens a fresh physical one
    /// (see `MuxClient::reset`, `TransportChain::reset`).
    fn reset_sessions(&self) {
        #[cfg(feature = "mux")]
        if let Some(mux) = &self.mux {
            mux.reset();
        }
        self.transport.reset();
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    fn client_fingerprint(&self) -> Option<&str> {
        self.transport.tls_fingerprint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::DirectDialer;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

    /// Minimal AsyncRead+AsyncWrite+ProxyConn newtype over a duplex half —
    /// stands in for the relay chain's upstream leg. Same pattern as
    /// `mux::muxcool`'s TestConn.
    struct DuplexConn(DuplexStream);

    impl ProxyConn for DuplexConn {}

    impl AsyncRead for DuplexConn {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for DuplexConn {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
        }
    }

    /// `connect_over` must run the VMess request exchange on the supplied
    /// stream: the peer side sees a sealed AEAD header that opens to the
    /// requested destination — proving the relay path skipped only the raw
    /// socket dial, not the protocol handshake.
    #[tokio::test]
    async fn connect_over_writes_vmess_request_for_metadata() {
        const UUID: [u8; 16] = [
            0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3,
            0x08, 0x11,
        ];
        let adapter = VmessAdapter::new(
            "vmess-relay-hop",
            "127.0.0.1",
            10086, // unused — connect_over never dials
            UUID,
            Security::Aes128Gcm,
            false,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        );

        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let metadata = Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let _conn = adapter
            .connect_over(Box::new(DuplexConn(client)), &metadata)
            .await
            .expect("connect_over must succeed over duplex");

        // Server side: read the fixed 42-byte prefix, derive the exact
        // frame length from its sealed length block, then read the rest —
        // the header must be consumed exactly, with nothing trailing.
        let mut prefix = [0u8; 42];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut prefix),
        )
        .await
        .expect("sealed header prefix must arrive")
        .expect("sealed header prefix");
        let frame_len = header::tests::request_header_frame_len(&adapter.cmd_key, &prefix)
            .expect("sealed length block must open");
        let mut frame = prefix.to_vec();
        frame.resize(frame_len, 0);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut frame[42..]),
        )
        .await
        .expect("sealed payload must arrive")
        .expect("read");
        let pt = header::tests::server_open_request_header(&adapter.cmd_key, &frame)
            .expect("server must be able to open the sealed header");

        // Plaintext: ver(1)|req_iv(16)|req_key(16)|resp_v(1)|opt(1)|
        //            p+sec(1)|reserved(1)|cmd(1)|port(2)|atyp+addr|pad|fnv(4)
        assert_eq!(pt[37], 0x01, "cmd must be TCP CONNECT");
        let port = u16::from_be_bytes([pt[38], pt[39]]);
        assert_eq!(port, 443, "header must carry metadata.dst_port");
        assert_eq!(pt[40], 0x02, "host must encode as domain (atyp 0x02)");
        let dom_len = pt[41] as usize;
        assert_eq!(
            &pt[42..42 + dom_len],
            b"example.com",
            "header must carry metadata.host"
        );
    }

    /// `connect_over` must also carry the full duplex exchange, not just the
    /// request header: the peer answers the sealed response header, reads
    /// AEAD body records the client encrypts, and its encrypted reply
    /// records surface as plaintext on the returned conn.
    #[tokio::test]
    async fn connect_over_carries_full_duplex_vmess_exchange() {
        const UUID: [u8; 16] = [
            0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3,
            0x08, 0x11,
        ];
        let adapter = VmessAdapter::new(
            "vmess-relay-hop",
            "127.0.0.1",
            10086,
            UUID,
            Security::Aes128Gcm,
            false,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        );

        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let metadata = Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let mut conn = adapter
            .connect_over(Box::new(DuplexConn(client)), &metadata)
            .await
            .expect("connect_over must succeed over duplex");

        // Server side: open the request header, extract the per-connection
        // key material, answer the response header, then echo body records.
        let server_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let mut prefix = [0u8; 42];
            server.read_exact(&mut prefix).await.expect("header prefix");
            let frame_len = header::tests::request_header_frame_len(&adapter.cmd_key, &prefix)
                .expect("sealed length block must open");
            let mut frame = prefix.to_vec();
            frame.resize(frame_len, 0);
            server
                .read_exact(&mut frame[42..])
                .await
                .expect("header payload");
            let pt = header::tests::server_open_request_header(&adapter.cmd_key, &frame)
                .expect("sealed request header must open");

            let req_iv: [u8; 16] = pt[1..17].try_into().unwrap();
            let req_key: [u8; 16] = pt[17..33].try_into().unwrap();
            let resp_v = pt[33];

            server
                .write_all(&header::tests::seal_response_header(
                    &req_key, &req_iv, resp_v,
                ))
                .await
                .expect("response header write");

            let mut cipher =
                body::BodyCipher::server_mirror(Security::Aes128Gcm, &req_key, &req_iv);
            while let Some(rec) = cipher
                .read_record(&mut server)
                .await
                .expect("body record must decrypt")
            {
                cipher
                    .write_record(&mut server, &rec)
                    .await
                    .expect("echo record must encrypt");
            }
        });

        // Client side: two plaintext ping-pongs through the record layer.
        // Bounded: a regression that drops the request header or corrupts
        // framing must fail fast, not park the test.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for payload in [b"ping-one".as_slice(), b"ping-two-longer".as_slice()] {
                conn.write_all(payload).await.expect("write failed");
                conn.flush().await.expect("flush failed");
                let mut buf = vec![0u8; payload.len()];
                tokio::io::AsyncReadExt::read_exact(&mut conn, &mut buf)
                    .await
                    .expect("echo read failed");
                assert_eq!(&buf, payload, "duplex echo mismatch");
            }
        })
        .await
        .expect("duplex echo timed out");

        drop(conn);
        tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .expect("server echo task timed out")
            .expect("server echo task panicked");
    }

    const TEST_UUID: [u8; 16] = [
        0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08,
        0x11,
    ];

    fn test_adapter(port: u16, security: Security, udp: bool) -> VmessAdapter {
        VmessAdapter::new(
            "vmess-udp",
            "127.0.0.1",
            port,
            TEST_UUID,
            security,
            udp,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        )
    }

    /// Without `udp: true` (and no mux) the adapter neither advertises UDP
    /// nor dials it; with it, `support_udp` is true (native CommandUDP).
    #[tokio::test]
    async fn support_udp_follows_udp_flag() {
        let off = test_adapter(10086, Security::Aes128Gcm, false);
        assert!(!off.support_udp());
        let Err(e) = off.dial_udp(&Metadata::default()).await else {
            panic!("udp: false must not dial UDP");
        };
        assert!(
            matches!(e, MeowError::NotSupported(_)),
            "expected NotSupported, got {e:?}"
        );
        assert!(test_adapter(10086, Security::Aes128Gcm, true).support_udp());
    }

    /// Native UDP over a real loopback TCP server that parses the request
    /// like a conformant VMess server: the header carries CommandUDP and the
    /// destination, and every datagram is exactly one body record in both
    /// directions. Datagrams differ in content and length and are sent
    /// back-to-back (replies too, so TCP coalesces them): a byte-stream
    /// relay that merges or splits records fails the per-datagram asserts.
    #[tokio::test]
    async fn native_udp_round_trips_datagrams_with_boundaries() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for security in [
            Security::Aes128Gcm,
            Security::ChaCha20Poly1305,
            Security::None,
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let adapter = test_adapter(port, security, true);
            let cmd_key = adapter.cmd_key;
            let datagrams: Vec<Vec<u8>> = (0..5u8)
                .map(|i| {
                    (0..(3 + usize::from(i) * 37))
                        .map(|j| i ^ (j as u8))
                        .collect()
                })
                .collect();
            let expected = datagrams.clone();

            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut prefix = [0u8; 42];
                sock.read_exact(&mut prefix).await.unwrap();
                let frame_len = header::tests::request_header_frame_len(&cmd_key, &prefix).unwrap();
                let mut frame = prefix.to_vec();
                frame.resize(frame_len, 0);
                sock.read_exact(&mut frame[42..]).await.unwrap();
                let pt = header::tests::server_open_request_header(&cmd_key, &frame).unwrap();
                assert_eq!(pt[37], 0x02, "cmd must be CommandUDP");
                assert_eq!(u16::from_be_bytes([pt[38], pt[39]]), 5353);
                assert_eq!((pt[40], &pt[41..45]), (0x01, &[1u8, 2, 3, 4][..]));

                let req_iv: [u8; 16] = pt[1..17].try_into().unwrap();
                let req_key: [u8; 16] = pt[17..33].try_into().unwrap();
                sock.write_all(&header::tests::seal_response_header(
                    &req_key, &req_iv, pt[33],
                ))
                .await
                .unwrap();
                let mut cipher = body::BodyCipher::server_mirror(security, &req_key, &req_iv);
                let mut got = Vec::new();
                for _ in 0..expected.len() {
                    got.push(
                        cipher
                            .read_record(&mut sock)
                            .await
                            .unwrap()
                            .expect("record"),
                    );
                }
                assert_eq!(got, expected, "one datagram per record, boundaries kept");
                // Reply burst: reversed payloads, one record each.
                let mut burst = Vec::new();
                for d in &got {
                    let rev: Vec<u8> = d.iter().rev().copied().collect();
                    cipher.write_record(&mut burst, &rev).await.unwrap();
                }
                sock.write_all(&burst).await.unwrap();
                // Hold the socket open until the client is done.
                let _ = sock.read(&mut [0u8; 1]).await;
            });

            let metadata = Metadata {
                network: meow_common::Network::Udp,
                dst_ip: Some("1.2.3.4".parse().unwrap()),
                dst_port: 5353,
                ..Default::default()
            };
            let conn = adapter.dial_udp(&metadata).await.expect("dial_udp");
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let peer: std::net::SocketAddr = "1.2.3.4:5353".parse().unwrap();
            // An empty datagram must not reach the wire (zero-length record = EOF).
            assert_eq!(conn.write_packet(&[], &peer).await.unwrap(), 0);
            for d in &datagrams {
                let n = tokio::time::timeout_at(deadline, conn.write_packet(d, &peer))
                    .await
                    .expect("write timed out")
                    .unwrap();
                assert_eq!(n, d.len());
            }
            let mut buf = [0u8; 2048];
            for d in &datagrams {
                let (n, from) = tokio::time::timeout_at(deadline, conn.read_packet(&mut buf))
                    .await
                    .expect("read timed out")
                    .unwrap();
                let rev: Vec<u8> = d.iter().rev().copied().collect();
                assert_eq!(&buf[..n], &rev[..], "{security:?}: reply boundary/content");
                assert_eq!(from, peer);
            }
            drop(conn);
            tokio::time::timeout_at(deadline, server)
                .await
                .expect("server timed out")
                .expect("server task panicked");
        }
    }

    /// More than 65536 datagrams on one association: the u16 record counter
    /// wraps in both directions, as it does in Xray / sing-box / mihomo, and
    /// every datagram still arrives intact and in order.
    #[tokio::test]
    async fn native_udp_survives_record_counter_wrap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const N: u32 = 65_536 + 64;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adapter = test_adapter(
            listener.local_addr().unwrap().port(),
            Security::Aes128Gcm,
            true,
        );
        let cmd_key = adapter.cmd_key;
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 42];
            sock.read_exact(&mut prefix).await.unwrap();
            let frame_len = header::tests::request_header_frame_len(&cmd_key, &prefix).unwrap();
            let mut frame = prefix.to_vec();
            frame.resize(frame_len, 0);
            sock.read_exact(&mut frame[42..]).await.unwrap();
            let pt = header::tests::server_open_request_header(&cmd_key, &frame).unwrap();
            let req_iv: [u8; 16] = pt[1..17].try_into().unwrap();
            let req_key: [u8; 16] = pt[17..33].try_into().unwrap();
            sock.write_all(&header::tests::seal_response_header(
                &req_key, &req_iv, pt[33],
            ))
            .await
            .unwrap();
            let mut cipher =
                body::BodyCipher::server_mirror(Security::Aes128Gcm, &req_key, &req_iv);
            let mut out = Vec::new();
            for i in 0..N {
                let rec = cipher
                    .read_record(&mut sock)
                    .await
                    .unwrap()
                    .expect("record");
                assert_eq!(rec, i.to_be_bytes(), "upload record {i}");
                cipher
                    .write_record(&mut out, &(!i).to_be_bytes())
                    .await
                    .unwrap();
            }
            sock.write_all(&out).await.unwrap();
            let _ = sock.read(&mut [0u8; 1]).await;
        });

        let metadata = Metadata {
            network: meow_common::Network::Udp,
            dst_ip: Some("1.2.3.4".parse().unwrap()),
            dst_port: 53,
            ..Default::default()
        };
        let conn = adapter.dial_udp(&metadata).await.expect("dial_udp");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let peer: std::net::SocketAddr = "1.2.3.4:53".parse().unwrap();
        for i in 0..N {
            tokio::time::timeout_at(deadline, conn.write_packet(&i.to_be_bytes(), &peer))
                .await
                .expect("write timed out")
                .unwrap_or_else(|e| panic!("write {i}: {e}"));
        }
        let mut buf = [0u8; 16];
        for i in 0..N {
            let (n, _) = tokio::time::timeout_at(deadline, conn.read_packet(&mut buf))
                .await
                .expect("read timed out")
                .unwrap_or_else(|e| panic!("read {i}: {e}"));
            assert_eq!(&buf[..n], (!i).to_be_bytes(), "download record {i}");
        }
        drop(conn);
        tokio::time::timeout_at(deadline, server)
            .await
            .expect("server timed out")
            .expect("server task panicked");
    }

    /// close() on a native UDP conn sends a zero-length chunk-stream terminator
    /// record.  The peer reads it as `Ok(None)` — a clean close — rather than
    /// hanging on its idle timeout.
    #[tokio::test]
    async fn close_sends_chunk_stream_terminator() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for security in [
            Security::Aes128Gcm,
            Security::ChaCha20Poly1305,
            Security::None,
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let adapter = test_adapter(port, security, true);
            let cmd_key = adapter.cmd_key;

            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();

                // Read and parse the request header.
                let mut prefix = [0u8; 42];
                sock.read_exact(&mut prefix).await.unwrap();
                let frame_len = header::tests::request_header_frame_len(&cmd_key, &prefix).unwrap();
                let mut frame = prefix.to_vec();
                frame.resize(frame_len, 0);
                sock.read_exact(&mut frame[42..]).await.unwrap();
                let pt = header::tests::server_open_request_header(&cmd_key, &frame).unwrap();

                let req_iv: [u8; 16] = pt[1..17].try_into().unwrap();
                let req_key: [u8; 16] = pt[17..33].try_into().unwrap();

                // Send the response header so the client can start reading.
                sock.write_all(&header::tests::seal_response_header(
                    &req_key, &req_iv, pt[33],
                ))
                .await
                .unwrap();

                // Send one data record so the client can read the response
                // header (it is consumed lazily on the first read_packet).
                let mut cipher = body::BodyCipher::server_mirror(security, &req_key, &req_iv);
                cipher.write_record(&mut sock, b"ping").await.unwrap();

                // Now read what the client sends — it should be a single
                // zero-length terminator record (the close() call), not a
                // data record.  read_record returns Ok(None) on a terminator.
                let result = cipher.read_record(&mut sock).await.unwrap();
                assert_eq!(
                    result, None,
                    "{security:?}: expected zero-length terminator, got Some(_)"
                );
            });

            let metadata = Metadata {
                network: meow_common::Network::Udp,
                dst_ip: Some("1.2.3.4".parse().unwrap()),
                dst_port: 5353,
                ..Default::default()
            };
            let conn = adapter.dial_udp(&metadata).await.expect("dial_udp");
            let peer: std::net::SocketAddr = "1.2.3.4:5353".parse().unwrap();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);

            // Consume the one data record so the response header is resolved.
            let mut buf = [0u8; 64];
            tokio::time::timeout_at(deadline, conn.read_packet(&mut buf))
                .await
                .expect("read timed out")
                .expect("read_packet failed");

            // Drop the conn (calls close()) and wait for the terminator task
            // to flush.  Give it up to the test deadline.
            conn.close().expect("close returned error");
            drop(conn);

            // Yield to let the spawned task run and flush before the server
            // tries to read_record.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = peer; // used above

            tokio::time::timeout_at(deadline, server)
                .await
                .expect("server timed out")
                .expect("server task panicked");
        }
    }

    /// A UDP-capable mux session advertises UDP even with `udp` unset;
    /// `only-tcp` mux declines unless native UDP (`udp: true`) covers it.
    #[cfg(feature = "mux")]
    #[tokio::test]
    async fn support_udp_follows_mux_capability() {
        const UUID: [u8; 16] = [
            0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3,
            0x08, 0x11,
        ];
        let mk = |udp: bool| {
            VmessAdapter::new(
                "vmess-mux",
                "127.0.0.1",
                10086,
                UUID,
                Security::Aes128Gcm,
                udp,
                TransportChain::empty(),
                Arc::new(DirectDialer),
            )
        };
        let muxed = mk(false).with_mux(crate::mux::MuxOptions::default());
        assert!(muxed.support_udp(), "UDP-capable mux advertises");

        let only_tcp = |udp: bool| {
            mk(udp).with_mux(crate::mux::MuxOptions {
                only_tcp: true,
                ..Default::default()
            })
        };
        assert!(
            !only_tcp(false).support_udp(),
            "only-tcp mux carries no UDP"
        );
        assert!(
            only_tcp(true).support_udp(),
            "only-tcp mux with `udp: true` falls back to native UDP"
        );
    }
}
