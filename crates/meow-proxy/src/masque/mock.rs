//! Gate-1 loopback mock: a minimal in-process H3 server terminating the same
//! client path the real-endpoint spike drives, capturing wire artifacts so the
//! tests can assert them against literals that never touch production encoders.

#[cfg(test)]
mod tests {
    use super::super::spike::{run_wire_spike, SpikeInput};
    use super::super::{ClientIdentity, ServerPin};
    use base64::Engine as _;
    use boring::ec::{EcGroup, EcKey};
    use boring::nid::Nid;
    use quiche::h3::{self, NameValue as _};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::net::UdpSocket;

    const GOLDEN_ROUTE_BODY: [u8; 46] = [
        0x03, 0x2c, 0x04, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0x00, 0x06, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
    ];

    const EXPECTED_HEADERS: [(&[u8], &[u8]); 6] = [
        (b":method", b"CONNECT"),
        (b":scheme", b"https"),
        (b":authority", b"cloudflareaccess.com"),
        (b":path", b"/"),
        (b":protocol", b"cf-connect-ip"),
        (b"capsule-protocol", b"?1"),
    ];

    #[derive(Default)]
    struct Capture {
        first_datagram: Vec<u8>,
        client_settings: Vec<(u64, u64)>,
        request_headers: Vec<(Vec<u8>, Vec<u8>)>,
        body: Vec<u8>,
    }

    fn p256_sec1() -> Vec<u8> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        EcKey::generate(&group)
            .unwrap()
            .private_key_to_der()
            .unwrap()
    }

    fn identity() -> ClientIdentity {
        let b64 = base64::engine::general_purpose::STANDARD.encode(p256_sec1());
        ClientIdentity::parse_base64(&b64).unwrap()
    }

    fn pin_of(identity: &ClientIdentity) -> ServerPin {
        let spki = identity
            .certificate()
            .public_key()
            .unwrap()
            .public_key_to_der()
            .unwrap();
        ServerPin::parse_base64(&base64::engine::general_purpose::STANDARD.encode(spki)).unwrap()
    }

    fn server_config(server: &ClientIdentity) -> quiche::Config {
        let mut ssl = boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).unwrap();
        ssl.set_certificate(server.certificate()).unwrap();
        ssl.set_private_key(server.key()).unwrap();
        ssl.check_private_key().unwrap();
        let mut config =
            quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl).unwrap();
        config.set_application_protos(&[b"h3"]).unwrap();
        config.set_max_idle_timeout(10_000);
        config.set_initial_max_data(4 * 1024 * 1024);
        config.set_initial_max_stream_data_bidi_local(1024 * 1024);
        config.set_initial_max_stream_data_bidi_remote(1024 * 1024);
        config.set_initial_max_stream_data_uni(1024 * 1024);
        config.set_initial_max_streams_bidi(16);
        config.set_initial_max_streams_uni(16);
        config.enable_dgram(true, 256, 256);
        config
    }

    async fn serve(
        socket: UdpSocket,
        server_identity: ClientIdentity,
        capture: Arc<Mutex<Capture>>,
    ) {
        let local = socket.local_addr().unwrap();
        let mut config = server_config(&server_identity);
        let mut h3_config = h3::Config::new().unwrap();
        h3_config.enable_extended_connect(true);
        let mut conn: Option<quiche::Connection> = None;
        let mut h3conn: Option<h3::Connection> = None;
        let mut incoming = vec![0u8; 65535];
        let mut outgoing = vec![0u8; 1500];
        let mut body = vec![0u8; 8192];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while tokio::time::Instant::now() < deadline {
            let timeout = conn
                .as_ref()
                .and_then(quiche::Connection::timeout)
                .unwrap_or(Duration::from_millis(10));
            tokio::select! {
                result = socket.recv_from(&mut incoming) => {
                    let Ok((n, from)) = result else { continue };
                    if conn.is_none() {
                        capture.lock().unwrap().first_datagram = incoming[..n].to_vec();
                        let Ok(header) =
                            quiche::Header::from_slice(&mut incoming[..n], quiche::MAX_CONN_ID_LEN)
                        else {
                            continue;
                        };
                        if header.ty != quiche::Type::Initial {
                            continue;
                        }
                        conn = Some(
                            quiche::accept(&header.dcid, None, local, from, &mut config).unwrap(),
                        );
                    }
                    let peer = conn.as_mut().unwrap();
                    let info = quiche::RecvInfo { from, to: local };
                    let _ = peer.recv(&mut incoming[..n], info);
                    if peer.is_established() && h3conn.is_none() {
                        h3conn = Some(h3::Connection::with_transport(peer, &h3_config).unwrap());
                    }
                }
                () = tokio::time::sleep(timeout) => {
                    if let Some(peer) = conn.as_mut() {
                        peer.on_timeout();
                    }
                }
            }
            let Some(peer) = conn.as_mut() else { continue };
            if let Some(h3) = h3conn.as_mut() {
                loop {
                    match h3.poll(peer) {
                        Ok((stream, h3::Event::Headers { list, .. })) => {
                            let mut captured = capture.lock().unwrap();
                            if captured.client_settings.is_empty() {
                                if let Some(raw) = h3.peer_settings_raw() {
                                    captured.client_settings = raw.to_vec();
                                }
                            }
                            captured.request_headers = list
                                .iter()
                                .map(|h| (h.name().to_vec(), h.value().to_vec()))
                                .collect();
                            drop(captured);
                            let response = vec![
                                h3::Header::new(b":status", b"200"),
                                h3::Header::new(b"capsule-protocol", b"?1"),
                            ];
                            h3.send_response(peer, stream, &response, false).unwrap();
                        }
                        Ok((stream, h3::Event::Data)) => {
                            while let Ok(read) = h3.recv_body(peer, stream, &mut body) {
                                capture
                                    .lock()
                                    .unwrap()
                                    .body
                                    .extend_from_slice(&body[..read]);
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
            while let Ok((written, info)) = peer.send(&mut outgoing) {
                let _ = socket.send_to(&outgoing[..written], info.to).await;
            }
            let done = {
                let captured = capture.lock().unwrap();
                captured.body.len() >= GOLDEN_ROUTE_BODY.len()
                    && !captured.request_headers.is_empty()
            };
            if done {
                // Keep serving briefly so the client's post-Ready pump sees a
                // live peer rather than ICMP port-unreachable noise.
                tokio::time::sleep(Duration::from_millis(600)).await;
                return;
            }
        }
    }

    struct ParsedInitial {
        long_header: bool,
        type_bits: u8,
        version: u32,
        dcid_len: u8,
        scid_len: u8,
        datagram_len: usize,
    }

    fn parse_initial(datagram: &[u8]) -> ParsedInitial {
        assert!(datagram.len() > 6, "initial datagram too short");
        let first = datagram[0];
        let dcid_len = datagram[5];
        let scid_at = 6 + usize::from(dcid_len);
        assert!(datagram.len() > scid_at, "initial datagram missing scid");
        ParsedInitial {
            long_header: first & 0x80 != 0,
            type_bits: (first >> 4) & 0x3,
            version: u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]),
            dcid_len,
            scid_len: datagram[scid_at],
            datagram_len: datagram.len(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_mock_captures_independent_wire_shape() {
        let server_identity = identity();
        let pin = pin_of(&server_identity);

        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        // The server task builds its own TLS state from a fresh copy of the
        // same identity; the client pins the SPKI of exactly this leaf.
        let endpoint = socket.local_addr().unwrap();
        let capture = Arc::new(Mutex::new(Capture::default()));
        let server = tokio::spawn(serve(socket, server_identity, Arc::clone(&capture)));

        let client_identity = identity();
        let report = run_wire_spike(SpikeInput {
            endpoint,
            sni: "consumer-masque.cloudflareclient.com",
            identity: &client_identity,
            pin: &pin,
            source_ipv4: Ipv4Addr::new(192, 0, 2, 2),
            echo_target: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7),
            timeout: Duration::from_secs(8),
            probe_enabled: false,
        })
        .await
        .expect("loopback spike completes");
        server.await.unwrap();

        assert_eq!(report.status, 200);
        assert!(report.capsule_protocol_echo);

        let captured = capture.lock().unwrap();
        let initial = parse_initial(&captured.first_datagram);
        assert!(initial.long_header, "first flight must be a long header");
        assert_eq!(initial.type_bits, 0, "first flight must be an Initial");
        assert_eq!(initial.version, 1, "QUIC version 1");
        assert_eq!(initial.dcid_len, 20, "client initial DCID length");
        assert_eq!(initial.scid_len, 20, "client initial SCID length");
        assert!(initial.datagram_len >= 1200, "initial datagram padded");

        let settings = &captured.client_settings;
        assert!(
            settings
                .iter()
                .any(|(id, value)| *id == 0x276 && *value == 1),
            "client must offer draft H3 DATAGRAM setting 0x276=1, got {settings:?}",
        );
        assert!(
            settings
                .iter()
                .any(|(id, value)| *id == 0x33 && *value == 1),
            "client must offer final H3 DATAGRAM setting 0x33=1, got {settings:?}",
        );

        let headers: Vec<(&[u8], &[u8])> = captured
            .request_headers
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .collect();
        assert_eq!(headers, EXPECTED_HEADERS);

        assert_eq!(captured.body[..GOLDEN_ROUTE_BODY.len()], GOLDEN_ROUTE_BODY);
        assert_eq!(captured.body.len(), GOLDEN_ROUTE_BODY.len());
    }
}
