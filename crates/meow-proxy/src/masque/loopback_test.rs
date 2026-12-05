//! Gate-2 loopback driver tests: the real [`spawn_driver`] against an
//! in-process H3 server that forwards inner IP traffic into a
//! server-side smoltcp echo end — the full client path (smoltcp →
//! tx_queue → DATAGRAM encode → QUIC → wire → QUIC → DATAGRAM decode →
//! server smoltcp → echo → back) with no production encoder sharing on
//! the assert side.

use super::driver::{
    expire_close_deadline_for_test, pace_close_outbox_for_test, raw_socket_for,
    set_close_commit_test_hook, set_close_egress_test_hook, spawn_driver, spawn_driver_with_cancel,
    DriverInput, ExitClass, MasqueMsg, TestUdpSnapshot,
};
use super::wire::{decode_ip_datagram, encode_ip_datagram_into, encode_varint};
use super::{ClientIdentity, ServerPin};
use base64::Engine as _;
use boring::ec::{EcGroup, EcKey};
use boring::nid::Nid;
use boring::ssl::SslVerifyMode;
use bytes::Bytes;
use meow_wgstack::{outbound::UDP_WRITE_QUEUE, ChannelDevice};
use quiche::h3::{self, NameValue as _};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr, IpListenEndpoint};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

const SERVER_INNER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const CLIENT_INNER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const ECHO_PORT: u16 = 7;

type ClientCertRejectTestHook = Mutex<Option<(Vec<u8>, Box<dyn FnOnce() + Send>)>>;

static CLIENT_CERT_REJECT_TEST_HOOK: ClientCertRejectTestHook = Mutex::new(None);

fn set_client_cert_reject_test_hook(cert_der: Vec<u8>, hook: Box<dyn FnOnce() + Send>) {
    *CLIENT_CERT_REJECT_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((cert_der, hook));
}

fn run_client_cert_reject_test_hook(cert_der: &[u8]) {
    let hook = {
        let mut guard = CLIENT_CERT_REJECT_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some((expected, _)) if expected == cert_der => guard.take().map(|(_, hook)| hook),
            _ => None,
        }
    };
    if let Some(hook) = hook {
        hook();
    }
}

/// Release a std-channel test gate even if the assertion path panics;
/// otherwise a synchronous blocking hook can strand a runtime worker.
struct SendUnitOnDrop(Option<std::sync::mpsc::Sender<()>>);

impl SendUnitOnDrop {
    fn new(sender: std::sync::mpsc::Sender<()>) -> Self {
        Self(Some(sender))
    }
}

impl Drop for SendUnitOnDrop {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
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

fn server_config(server: &ClientIdentity, client: &ClientIdentity) -> quiche::Config {
    let mut ssl = boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).unwrap();
    ssl.set_certificate(server.certificate()).unwrap();
    ssl.set_private_key(server.key()).unwrap();
    ssl.check_private_key().unwrap();
    let expected_client = client.certificate().to_der().unwrap();
    ssl.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        move |_preverify_ok, ctx| {
            let presented = ctx.current_cert().and_then(|cert| cert.to_der().ok());
            let accepted = ctx.error_depth() == 0
                && presented
                    .as_ref()
                    .is_some_and(|der| *der == expected_client);
            if !accepted {
                if let Some(der) = presented {
                    run_client_cert_reject_test_hook(&der);
                }
            }
            accepted
        },
    );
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
    config.set_max_send_udp_payload_size(1452);
    config
}

#[derive(Default)]
struct Capture {
    connect_stream: Option<u64>,
    request_headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
    rx_datagrams: u64,
    tx_datagrams: u64,
    /// Distinct client source ports seen — every driver spawn binds a
    /// fresh socket, so this counts connection attempts.
    source_ports: std::collections::HashSet<SocketAddr>,
    /// Datagram count per client source port — reset acceptance uses
    /// this to prove the old generation stopped emitting on the wire.
    packets_by_port: std::collections::HashMap<SocketAddr, usize>,
    /// First peer-visible close observed per client source port.
    peer_close: std::collections::HashMap<SocketAddr, (bool, u64)>,
}

/// Negative-path knobs: which protocol contract the mock upholds and
/// which it violates. `default()` is the well-behaved endpoint.
#[derive(Clone)]
struct Behavior {
    /// Server h3 advertises Extended CONNECT.
    extended_connect: bool,
    /// Server QUIC transport enables DATAGRAM.
    transport_dgram: bool,
    /// Value of the response `capsule-protocol` header, if sent.
    capsule_header: Option<&'static str>,
    /// Capsule bytes injected down the CONNECT body right after the
    /// final response — the malformed-capsule negative path.
    post_capsule: Option<Vec<u8>>,
    /// Finish the CONNECT stream after `post_capsule`; combined with an
    /// incomplete TLV this exercises the FIN protocol-error arm.
    fin_after_post_capsule: bool,
    /// Append a duplicate SETTINGS frame to the server control stream,
    /// driving the client's malformed-H3 poll error arm.
    malformed_h3_control: bool,
    /// After the first established inner datagram, send a trailing HEADERS
    /// frame carrying a rejecting capsule-protocol value.
    post_ready_rejecting_headers: bool,
    /// After the CONNECT stream is known, inject one DATAGRAM frame
    /// larger than the client's receive scratch ahead of legal echo
    /// traffic — the BufferTooShort drain regression.
    inject_oversize_dgram: bool,
    /// Override the server transport's max recv UDP payload — the
    /// client's `dgram_max_writable_len` derives from it, so this is
    /// how the mock narrows the path budget for the §6 freeze.
    max_recv_udp_payload: Option<usize>,
    /// Once the CONNECT stream is known, push this many small valid
    /// inner datagrams toward the client independent of any echo —
    /// sustained-RX pressure for the backpressure acceptance.
    flood_datagrams: u32,
    /// CONNECT response status — the typed-failure classification
    /// negative paths.
    connect_status: u16,
    /// Omit `:status` from the final CONNECT response entirely.
    omit_connect_status: bool,
    /// Send a non-numeric `:status` in the final CONNECT response.
    invalid_connect_status: bool,
    /// Literal `:status` bytes for strict grammar cases.
    connect_status_bytes: Option<&'static str>,
    /// Emit the same `:status` header twice in the final response.
    duplicate_connect_status: bool,
    /// Informational response sent before the final CONNECT response.
    informational_status_bytes: Option<&'static str>,
    /// Duplicate the informational `:status` field.
    duplicate_informational_status: bool,
    /// Send an extra HEADERS block immediately after the final response.
    trailing_headers_after_response: bool,
    /// After the established client sends its first inner datagram,
    /// close the QUIC transport with a certificate-alert-shaped code.
    /// This is post-authentication evidence and must not reclassify as
    /// client-certificate refusal.
    cert_alert_after_connect: bool,
}

impl Default for Behavior {
    fn default() -> Self {
        Self {
            extended_connect: true,
            transport_dgram: true,
            capsule_header: Some("?1"),
            post_capsule: None,
            fin_after_post_capsule: false,
            malformed_h3_control: false,
            post_ready_rejecting_headers: false,
            inject_oversize_dgram: false,
            max_recv_udp_payload: None,
            flood_datagrams: 0,
            connect_status: 200,
            omit_connect_status: false,
            invalid_connect_status: false,
            connect_status_bytes: None,
            duplicate_connect_status: false,
            informational_status_bytes: None,
            duplicate_informational_status: false,
            trailing_headers_after_response: false,
            cert_alert_after_connect: false,
        }
    }
}

/// The echo-end mock: terminates QUIC+H3 exactly like the gate-1 mock,
/// then forwards inner IP traffic both ways through a server-side
/// smoltcp stack echoing TCP/UDP on `SERVER_INNER:ECHO_PORT`.
async fn serve_echo(
    socket: UdpSocket,
    server_identity: ClientIdentity,
    client_identity: ClientIdentity,
    capture: Arc<Mutex<Capture>>,
    behavior: Behavior,
) {
    let local = socket.local_addr().unwrap();
    let mut config = server_config(&server_identity, &client_identity);
    if !behavior.transport_dgram {
        config.enable_dgram(false, 0, 0);
    }
    if let Some(size) = behavior.max_recv_udp_payload {
        config.set_max_recv_udp_payload_size(size);
    }
    let mut h3_config = h3::Config::new().unwrap();
    if behavior.extended_connect {
        h3_config.enable_extended_connect(true);
    }
    let mut conn: Option<quiche::Connection> = None;
    let mut h3conn: Option<h3::Connection> = None;
    let mut incoming = vec![0u8; 65535];
    let mut outgoing = vec![0u8; 1500];
    let mut dg_scratch = vec![0u8; 2048];
    let mut body = vec![0u8; 8192];

    // Server-side smoltcp echo end.
    let mut device = ChannelDevice::new(1280);
    let mut iface_config = IfaceConfig::new(HardwareAddress::Ip);
    iface_config.random_seed = rand::random();
    let mut iface = Interface::new(iface_config, &mut device, SmolInstant::now());
    iface.update_ip_addrs(|addrs| {
        addrs.push(IpCidr::new(SERVER_INNER.into(), 32)).unwrap();
    });
    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_echo = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 65536]),
        tcp::SocketBuffer::new(vec![0; 65536]),
    );
    tcp_echo.listen(ECHO_PORT).unwrap();
    let tcp_handle = sockets.add(tcp_echo);
    let mut udp_echo = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 65536]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 65536]),
    );
    udp_echo.bind(IpListenEndpoint::from(ECHO_PORT)).unwrap();
    let udp_handle = sockets.add(udp_echo);

    let mut flood_left = behavior.flood_datagrams;
    let mut post_ready_headers_sent = false;
    let mut capsule_stream = None;
    let mut capsule_offset = 0usize;
    let mut peer_addr = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    while tokio::time::Instant::now() < deadline {
        let timeout = conn
            .as_ref()
            .and_then(quiche::Connection::timeout)
            .unwrap_or(Duration::from_millis(2))
            .min(Duration::from_millis(2));
        tokio::select! {
            result = socket.recv_from(&mut incoming) => {
                let Ok((n, from)) = result else { continue };
                {
                    let mut captured = capture.lock().unwrap();
                    captured.source_ports.insert(from);
                    *captured.packets_by_port.entry(from).or_insert(0) += 1;
                }
                let header = quiche::Header::from_slice(&mut incoming[..n], quiche::MAX_CONN_ID_LEN).ok();
                let replacement_initial = matches!(header.as_ref().map(|h| h.ty), Some(quiche::Type::Initial))
                    && peer_addr != Some(from);
                if conn.is_none() || replacement_initial {
                    let Some(header) = header else { continue };
                    if header.ty != quiche::Type::Initial {
                        continue;
                    }
                    conn = Some(
                        quiche::accept(&header.dcid, None, local, from, &mut config).unwrap(),
                    );
                    peer_addr = Some(from);
                    h3conn = None;
                    capsule_stream = None;
                    capsule_offset = 0;
                }
                let peer = conn.as_mut().unwrap();
                let info = quiche::RecvInfo { from, to: local };
                let _ = peer.recv(&mut incoming[..n], info);
                if let Some(error) = peer.peer_error() {
                    capture
                        .lock()
                        .unwrap()
                        .peer_close
                        .entry(from)
                        .or_insert((error.is_app, error.error_code));
                }
                if peer.is_established() && h3conn.is_none() {
                    h3conn = Some(h3::Connection::with_transport(peer, &h3_config).unwrap());
                    if behavior.malformed_h3_control {
                        // The server's first unidirectional stream (3) is
                        // its H3 control stream. A second SETTINGS frame is
                        // a connection-level H3 protocol error regardless
                        // of the payload that follows it.
                        peer.stream_send(3, &[0x04, 0x00], false)
                            .expect("server control stream accepts poison");
                    }
                }
            }
            () = tokio::time::sleep(timeout) => {
                if let Some(peer) = conn.as_mut() {
                    peer.on_timeout();
                }
            }
        }
        let Some(peer) = conn.as_mut() else { continue };

        // H3 events: capture the CONNECT, answer 200, absorb the body.
        if let Some(h3c) = h3conn.as_mut() {
            loop {
                match h3c.poll(peer) {
                    Ok((stream, h3::Event::Headers { list, .. })) => {
                        {
                            let mut c = capture.lock().unwrap();
                            c.connect_stream = Some(stream);
                            c.request_headers = list
                                .iter()
                                .map(|h| (h.name().to_vec(), h.value().to_vec()))
                                .collect();
                        }
                        let status_text = behavior.connect_status.to_string();
                        let mut response = Vec::new();
                        if !behavior.omit_connect_status {
                            let value = if let Some(value) = behavior.connect_status_bytes {
                                value.as_bytes()
                            } else if behavior.invalid_connect_status {
                                b"not-a-status".as_slice()
                            } else {
                                status_text.as_bytes()
                            };
                            response.push(h3::Header::new(b":status", value));
                            if behavior.duplicate_connect_status {
                                response.push(h3::Header::new(b":status", value));
                            }
                        }
                        if let Some(value) = behavior.capsule_header {
                            response.push(h3::Header::new(b"capsule-protocol", value.as_bytes()));
                        }
                        if let Some(info) = behavior.informational_status_bytes {
                            let mut informational =
                                vec![h3::Header::new(b":status", info.as_bytes())];
                            if behavior.duplicate_informational_status {
                                informational.push(h3::Header::new(b":status", info.as_bytes()));
                            }
                            h3c.send_response(peer, stream, &informational, false)
                                .unwrap();
                            h3c.send_additional_headers(peer, stream, &response, false, false)
                                .unwrap();
                        } else {
                            h3c.send_response(peer, stream, &response, false).unwrap();
                        }
                        if behavior.trailing_headers_after_response {
                            let trailing = vec![h3::Header::new(b"x-trailing", b"yes")];
                            let _ =
                                h3c.send_additional_headers(peer, stream, &trailing, true, false);
                        }
                        if behavior.post_capsule.is_some() {
                            capsule_stream = Some(stream);
                            capsule_offset = 0;
                        }
                    }
                    Ok((stream, h3::Event::Data)) => {
                        while let Ok(read) = h3c.recv_body(peer, stream, &mut body) {
                            capture
                                .lock()
                                .unwrap()
                                .body
                                .extend_from_slice(&body[..read]);
                            if read == 0 {
                                break;
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }

        // Continue large capsule injection across stream-flow-control
        // turns. The client side is what this harness pressures; the
        // server must not itself stop after the first partial write.
        if let (Some(h3c), Some(stream)) = (h3conn.as_mut(), capsule_stream) {
            if let Some(capsule) = &behavior.post_capsule {
                while capsule_offset < capsule.len() {
                    match h3c.send_body(
                        peer,
                        stream,
                        &capsule[capsule_offset..],
                        behavior.fin_after_post_capsule,
                    ) {
                        Ok(0) | Err(_) => break,
                        Ok(w) => capsule_offset += w,
                    }
                }
                if capsule_offset == capsule.len() {
                    capsule_stream = None;
                }
            }
        }

        // Inner ingress: DATAGRAM frames → server smoltcp.
        let connect_stream = capture.lock().unwrap().connect_stream;
        if let Some(expect_stream) = connect_stream {
            while let Ok(n) = peer.dgram_recv(&mut dg_scratch) {
                let Ok((stream, packet)) = decode_ip_datagram(&dg_scratch[..n]) else {
                    continue;
                };
                if stream != expect_stream || packet.is_empty() {
                    continue;
                }
                capture.lock().unwrap().rx_datagrams += 1;
                if behavior.post_ready_rejecting_headers && !post_ready_headers_sent {
                    post_ready_headers_sent = true;
                    if let Some(h3c) = h3conn.as_mut() {
                        let headers = vec![
                            h3::Header::new(b":status", b"200"),
                            h3::Header::new(b"capsule-protocol", b"?0"),
                        ];
                        let _ =
                            h3c.send_additional_headers(peer, expect_stream, &headers, true, false);
                    }
                }
                if behavior.cert_alert_after_connect {
                    let _ = peer.close(false, 0x100 + 42, b"");
                }
                device.push_rx(Bytes::copy_from_slice(packet));
            }
        }

        // Poll the echo stack.
        iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        // TCP echo service.
        let tcp_socket = sockets.get_mut::<tcp::Socket>(tcp_handle);
        if tcp_socket.can_recv() {
            let mut buf = [0u8; 2048];
            if let Ok(n) = tcp_socket.recv_slice(&mut buf) {
                if n > 0 && tcp_socket.can_send() {
                    let _ = tcp_socket.send_slice(&buf[..n]);
                }
            }
        }
        // UDP echo service.
        let udp_socket = sockets.get_mut::<udp::Socket>(udp_handle);
        while udp_socket.can_recv() {
            let mut buf = [0u8; 2048];
            match udp_socket.recv_slice(&mut buf) {
                Ok((n, meta)) => {
                    let _ = udp_socket.send_slice(&buf[..n], meta);
                }
                Err(_) => break,
            }
        }

        // Sustained-RX pressure: valid inner v4 UDP datagrams aimed at
        // the client's inner address, independent of echo traffic.
        if let Some(expect_stream) = connect_stream {
            while flood_left > 0 {
                // v4 header + minimal UDP header + payload, dst client.
                let mut pkt = vec![0u8; 20 + 8 + 4];
                pkt[0] = 0x45;
                let total = pkt.len() as u16;
                pkt[2..4].copy_from_slice(&total.to_be_bytes());
                pkt[8] = 64;
                pkt[9] = 17;
                pkt[12..16].copy_from_slice(&SERVER_INNER.octets());
                pkt[16..20].copy_from_slice(&CLIENT_INNER.octets());
                pkt[20..22].copy_from_slice(&7u16.to_be_bytes());
                pkt[22..24].copy_from_slice(&7u16.to_be_bytes());
                pkt[24..26].copy_from_slice(&12u16.to_be_bytes());
                if pkt.len() + 16 > dg_scratch.len() {
                    dg_scratch.resize(pkt.len() + 16, 0);
                }
                let Ok(frame) = encode_ip_datagram_into(expect_stream, &pkt, &mut dg_scratch)
                else {
                    break;
                };
                if peer.dgram_send(&dg_scratch[..frame]).is_err() {
                    break;
                }
                flood_left -= 1;
            }
        }

        // Inner egress: echo responses → DATAGRAM frames.
        if let Some(expect_stream) = connect_stream {
            if behavior.inject_oversize_dgram && capture.lock().unwrap().tx_datagrams == 0 {
                // One frame far beyond the client's inner_mtu + 16
                // receive scratch: quiche pops it reporting
                // BufferTooShort, and the drain must continue to the
                // legal echo frames queued behind it in the same round.
                let oversize = vec![0u8; 2048];
                if oversize.len() + 16 > dg_scratch.len() {
                    dg_scratch.resize(oversize.len() + 16, 0);
                }
                if let Ok(frame) =
                    encode_ip_datagram_into(expect_stream, &oversize, &mut dg_scratch)
                {
                    let _ = peer.dgram_send(&dg_scratch[..frame]);
                }
                // Fire exactly once.
                capture.lock().unwrap().tx_datagrams += 1;
            }
            while let Some(pkt) = device.tx_queue.pop_front() {
                if pkt.len() + 16 > dg_scratch.len() {
                    dg_scratch.resize(pkt.len() + 16, 0);
                }
                let Ok(frame) = encode_ip_datagram_into(expect_stream, &pkt, &mut dg_scratch)
                else {
                    continue;
                };
                if peer.dgram_send(&dg_scratch[..frame]).is_ok() {
                    capture.lock().unwrap().tx_datagrams += 1;
                }
            }
        }

        // Flush QUIC.
        while let Ok((written, info)) = peer.send(&mut outgoing) {
            let _ = socket.send_to(&outgoing[..written], info.to).await;
        }
    }
}

struct Fixture {
    endpoint: SocketAddr,
    capture: Arc<Mutex<Capture>>,
    server: tokio::task::JoinHandle<()>,
    pin: ServerPin,
    client_identity: ClientIdentity,
}

async fn start_fixture() -> Fixture {
    start_fixture_with(Behavior::default()).await
}

async fn start_fixture_with(behavior: Behavior) -> Fixture {
    start_fixture_at(behavior, Ipv4Addr::LOCALHOST, 0).await
}

async fn start_fixture_at(behavior: Behavior, ip: Ipv4Addr, port: u16) -> Fixture {
    start_fixture_on(behavior, SocketAddr::new(IpAddr::V4(ip), port)).await
}

async fn start_fixture_on(behavior: Behavior, bind: SocketAddr) -> Fixture {
    let server_identity = identity();
    let client_identity = identity();
    let pin = pin_of(&server_identity);
    let socket = UdpSocket::bind(bind).await.unwrap();
    let endpoint = socket.local_addr().unwrap();
    let capture = Arc::new(Mutex::new(Capture::default()));
    let server = tokio::spawn(serve_echo(
        socket,
        server_identity,
        client_identity.clone(),
        Arc::clone(&capture),
        behavior,
    ));
    Fixture {
        endpoint,
        capture,
        server,
        pin,
        client_identity,
    }
}

impl Fixture {
    fn pin(&self) -> ServerPin {
        self.pin.clone()
    }
}

async fn spawn_test_driver_verdict(
    fixture: &Fixture,
) -> (mpsc::Sender<MasqueMsg>, super::driver::ExitVerdict) {
    spawn_driver_verdict_families(fixture, Some(CLIENT_INNER), None).await
}

async fn spawn_driver_verdict_families(
    fixture: &Fixture,
    src_v4: Option<Ipv4Addr>,
    src_v6: Option<std::net::Ipv6Addr>,
) -> (mpsc::Sender<MasqueMsg>, super::driver::ExitVerdict) {
    spawn_driver_full(fixture, src_v4, src_v6, 1280).await
}

/// PMTUD keeps the quiche path budget optimistic on loopback, so the
/// freeze's narrow-path cases drive the other side of the `min()` —
/// the configured MTU — which is the exact same arithmetic end to end.
async fn spawn_driver_full(
    fixture: &Fixture,
    src_v4: Option<Ipv4Addr>,
    src_v6: Option<std::net::Ipv6Addr>,
    inner_mtu: usize,
) -> (mpsc::Sender<MasqueMsg>, super::driver::ExitVerdict) {
    let socket = raw_socket_for(fixture.endpoint).await.unwrap();
    let (tx, _handle, verdict) = spawn_driver(DriverInput {
        name: "loopback-test".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket,
        peer: fixture.endpoint,
        src_v4,
        src_v6,
        inner_mtu,
        handshake_deadline: StdInstant::now() + Duration::from_secs(8),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");
    (tx, verdict)
}

async fn spawn_test_driver(fixture: &Fixture) -> mpsc::Sender<MasqueMsg> {
    let socket = raw_socket_for(fixture.endpoint).await.unwrap();
    let (tx, _handle, _verdict) = spawn_driver(DriverInput {
        name: "loopback-test".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket,
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() + Duration::from_secs(8),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");
    tx
}

/// The establishment deadline is a wire-emission ceiling, not merely an
/// adapter adjudication rule: a driver constructed at/past it must not put
/// even the first Initial on the wire.
#[tokio::test]
async fn expired_establishment_deadline_suppresses_the_first_flight() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = sink.local_addr().unwrap();
    let server_identity = identity();
    let client_identity = identity();
    let socket = raw_socket_for(endpoint).await.unwrap();
    let (_tx, task, verdict) = spawn_driver(DriverInput {
        name: "deadline-test".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: client_identity,
        pin: pin_of(&server_identity),
        socket,
        peer: endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() - Duration::from_millis(1),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");

    let mut packet = [0u8; 2048];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), sink.recv(&mut packet))
            .await
            .is_err(),
        "an expired establishment deadline still emitted a first flight"
    );
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the expired candidate exits")
        .expect("driver task joins");
    assert_eq!(verdict.class(), ExitClass::Network);
}

async fn test_udp_snapshot(tx: &mpsc::Sender<MasqueMsg>, port: u16) -> TestUdpSnapshot {
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::TestUdpSnapshot { port, reply })
        .await
        .expect("snapshot mailbox open");
    tokio::time::timeout(Duration::from_secs(5), answer)
        .await
        .expect("snapshot reply within deadline")
        .expect("snapshot reply channel")
}

async fn dial_tcp(
    tx: &mpsc::Sender<MasqueMsg>,
    remote: SocketAddr,
) -> Box<dyn meow_common::ProxyConn> {
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::DialTcp {
        remote,
        display: remote.to_string(),
        reply,
    })
    .await
    .expect("mailbox open");
    tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("dial reply within deadline")
        .expect("reply channel")
        .expect("dial succeeds")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn driver_establishes_session_and_echoes_tcp() {
    let fixture = start_fixture().await;
    let tx = spawn_test_driver(&fixture).await;

    // The dial is issued before the session is Ready on purpose: the
    // pre-Ready parking path is part of the contract under test.
    let remote = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    let mut conn = dial_tcp(&tx, remote).await;

    conn.write_all(b"meow-masque-echo")
        .await
        .expect("echo write");
    let mut buf = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(8), conn.read_exact(&mut buf))
        .await
        .expect("echo read within deadline")
        .expect("echo read");
    assert_eq!(&buf, b"meow-masque-echo");

    // Session artifacts on the wire side — scoped so the guard never
    // crosses the shutdown await below.
    {
        let captured = fixture.capture.lock().unwrap();
        assert!(
            captured.connect_stream.is_some(),
            "CONNECT reached the mock"
        );
        assert!(
            captured.rx_datagrams > 0,
            "mock saw inner DATAGRAM frames from the client"
        );
        assert!(
            captured.tx_datagrams > 0,
            "mock sent inner DATAGRAM frames toward the client"
        );
        // The exact CONNECT header contract the real endpoint demands.
        let headers: Vec<(&[u8], &[u8])> = captured
            .request_headers
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .collect();
        assert_eq!(
            headers,
            [
                (b":method".as_slice(), b"CONNECT".as_slice()),
                (b":scheme".as_slice(), b"https".as_slice()),
                (b":authority".as_slice(), b"cloudflareaccess.com".as_slice()),
                (b":path".as_slice(), b"/".as_slice()),
                (b":protocol".as_slice(), b"cf-connect-ip".as_slice()),
                (b"capsule-protocol".as_slice(), b"?1".as_slice()),
            ]
        );
    }

    tx.send(MasqueMsg::Shutdown).await.ok();
    fixture.server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn driver_echoes_udp() {
    let fixture = start_fixture().await;
    let tx = spawn_test_driver(&fixture).await;

    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply within deadline")
        .expect("reply channel")
        .expect("udp bind succeeds");

    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    conn.write_packet(b"meow-masque-udp", &target)
        .await
        .expect("udp write");
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut buf))
        .await
        .expect("udp read within deadline")
        .expect("udp read");
    assert_eq!(&buf[..n], b"meow-masque-udp");
    assert_eq!(from, target);

    tx.send(MasqueMsg::Shutdown).await.ok();
    fixture.server.abort();
}

/// P1-7: a close issued with the conn→actor write queue full must reach
/// the actor through the close bit, not through a queue slot. The real
/// driver run loop reaps the socket, frees the port and drops the read
/// side, so an already-parked `read_packet` terminates.
#[tokio::test(flavor = "current_thread")]
async fn driver_close_with_full_udp_write_queue_reaps_and_unblocks_reader() {
    use futures::FutureExt as _;

    let fixture = start_fixture().await;
    let tx = spawn_test_driver(&fixture).await;
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply within deadline")
        .expect("reply channel")
        .expect("udp bind succeeds");
    let conn = Arc::new(conn);
    let local = conn.local_addr().expect("local addr");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);

    let reader_conn = Arc::clone(&conn);
    let reader = tokio::spawn(async move {
        let mut buf = [0u8; 32];
        reader_conn.read_packet(&mut buf).await
    });
    tokio::task::yield_now().await;
    assert!(!reader.is_finished(), "reader must be parked before close");

    // current_thread plus immediately-ready mpsc sends: no yield means
    // the actor cannot drain between items. The 129th write must park.
    for _ in 0..UDP_WRITE_QUEUE {
        conn.write_packet(b"x", &target)
            .await
            .expect("fill write queue");
    }
    assert!(
        conn.write_packet(b"x", &target).now_or_never().is_none(),
        "the write queue must be full before close"
    );

    conn.close().expect("close");
    let read_result = tokio::time::timeout(Duration::from_secs(5), reader)
        .await
        .expect("parked read must unblock")
        .expect("reader task joins");
    let err = read_result.expect_err("closed UDP conn must not produce a packet");
    assert!(
        err.to_string().contains("session closed"),
        "read termination must be the closed-session error: {err}"
    );

    // The read half only terminates when the actor drops UdpState. Query
    // after that point: socket entry and ephemeral port are both gone even
    // though the conn object itself is still alive here.
    let snapshot = test_udp_snapshot(&tx, local.port()).await;
    assert_eq!(snapshot.sockets, 0, "actor reaped the UDP socket");
    assert!(!snapshot.port_in_use, "actor returned the ephemeral port");
    assert_eq!(snapshot.write_queue_len, None);
    assert_eq!(snapshot.close_bit, None);

    tx.send(MasqueMsg::Shutdown).await.ok();
    fixture.server.abort();
}

/// The server fixture requires the exact fixture client certificate. An
/// independently generated client proves key possession but is not trusted;
/// the TLS refusal must classify Auth even with a tiny candidate deadline,
/// never be rewritten as network timeout, and must not attract a second
/// connection attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_client_certificate_classifies_auth_before_deadline() {
    let fixture = start_fixture().await;
    let socket = raw_socket_for(fixture.endpoint).await.unwrap();
    let (_tx, handle, verdict) = spawn_driver(DriverInput {
        name: "mtls-reject-test".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: identity(),
        pin: fixture.pin(),
        socket,
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() + Duration::from_millis(20),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");

    tokio::time::timeout(Duration::from_secs(4), handle)
        .await
        .expect("certificate refusal exits promptly")
        .expect("driver task joins");
    assert_eq!(
        verdict.class(),
        ExitClass::Auth,
        "untrusted client certificate is explicit auth refusal, got {:?}",
        verdict.class()
    );
    assert_eq!(
        fixture.capture.lock().unwrap().source_ports.len(),
        1,
        "certificate refusal must not produce repeated connection attempts"
    );
    fixture.server.abort();
}

/// Cancellation is released only while the client is paused at the exact
/// ingress boundary that has already parsed and published the certificate
/// refusal. That ordering — not worker scheduling — is what the Auth
/// assertion covers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_refusal_already_received_outranks_cancellation() {
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(0u64);
    let fixture = start_fixture().await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    set_cert_refusal_ingress_test_hook(
        fixture.endpoint,
        Box::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        }),
    );
    let socket = raw_socket_for(fixture.endpoint).await.unwrap();
    let (_tx, handle, verdict) = spawn_driver_with_cancel(
        DriverInput {
            name: "mtls-reject-cancel-test".into(),
            sni: "consumer-masque.cloudflareclient.com".into(),
            identity: identity(),
            pin: fixture.pin(),
            socket,
            peer: fixture.endpoint,
            src_v4: Some(CLIENT_INNER),
            src_v6: None,
            inner_mtu: 1280,
            handshake_deadline: StdInstant::now() + Duration::from_secs(2),
            tcp_socket_buf: 64 * 1024,
            congestion_control: None,
        },
        None,
        Some(cancel_rx),
    )
    .expect("driver construction");

    tokio::time::timeout(Duration::from_secs(4), entered_rx)
        .await
        .expect("certificate refusal ingress hook did not fire")
        .expect("certificate refusal hook channel closed");
    let evidence = verdict
        .terminal_evidence()
        .expect("ingress publishes certificate refusal before the controlled pause");
    assert_eq!(evidence.class, ExitClass::Auth);
    cancel_tx.send_modify(|generation| *generation += 1);
    release_tx
        .send(())
        .expect("certificate refusal hook is still paused");

    tokio::time::timeout(Duration::from_secs(4), handle)
        .await
        .expect("certificate refusal exits promptly")
        .expect("driver task joins");
    assert_eq!(
        verdict.class(),
        ExitClass::Auth,
        "certificate evidence received before cancellation must remain Auth, got {:?}",
        verdict.class()
    );
    fixture.server.abort();
}

/// The opposite ordering remains cancellation-shaped. The server callback
/// is held before it can emit the refusal while the client is woken through
/// its mailbox; once the client exits Shutdown, releasing the server proves
/// the certificate bytes were not yet input evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_before_certificate_evidence_classifies_shutdown() {
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(0u64);
    let fixture = start_fixture().await;
    let client_identity = identity();
    let client_cert = client_identity.certificate().to_der().unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let cancel_in_callback = cancel_tx.clone();
    set_client_cert_reject_test_hook(
        client_cert,
        Box::new(move || {
            cancel_in_callback.send_modify(|generation| *generation += 1);
            let _ = entered_tx.send(());
            if release_rx.recv_timeout(Duration::from_secs(10)).is_err() {
                eprintln!("cancellation-ordering test did not release the certificate callback");
            }
        }),
    );
    let release_gate = SendUnitOnDrop::new(release_tx);
    let socket = raw_socket_for(fixture.endpoint).await.unwrap();
    let (tx, handle, verdict) = spawn_driver_with_cancel(
        DriverInput {
            name: "mtls-cancel-first-test".into(),
            sni: "consumer-masque.cloudflareclient.com".into(),
            identity: client_identity,
            pin: fixture.pin(),
            socket,
            peer: fixture.endpoint,
            src_v4: Some(CLIENT_INNER),
            src_v6: None,
            inner_mtu: 1280,
            handshake_deadline: StdInstant::now() + Duration::from_secs(2),
            tcp_socket_buf: 64 * 1024,
            congestion_control: None,
        },
        None,
        Some(cancel_rx),
    )
    .expect("driver construction");

    tokio::time::timeout(Duration::from_secs(4), entered_rx)
        .await
        .expect("server certificate-rejection hook did not fire")
        .expect("server certificate-rejection hook channel closed");
    // Cancellation is already published. A first best-effort mailbox wake
    // makes driver closure prompt instead of depending only on timer
    // scheduling; it may itself lose the race with an already-closed
    // receiver. Once closure is observed, a second wake deterministically
    // exercises the closed-mailbox tolerance. The ordering proof is the
    // bounded join below while the server callback remains blocked.
    let (wake_tx, _wake_rx) = oneshot::channel();
    let _ = tx
        .send(MasqueMsg::TestUdpSnapshot {
            port: 0,
            reply: wake_tx,
        })
        .await;
    tokio::time::timeout(Duration::from_secs(4), tx.closed())
        .await
        .expect("cancellation closes the driver mailbox before refusal input");
    let (snapshot_tx, _snapshot_rx) = oneshot::channel();
    let _ = tx
        .send(MasqueMsg::TestUdpSnapshot {
            port: 0,
            reply: snapshot_tx,
        })
        .await;
    tokio::time::timeout(Duration::from_secs(4), handle)
        .await
        .expect("cancellation observed before refusal input exits promptly")
        .expect("driver task joins");
    assert_eq!(verdict.class(), ExitClass::Shutdown);
    drop(release_gate);
    fixture.server.abort();
}

#[cfg(unix)]
struct StoppedWriteSocket {
    stop: meow_transport::datagram::SocketIoStop,
}

#[cfg(unix)]
impl meow_transport::datagram::SocketIo for StoppedWriteSocket {
    fn poll_send(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn poll_recv(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }

    fn write_stop(&self) -> Option<meow_transport::datagram::SocketIoStop> {
        Some(self.stop.clone())
    }

    fn terminal_send_error(&self) -> Option<std::io::Error> {
        Some(std::io::Error::from_raw_os_error(libc::EPERM))
    }
}

/// A chained front association can die outside every QUIC wakeup the
/// driver already owns. Its explicit write-pump completion edge is a
/// terminal session input even when no datagram ever becomes sendable.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn front_write_pump_completion_terminates_driver() {
    let fixture = start_fixture().await;
    let stop = meow_transport::datagram::SocketIoStop::new();
    stop.mark();
    let socket = Box::new(StoppedWriteSocket { stop });
    let (_tx, handle, verdict) = spawn_driver(DriverInput {
        name: "write-stop-test".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket: super::driver::MasqueSocket::Io { io: socket },
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() + Duration::from_millis(300),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");

    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("a stopped write pump must wake the driver")
        .expect("driver task joins");
    assert_eq!(verdict.class(), ExitClass::Network);
    assert_eq!(
        verdict.io_error_detail().and_then(|e| e.raw_os_error()),
        Some(libc::EPERM),
        "the write-side terminal errno must outrank timeout evidence"
    );
    fixture.server.abort();
}

#[cfg(unix)]
struct StoppedWriteReadErrorSocket {
    stop: meow_transport::datagram::SocketIoStop,
}

#[cfg(unix)]
impl meow_transport::datagram::SocketIo for StoppedWriteReadErrorSocket {
    fn poll_send(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn poll_recv(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "synthetic read-side close",
        )))
    }

    fn write_stop(&self) -> Option<meow_transport::datagram::SocketIoStop> {
        Some(self.stop.clone())
    }

    fn terminal_send_error(&self) -> Option<std::io::Error> {
        Some(std::io::Error::from_raw_os_error(libc::EPERM))
    }
}

/// When the write pump's fatal close and the read side's synthetic
/// BrokenPipe are both already visible, the biased driver loop may consume
/// the read error first. Teardown still re-checks the write endpoint, so
/// the errno that killed the writer remains the terminal detail.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_read_close_does_not_mask_write_terminal_error() {
    let fixture = start_fixture().await;
    let stop = meow_transport::datagram::SocketIoStop::new();
    stop.mark();
    let socket = Box::new(StoppedWriteReadErrorSocket { stop });
    let (_tx, handle, verdict) = spawn_driver(DriverInput {
        name: "write-read-race-test".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket: super::driver::MasqueSocket::Io { io: socket },
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() + Duration::from_millis(300),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");

    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("the read-side close must end the driver")
        .expect("driver task joins");
    assert_eq!(verdict.class(), ExitClass::Network);
    assert_eq!(
        verdict.io_error_detail().and_then(|e| e.raw_os_error()),
        Some(libc::EPERM),
        "the original write errno must outrank the synthetic read-side close"
    );
    fixture.server.abort();
}

/// A definite endpoint outcome is published before asynchronous wire
/// teardown. The write-stop barrier may still be unfinished, but session
/// reuse/adjudication must not wait behind it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_class_is_published_before_write_teardown_completes() {
    let fixture = start_fixture().await;
    let stop = meow_transport::datagram::SocketIoStop::new();
    let socket = Box::new(StoppedWriteReadErrorSocket { stop: stop.clone() });
    let (_tx, handle, verdict) = spawn_driver(DriverInput {
        name: "early-terminal-publication".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket: super::driver::MasqueSocket::Io { io: socket },
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() + Duration::from_millis(300),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");

    tokio::time::timeout(Duration::from_secs(1), async {
        while verdict.class() == ExitClass::Running {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the known terminal class must not wait for write-pump teardown");
    assert_eq!(verdict.class(), ExitClass::Network);
    assert!(verdict.terminal_at().is_some());
    assert!(!verdict.is_stopped());
    assert!(!handle.is_finished());

    stop.mark();
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("marking write-stop releases teardown")
        .expect("driver task joins");
    assert!(verdict.is_stopped());
    fixture.server.abort();
}

/// The accepted path uses the same real verifier rather than a bypass:
/// the fixture client certificate is pinned by the server callback and
/// the session reaches the normal echo path. This is covered end-to-end
/// by `driver_echoes_udp` after the fixture upgrade.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_pin_classifies_pin_mismatch() {
    let fixture = start_fixture().await;
    // The client pins a DIFFERENT identity's SPKI — the deterministic
    // rejection must classify PinMismatch, never network.
    let wrong = pin_of(&identity());
    let socket = raw_socket_for(fixture.endpoint).await.unwrap();
    let (_tx, handle, verdict) = spawn_driver(DriverInput {
        name: "pin-test".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: identity(),
        pin: wrong,
        socket,
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() + Duration::from_secs(4),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");

    tokio::time::timeout(Duration::from_secs(6), handle)
        .await
        .expect("driver exits within deadline")
        .expect("driver task joins");
    assert_eq!(
        verdict.class(),
        ExitClass::PinMismatch,
        "wrong pin must classify PinMismatch, got {:?}",
        verdict.class()
    );
    fixture.server.abort();
}

/// A certificate-alert-shaped transport close after the session is
/// already carrying inner datagrams is not evidence about the client
/// certificate handshake. It must remain network-class transport failure;
/// only the pre-Ready authentication window may use that alert family as
/// Auth evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_ready_certificate_shaped_close_is_not_auth() {
    let fixture = start_fixture_with(Behavior {
        cert_alert_after_connect: true,
        ..Behavior::default()
    })
    .await;
    let socket = raw_socket_for(fixture.endpoint).await.unwrap();
    let (tx, handle, verdict) = spawn_driver(DriverInput {
        name: "post-ready-cert-close".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket,
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() + Duration::from_secs(8),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(8), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");
    conn.write_packet(b"x", &SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT))
        .await
        .expect("inner datagram triggers the post-Ready close");
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("driver exits after the transport close")
        .expect("driver task joins");
    assert_eq!(
        verdict.class(),
        ExitClass::Network,
        "post-Ready certificate-shaped close must not rewrite transport failure as auth"
    );
    fixture.server.abort();
}

/// End-to-end chained-path shrink memory. The front conn is deliberately
/// async-only, so the production `PacketConnSocket` bridge — not a
/// poll-capable shortcut — carries the EMSGSIZE back into the QUIC driver.
/// After A's path collapses, the same provider instance and literal endpoint
/// must redial with the inherited inner-MTU clamp: small echo traffic
/// recovers while a payload between the inherited ceiling and the originally
/// configured ceiling is rejected before another wire probe.
#[cfg(any(unix, windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chained_async_front_reuses_shrink_hint_on_the_same_path() {
    use crate::test_socket_errno as test_errno;
    use meow_common::{
        DelayHistory, MeowError, Metadata, Network, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
        ProxyPacketConn,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ScriptedFrontConn {
        socket: UdpSocket,
        remote: SocketAddr,
        reject: Arc<AtomicBool>,
    }
    #[async_trait::async_trait]
    impl ProxyPacketConn for ScriptedFrontConn {
        async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            let n = self.socket.recv(buf).await?;
            Ok((n, self.remote))
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> meow_common::Result<usize> {
            if self.reject.load(Ordering::Relaxed) && buf.len() > 800 && buf.len() != 1200 {
                return Err(std::io::Error::from_raw_os_error(test_errno::SOCKET_EMSGSIZE).into());
            }
            Ok(self.socket.send(buf).await?)
        }
        fn tracked_write_capability(&self) -> bool {
            true
        }
        async fn write_packet_tracked(
            &self,
            buf: &[u8],
            addr: &SocketAddr,
            writes: &mut Option<meow_common::WritePermitBatch>,
        ) -> meow_common::Result<usize> {
            let writes = writes.take().unwrap_or_default();
            let result = self.write_packet(buf, addr).await;
            drop(writes);
            result
        }
        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            Ok(self.socket.local_addr()?)
        }
        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
        fn local_udp_destination(&self, _requested: SocketAddr) -> Option<SocketAddr> {
            Some(self.remote)
        }
    }

    struct ScriptedLeaf {
        health: ProxyHealth,
        remote: SocketAddr,
        reject: Arc<AtomicBool>,
    }
    #[async_trait::async_trait]
    impl ProxyAdapter for ScriptedLeaf {
        fn name(&self) -> &str {
            "A"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Trojan
        }
        fn addr(&self) -> &str {
            "front.invalid:443"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("udp-only scripted front".into()))
        }
        async fn dial_udp(
            &self,
            metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
            if !metadata.host.is_empty() {
                return Err(MeowError::NotSupported(
                    "front cannot carry domain UDP targets".into(),
                ));
            }
            let socket =
                UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
            socket.connect(self.remote).await?;
            Ok(Box::new(ScriptedFrontConn {
                socket,
                remote: self.remote,
                reject: Arc::clone(&self.reject),
            }))
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }
    impl Proxy for ScriptedLeaf {
        fn alive(&self) -> bool {
            self.health.alive()
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            self.health.alive()
        }
        fn last_delay(&self) -> u16 {
            1
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            1
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    struct LoopbackResolver;
    #[async_trait::async_trait]
    impl meow_common::HostResolver for LoopbackResolver {
        async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
        async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        }
    }

    let fixture = start_fixture().await;
    let reject = Arc::new(AtomicBool::new(false));
    let leaf: Arc<dyn Proxy> = Arc::new(ScriptedLeaf {
        health: ProxyHealth::new(),
        remote: fixture.endpoint,
        reject: Arc::clone(&reject),
    });
    let group: Arc<dyn Proxy> = Arc::new(crate::SelectorGroup::new("front", vec![leaf]));
    let registry = crate::dialer::ProxyRegistry::default();
    registry.publish(Arc::new(std::collections::HashMap::from([(
        smol_str::SmolStr::from("front"),
        group,
    )])));
    let dialer: Arc<dyn crate::dialer::TcpDialer> = Arc::new(crate::dialer::NamedProxyDialer::new(
        crate::dialer::DialerTarget::new("front", &registry),
    ));
    let mut config = fixture_config(&fixture, "chained-shrink");
    config.server = "endpoint.example".into();
    let adapter = super::adapter::MasqueAdapter::new(config)
        .with_resolver(Arc::new(LoopbackResolver))
        .with_dialer(dialer);
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    let meta = Metadata {
        network: Network::Udp,
        dst_ip: Some(target.ip()),
        dst_port: target.port(),
        ..Default::default()
    };

    let conn = adapter
        .dial_udp(&meta)
        .await
        .expect("first chained session");
    conn.write_packet(b"pre", &target).await.expect("pre write");
    let mut buf = [0u8; 64];
    tokio::time::timeout(Duration::from_secs(4), conn.read_packet(&mut buf))
        .await
        .expect("pre echo timeout")
        .expect("pre echo");

    reject.store(true, Ordering::Relaxed);
    conn.write_packet(&vec![7u8; 900], &target)
        .await
        .expect("the application write is admitted before asynchronous EMSGSIZE feedback");
    let close_read = tokio::time::timeout(Duration::from_secs(4), conn.read_packet(&mut buf))
        .await
        .expect("asynchronous EMSGSIZE feedback must close the live UDP association")
        .expect_err("the rejected path cannot echo the admitted datagram");
    assert!(
        close_read.is_errno_backed() || close_read.to_string().contains("closed"),
        "the close must surface as transport failure, got {close_read:?}"
    );
    drop(conn);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !adapter.live_session_task_finished() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the driver task must exit after its UDP associations observe the close");
    let conn = adapter
        .dial_udp(&meta)
        .await
        .expect("the same front instance and endpoint must establish with inherited shrink memory");
    conn.write_packet(&vec![3u8; 500], &target)
        .await
        .expect("traffic below the inherited clamp is admitted");
    tokio::time::timeout(Duration::from_secs(4), conn.read_packet(&mut buf))
        .await
        .expect("clamped echo timeout")
        .expect("traffic recovers through the clamped session");
    let oversized = conn.write_packet(&vec![9u8; 1100], &target).await;
    assert!(
        oversized.is_err(),
        "a payload between the inherited ceiling and the configured 1280 MTU must be rejected locally"
    );
    fixture.server.abort();
}

// ── adapter-level behavior (spec §4) ────────────────────────────────

use super::adapter::MasqueAdapter;
use super::config::MasqueConfig;
use meow_common::{Metadata, Network, ProxyAdapter as _};

fn test_config(name: &str, pin: ServerPin, server_port: u16) -> MasqueConfig {
    MasqueConfig {
        name: name.into(),
        server: "127.0.0.1".into(),
        port: server_port,
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: identity(),
        pin,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        mtu: 1280,
        udp: true,
        handshake_timeout: Duration::from_secs(4),
        congestion_control: None,
    }
}

fn fixture_config(fixture: &Fixture, name: &str) -> MasqueConfig {
    let mut config = test_config(name, fixture.pin(), fixture.endpoint.port());
    config.identity = fixture.client_identity.clone();
    config
}

fn tcp_metadata(addr: SocketAddr) -> Metadata {
    Metadata {
        network: Network::Tcp,
        host: addr.ip().to_string().into(),
        dst_port: addr.port(),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_pin_failure_caches_terminal_until_reset() {
    let fixture = start_fixture().await;
    let port = fixture.endpoint.port();
    let wrong = pin_of(&identity());
    let mut pin_config = test_config("pin-cache", wrong, port);
    pin_config.identity = fixture.client_identity.clone();
    let adapter = MasqueAdapter::new(pin_config);
    let target = tcp_metadata(SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT));

    // The first dial drives a real connection attempt that the pin
    // check rejects deterministically.
    let first = adapter.dial_tcp(&target).await;
    let first = first.err().expect("wrong pin must fail the dial");
    assert!(
        matches!(first, meow_common::MeowError::ProxyAuthFailed),
        "pin mismatch is authentication-class, got {first:?}"
    );

    // The second dial must hit the terminal cache: fast, same failure,
    // and no new connection attempt at the server.
    let attempts_before = fixture.capture.lock().unwrap().source_ports.len();
    let start = std::time::Instant::now();
    let second = adapter.dial_tcp(&target).await;
    let elapsed = start.elapsed();
    let second = second.err().expect("cached pin failure must fail");
    assert!(
        matches!(second, meow_common::MeowError::ProxyAuthFailed),
        "the cached pin failure must remain authentication-class, got {second:?}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "cached terminal failure must answer immediately, took {elapsed:?}"
    );
    let attempts_after = fixture.capture.lock().unwrap().source_ports.len();
    assert_eq!(
        attempts_before, attempts_after,
        "a terminal-cached dial must not open a new connection"
    );
    fixture.server.abort();
}

/// Protocol loss after a timely Ready commit but before adapter
/// installation is session loss, not a never-Ready deterministic refusal.
/// Joined dials must receive the same round error, while the next dial
/// waits only for the old wire to stop instead of hitting a reset-cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn pre_install_ready_loss_does_not_cache_and_shares_round_error() {
    let fixture = start_fixture().await;
    let adapter = Arc::new(MasqueAdapter::new(fixture_config(
        &fixture,
        "pre-install-ready-loss",
    )));
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    super::adapter::set_session_install_test_hook(
        "pre-install-ready-loss",
        Box::new(move |verdict| {
            assert!(
                verdict.is_ready(),
                "installation starts after a Ready commit"
            );
            assert_eq!(verdict.class(), ExitClass::Running);
            let _ = entered_tx.send(());
            release_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("test releases the installation window");
            #[cfg(unix)]
            let stale_pressure = std::io::Error::from_raw_os_error(libc::ENOBUFS);
            #[cfg(not(unix))]
            let stale_pressure = meow_common::local_resource_limit("stale send pressure");
            verdict.record_recoverable_io_error_at(
                stale_pressure,
                StdInstant::now() - Duration::from_millis(500),
            );
            verdict.publish_terminal_evidence(ExitClass::Incompatible, None, None);
        }),
    );

    let first_adapter = Arc::clone(&adapter);
    let mut first = tokio::spawn(async move {
        first_adapter
            .dial_tcp(&tcp_metadata(target))
            .await
            .map(|_| ())
    });
    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("first dial reaches the pre-installation window");
    let second_adapter = Arc::clone(&adapter);
    let mut second = tokio::spawn(async move {
        second_adapter
            .dial_tcp(&tcp_metadata(target))
            .await
            .map(|_| ())
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = release_tx.send(());

    let first_error = (&mut first)
        .await
        .expect("first dial task")
        .expect_err("pre-installation loss must fail the owner");
    let second_error = (&mut second)
        .await
        .expect("second dial task")
        .expect_err("joined dial must receive the same round failure");
    assert_eq!(
        first_error.to_string(),
        second_error.to_string(),
        "owner and joined dial must observe one shared session-loss result"
    );
    assert!(
        matches!(first_error, meow_common::MeowError::Proxy(_)),
        "protocol loss must rebuild as the session-loss proxy error, got {first_error:?}"
    );
    assert!(
        !first_error.is_local_resource_error(),
        "stale recoverable send pressure must not exempt protocol loss from health blame: {first_error:?}"
    );

    let attempts_before_retry = fixture.capture.lock().unwrap().source_ports.len();
    let mut conn = tokio::time::timeout(
        Duration::from_secs(5),
        adapter.dial_tcp(&tcp_metadata(target)),
    )
    .await
    .expect("retry must not wait for a permanent cache")
    .expect("proven-then-lost establishment must allow a fresh round");
    conn.write_all(b"ok").await.expect("write after retry");
    let mut buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf))
        .await
        .expect("echo read")
        .expect("echo");
    assert_eq!(&buf, b"ok");
    assert!(
        fixture.capture.lock().unwrap().source_ports.len() > attempts_before_retry,
        "the retry must build a fresh session rather than consume a failure-cache entry"
    );
    fixture.server.abort();
}

/// A pre-install fatal write-pump death must carry the pump's original
/// errno to every dialer of the round. The front conn is async-only so
/// the production pump bridge carries writes; once armed it fails them
/// all with EPERM. The pump's terminal write closes the read side by
/// construction, so the read error surfacing first is the synthetic
/// artifact — owner and joined dialer must both still observe EPERM,
/// never the teardown's BrokenPipe.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_install_write_pump_death_preserves_errno_for_both_dialers() {
    use meow_common::{
        DelayHistory, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
        ProxyPacketConn,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct PermConn {
        socket: UdpSocket,
        remote: SocketAddr,
        armed: Arc<AtomicBool>,
    }
    #[async_trait::async_trait]
    impl ProxyPacketConn for PermConn {
        async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            let n = self.socket.recv(buf).await?;
            Ok((n, self.remote))
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> meow_common::Result<usize> {
            if self.armed.load(Ordering::Relaxed) {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM).into());
            }
            Ok(self.socket.send(buf).await?)
        }
        fn tracked_write_capability(&self) -> bool {
            true
        }
        async fn write_packet_tracked(
            &self,
            buf: &[u8],
            addr: &SocketAddr,
            writes: &mut Option<meow_common::WritePermitBatch>,
        ) -> meow_common::Result<usize> {
            let writes = writes.take().unwrap_or_default();
            let result = self.write_packet(buf, addr).await;
            drop(writes);
            result
        }
        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            Ok(self.socket.local_addr()?)
        }
        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
        fn local_udp_destination(&self, _requested: SocketAddr) -> Option<SocketAddr> {
            Some(self.remote)
        }
    }

    struct PermLeaf {
        health: ProxyHealth,
        remote: SocketAddr,
        armed: Arc<AtomicBool>,
    }
    #[async_trait::async_trait]
    impl ProxyAdapter for PermLeaf {
        fn name(&self) -> &str {
            "A"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Trojan
        }
        fn addr(&self) -> &str {
            "front.invalid:443"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("udp-only scripted front".into()))
        }
        async fn dial_udp(
            &self,
            metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
            if !metadata.host.is_empty() {
                return Err(MeowError::NotSupported(
                    "front cannot carry domain UDP targets".into(),
                ));
            }
            let socket =
                UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
            socket.connect(self.remote).await?;
            Ok(Box::new(PermConn {
                socket,
                remote: self.remote,
                armed: Arc::clone(&self.armed),
            }))
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }
    impl Proxy for PermLeaf {
        fn alive(&self) -> bool {
            self.health.alive()
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            self.health.alive()
        }
        fn last_delay(&self) -> u16 {
            1
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            1
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    struct LoopbackResolver;
    #[async_trait::async_trait]
    impl meow_common::HostResolver for LoopbackResolver {
        async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
        async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        }
    }

    // The flood keeps ack-eliciting DATAGRAM frames flowing in, so the
    // client owes continuous ACK egress through the write pump: the first
    // pump write after the arming dies with EPERM within milliseconds
    // rather than after a keepalive period.
    let fixture = start_fixture_with(Behavior {
        flood_datagrams: 2000,
        ..Behavior::default()
    })
    .await;
    let armed = Arc::new(AtomicBool::new(false));
    let leaf: Arc<dyn Proxy> = Arc::new(PermLeaf {
        health: ProxyHealth::new(),
        remote: fixture.endpoint,
        armed: Arc::clone(&armed),
    });
    let group: Arc<dyn Proxy> = Arc::new(crate::SelectorGroup::new("front", vec![leaf]));
    let registry = crate::dialer::ProxyRegistry::default();
    registry.publish(Arc::new(std::collections::HashMap::from([(
        smol_str::SmolStr::from("front"),
        group,
    )])));
    let dialer: Arc<dyn crate::dialer::TcpDialer> = Arc::new(crate::dialer::NamedProxyDialer::new(
        crate::dialer::DialerTarget::new("front", &registry),
    ));
    let mut config = fixture_config(&fixture, "pre-install-eperm");
    config.server = "endpoint.example".into();
    let adapter = Arc::new(
        MasqueAdapter::new(config)
            .with_resolver(Arc::new(LoopbackResolver))
            .with_dialer(dialer),
    );
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);

    // The installation window arms the write failure and then holds the
    // owner suspended: the driver task lives on, its keepalive egress
    // dies in the pump with EPERM, and only once the terminal verdict is
    // committed does the test release the owner into its install re-check.
    let verdict_cell = Arc::new(Mutex::new(None::<super::driver::ExitVerdict>));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let hook_armed = Arc::clone(&armed);
    let hook_cell = Arc::clone(&verdict_cell);
    super::adapter::set_session_install_test_hook(
        "pre-install-eperm",
        Box::new(move |verdict| {
            *hook_cell.lock().unwrap() = Some(verdict.clone());
            hook_armed.store(true, Ordering::Relaxed);
            let _ = entered_tx.send(());
            release_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("test releases the installation window");
        }),
    );

    let first_adapter = Arc::clone(&adapter);
    let mut first = tokio::spawn(async move {
        first_adapter
            .dial_tcp(&tcp_metadata(target))
            .await
            .map(|_| ())
    });
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("first dial reaches the pre-installation window");
    let second_adapter = Arc::clone(&adapter);
    let mut second = tokio::spawn(async move {
        second_adapter
            .dial_tcp(&tcp_metadata(target))
            .await
            .map(|_| ())
    });

    // The driver dies on its own keepalive schedule: poll the verdict
    // the hook captured rather than guessing at timing.
    let verdict = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(verdict) = verdict_cell.lock().unwrap().as_ref() {
                if verdict.terminal_evidence().is_some() {
                    break verdict.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the write-pump death must commit terminal evidence while the owner is parked");
    assert_eq!(
        verdict.class(),
        ExitClass::Network,
        "a fatal endpoint I/O death is Network-class"
    );
    let _ = release_tx.send(());

    let first_error = (&mut first)
        .await
        .expect("first dial task")
        .expect_err("pre-installation pump death must fail the owner");
    let second_error = (&mut second)
        .await
        .expect("second dial task")
        .expect_err("joined dial must receive the round failure");
    for (who, err) in [("owner", &first_error), ("waiter", &second_error)] {
        let MeowError::Io(io_err) = err else {
            panic!("{who} must observe the io failure, got {err:?}");
        };
        assert_eq!(
            io_err.raw_os_error(),
            Some(libc::EPERM),
            "{who} must receive the write pump's original errno, not the \
             synthetic read-side close: {io_err:?}"
        );
    }
    fixture.server.abort();
}

/// A reset winning the uncached round-failure publication must give the
/// owner the same cancellation its waiters already received: the round
/// the owner is about to resolve no longer exists, so handing it the
/// stale typed loss would split one round into two contradictory results.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_winning_uncached_publish_gives_owner_the_waiter_cancellation() {
    let fixture = start_fixture().await;
    let adapter = Arc::new(MasqueAdapter::new(fixture_config(
        &fixture,
        "reset-wins-uncached-publish",
    )));
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);

    // The installation window itself manufactures the proven-then-lost
    // terminal evidence and then parks the owner, so the second dial is
    // guaranteed to join the still-unresolved round; releasing the window
    // lets the owner reach the uncached publication, where the publish
    // hook lands the reset inside the window the owner cannot distinguish
    // from a concurrent one.
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    super::adapter::set_session_install_test_hook(
        "reset-wins-uncached-publish",
        Box::new(move |verdict| {
            verdict.publish_terminal_evidence(ExitClass::Incompatible, None, None);
            let _ = entered_tx.send(());
            release_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("test releases the installation window");
        }),
    );
    let hook_adapter = Arc::clone(&adapter);
    super::adapter::set_round_publish_test_hook(
        "reset-wins-uncached-publish",
        Box::new(move || {
            hook_adapter.reset_sessions();
        }),
    );

    let first_adapter = Arc::clone(&adapter);
    let mut first = tokio::spawn(async move {
        first_adapter
            .dial_tcp(&tcp_metadata(target))
            .await
            .map(|_| ())
    });
    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("first dial reaches the installation window");
    let second_adapter = Arc::clone(&adapter);
    let mut second = tokio::spawn(async move {
        second_adapter
            .dial_tcp(&tcp_metadata(target))
            .await
            .map(|_| ())
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = release_tx.send(());

    let first_error = (&mut first)
        .await
        .expect("first dial task")
        .expect_err("a superseded owner must fail");
    let second_error = (&mut second)
        .await
        .expect("second dial task")
        .expect_err("the joined dial must observe the round cancellation");
    assert_eq!(
        first_error.to_string(),
        second_error.to_string(),
        "owner and waiter of a reset-retired round must share one result: \
         owner got {first_error:?}, waiter got {second_error:?}"
    );
    assert!(
        first_error.to_string().contains("cancelled"),
        "the shared result must be the cancellation, got {first_error:?}"
    );
    fixture.server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_family_precheck_never_spawns() {
    let fixture = start_fixture().await;
    let _port = fixture.endpoint.port();
    let adapter = MasqueAdapter::new(fixture_config(&fixture, "family-check"));

    // v4-only tunnel config; a v6 target is a capability error before
    // any endpoint work — the server must see nothing at all.
    let v6 = tcp_metadata(SocketAddr::new(
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ECHO_PORT,
    ));
    let result = adapter.dial_tcp(&v6).await;
    let err = result
        .err()
        .expect("v6 target on a v4-only tunnel must fail");
    assert!(
        matches!(err, meow_common::MeowError::NotSupported(_)),
        "family mismatch is a capability error, got {err:?}"
    );
    assert!(
        fixture.capture.lock().unwrap().source_ports.is_empty(),
        "the precheck must fire before any session spawn"
    );
    fixture.server.abort();
}

fn inner_dns_cell() -> meow_dns::DnsOutboundCell {
    let mut hosts = meow_trie::DomainTrie::new();
    assert!(hosts.insert(
        "inner.example",
        meow_dns::HostEntry::Addresses(vec![
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            IpAddr::V4(SERVER_INNER),
        ]),
    ));
    let resolver = meow_dns::Resolver::new(
        vec![],
        vec![],
        meow_common::DnsMode::Normal,
        hosts,
        true,
        true,
    );
    let cell = meow_dns::new_dns_outbound_cell();
    *cell.write() = Some(meow_dns::new_resolver_slot(Arc::new(resolver)));
    cell
}

fn dual_narrow_config(fixture: &Fixture, name: &str) -> MasqueConfig {
    let mut config = fixture_config(fixture, name);
    config.src_v6 = Some("2001:db8::2".parse().unwrap());
    config.mtu = 1000;
    config
}

/// A dual-stack node narrowed by the freeze to v4-only must resolve TCP
/// destinations against the effective family, not the configured one:
/// the unusable leading AAAA is skipped and the echo end's A is dialed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_tcp_dns_uses_effective_ready_family() {
    let fixture = start_fixture().await;
    let _port = fixture.endpoint.port();
    let adapter = MasqueAdapter::new(dual_narrow_config(&fixture, "effective-dns"))
        .with_destination_dns_cell(inner_dns_cell());
    let meta = Metadata {
        network: Network::Tcp,
        host: "inner.example".into(),
        dst_ip: None,
        dst_port: ECHO_PORT,
        ..Default::default()
    };
    let mut conn = tokio::time::timeout(Duration::from_secs(5), adapter.dial_tcp(&meta))
        .await
        .expect("the effective-family dial must not take the wrong-family timeout")
        .expect("the A answer must be selected and connect");
    conn.write_all(b"effective").await.expect("write");
    let mut buf = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(8), conn.read_exact(&mut buf))
        .await
        .expect("echo read")
        .expect("echo");
    assert_eq!(&buf, b"effective");
    fixture.server.abort();
}

/// UDP policy bits sent with the bind are the freeze result. On a
/// v4-only effective session a v6 datagram must fail locally instead of
/// being accepted into a blackhole because config still mentions v6.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_udp_bind_uses_effective_ready_family() {
    let fixture = start_fixture().await;
    let _port = fixture.endpoint.port();
    let adapter = MasqueAdapter::new(dual_narrow_config(&fixture, "effective-udp"));
    let meta = Metadata {
        network: Network::Udp,
        host: SERVER_INNER.to_string().into(),
        dst_ip: Some(IpAddr::V4(SERVER_INNER)),
        dst_port: ECHO_PORT,
        ..Default::default()
    };
    let conn = adapter.dial_udp(&meta).await.expect("udp bind");
    let err = conn
        .write_packet(
            b"v6-blackhole",
            &SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), ECHO_PORT),
        )
        .await
        .expect_err("the frozen v6 family must be rejected locally");
    assert!(
        matches!(err, meow_common::MeowError::NotSupported(_)),
        "family rejection must be typed, got {err:?}"
    );
    fixture.server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_reset_sessions_respawns_cleanly() {
    let fixture = start_fixture().await;
    let _port = fixture.endpoint.port();
    let adapter = MasqueAdapter::new(fixture_config(&fixture, "reset-test"));
    let target = tcp_metadata(SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT));

    // First session: full echo.
    let mut conn = adapter.dial_tcp(&target).await.expect("first dial");
    conn.write_all(b"one").await.expect("first write");
    let mut buf = [0u8; 3];
    tokio::time::timeout(Duration::from_secs(8), conn.read_exact(&mut buf))
        .await
        .expect("first echo read")
        .expect("first echo");
    assert_eq!(&buf, b"one");
    drop(conn);

    // Reset: the generation advances, the actor is cancelled, the next
    // dial spawns a fresh session — observable as a second source port.
    adapter.reset_sessions();
    let attempts_before = fixture.capture.lock().unwrap().source_ports.len();

    // The mock terminates exactly one QUIC association and ignores
    // later ones, so the redialed session cannot complete a handshake
    // against it — what this test asserts is the adapter machinery: a
    // NEW connection attempt leaves for the endpoint (fresh source
    // port), proving reset cleared and respawned instead of reusing
    // the killed session.
    let _ = adapter.dial_tcp(&target).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    loop {
        let attempts = fixture.capture.lock().unwrap().source_ports.len();
        if attempts > attempts_before {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "reset must be followed by a fresh connection attempt"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    fixture.server.abort();
}

/// Reset must revoke the live session itself, not merely the adapter's
/// handle: writes through a connection acquired before reset cannot
/// keep the old generation emitting QUIC datagrams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_stops_old_generation_wire_packets() {
    let fixture = start_fixture().await;
    let _port = fixture.endpoint.port();
    let adapter = MasqueAdapter::new(fixture_config(&fixture, "reset-wire-stop"));
    let target = tcp_metadata(SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT));
    let mut conn = adapter.dial_tcp(&target).await.expect("dial");
    conn.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(8), conn.read_exact(&mut buf))
        .await
        .expect("echo read")
        .expect("echo");
    assert_eq!(&buf, b"ping");

    // Let handshake/echo ACK traffic settle, then snapshot the sole
    // generation's wire count immediately before revocation.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (source, before) = {
        let captured = fixture.capture.lock().unwrap();
        let (source, count) = captured
            .packets_by_port
            .iter()
            .next()
            .expect("the established session emitted wire packets");
        (*source, *count)
    };
    adapter.reset_sessions();

    // The pre-reset connection may accept bytes into its channel for a
    // short teardown window; the invariant is on the wire. If the old
    // actor stayed alive, these writes would produce new UDP datagrams.
    let end = tokio::time::Instant::now() + Duration::from_millis(300);
    while tokio::time::Instant::now() < end {
        let _ = conn.write_all(b"x").await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let after = fixture
        .capture
        .lock()
        .unwrap()
        .packets_by_port
        .get(&source)
        .copied()
        .unwrap_or(0);
    assert_eq!(
        before, after,
        "reset must stop the old generation from emitting packets"
    );
    fixture.server.abort();
}

/// Endpoint fallback is ordered teardown, not overlapping handshakes:
/// once the second candidate's first packet reaches the real endpoint,
/// the blackholed first candidate must already have stopped emitting.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn next_endpoint_starts_only_after_prior_candidate_stops_wire_packets() {
    use meow_common::HostResolver;

    struct V6ThenV4;
    #[async_trait::async_trait]
    impl HostResolver for V6ThenV4 {
        async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
            Ok(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        }
        async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(vec![
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ])
        }
    }

    // Same nominal port on the two loopback families: the resolver order
    // makes ::1 the blackholed first candidate and 127.0.0.1 the real one.
    let sink = UdpSocket::bind(SocketAddr::new(
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        0,
    ))
    .await
    .expect("v6 loopback sink binds");
    let port = sink.local_addr().unwrap().port();
    let sink_packets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sink_task = {
        let sink_packets = Arc::clone(&sink_packets);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while sink.recv(&mut buf).await.is_ok() {
                sink_packets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        })
    };
    let fixture = start_fixture_on(
        Behavior::default(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
    )
    .await;

    let mut config = fixture_config(&fixture, "candidate-stop-order");
    config.server = "endpoint.example".into();
    config.handshake_timeout = Duration::from_millis(900);
    let adapter = Arc::new(MasqueAdapter::new(config).with_resolver(Arc::new(V6ThenV4)));
    let target = tcp_metadata(SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT));
    let dial = tokio::spawn({
        let adapter = Arc::clone(&adapter);
        let target = target.clone();
        async move { adapter.dial_tcp(&target).await }
    });

    // The first real-endpoint packet is the ordering witness: the first
    // candidate must have been reaped before this candidate could start.
    tokio::time::timeout(Duration::from_secs(5), async {
        while fixture.capture.lock().unwrap().source_ports.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the second endpoint candidate starts");
    let sink_at_second_start = sink_packets.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        sink_at_second_start > 0,
        "the blackholed first candidate must have emitted wire packets"
    );

    let mut conn = tokio::time::timeout(Duration::from_secs(5), dial)
        .await
        .expect("fallback dial completes")
        .expect("dial task joins")
        .expect("the second candidate establishes");
    conn.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf))
        .await
        .expect("echo read")
        .expect("echo");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        sink_packets.load(std::sync::atomic::Ordering::Relaxed),
        sink_at_second_start,
        "the first candidate must not emit after the second candidate starts"
    );

    sink_task.abort();
    fixture.server.abort();
}

/// Close and session reset race over the same association. Either event
/// alone must terminate the parked reader; repeating both orders checks
/// that neither path depends on the other's command-queue slot or leaves
/// the conn stuck.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adapter_udp_close_races_session_reset() {
    for round in 0..6 {
        let fixture = start_fixture().await;
        let _port = fixture.endpoint.port();
        let adapter = Arc::new(MasqueAdapter::new(fixture_config(
            &fixture,
            "close-reset-race",
        )));
        let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
        let meta = Metadata {
            network: Network::Udp,
            dst_ip: Some(target.ip()),
            dst_port: target.port(),
            ..Default::default()
        };
        let conn = adapter.dial_udp(&meta).await.expect("udp bind");
        let conn = Arc::new(conn);
        let reader_conn = Arc::clone(&conn);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            reader_conn.read_packet(&mut buf).await
        });
        tokio::task::yield_now().await;
        assert!(
            !reader.is_finished(),
            "round {round}: reader must be parked"
        );

        let close_conn = Arc::clone(&conn);
        let close_task = tokio::spawn(async move {
            close_conn.close().expect("close");
        });
        let reset_adapter = Arc::clone(&adapter);
        let reset_task = tokio::spawn(async move {
            if round % 2 == 0 {
                tokio::task::yield_now().await;
            }
            reset_adapter.reset_sessions();
        });
        let (close_join, reset_join) = tokio::join!(close_task, reset_task);
        close_join.expect("close task joins");
        reset_join.expect("reset task joins");

        let read_result = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .unwrap_or_else(|_| panic!("round {round}: close/reset left read_packet parked"))
            .expect("reader task joins");
        assert!(
            read_result.is_err(),
            "round {round}: terminated conn must not yield a packet"
        );
        let write_result = conn.write_packet(b"after", &target).await;
        assert!(
            write_result.is_err(),
            "round {round}: writes must fail after close/reset"
        );
        fixture.server.abort();
    }
}

// ── Wire-deviation negative paths (P1-5): each drives the production
// driver against a mock peer violating exactly one contract arm.

use super::driver::{
    set_capsule_refusal_test_hook, set_cert_refusal_ingress_test_hook,
    set_protocol_recognition_test_hook, set_settings_refusal_test_hook, ExitVerdict,
};

async fn await_terminal(verdict: &ExitVerdict) -> ExitClass {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let class = verdict.class();
        if class != ExitClass::Running {
            return class;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "driver never reached a terminal verdict"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A final 2xx explicitly carrying `capsule-protocol: ?0` refuses the
/// capsule contract — the session must die as incompatible before any
/// ROUTE_ADVERTISEMENT leaves, not enter Advertising.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capsule_protocol_zero_response_is_incompatible() {
    let fixture = start_fixture_with(Behavior {
        capsule_header: Some("?0"),
        ..Behavior::default()
    })
    .await;
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    // The CONNECT did reach the peer — the refusal is response-driven.
    assert!(fixture.capture.lock().unwrap().connect_stream.is_some());
    fixture.server.abort();
}

/// Recognition of the capsule refusal is itself terminal evidence. The
/// log call is intentionally blocked by the test hook; if publication still
/// waited for driver teardown this assertion would run before any verdict
/// existed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capsule_refusal_evidence_is_published_before_log() {
    let fixture = start_fixture_with(Behavior {
        capsule_header: Some("?0"),
        ..Behavior::default()
    })
    .await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    set_capsule_refusal_test_hook(
        fixture.endpoint,
        Box::new(move || {
            let _ = entered_tx.send(());
            std::thread::sleep(Duration::from_millis(100));
        }),
    );
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("capsule refusal hook did not fire")
        .expect("capsule refusal hook channel closed");
    let evidence = verdict
        .terminal_evidence()
        .expect("recognition must publish terminal evidence before logging");
    assert_eq!(evidence.class, ExitClass::Incompatible);
    assert!(evidence.at <= std::time::Instant::now());
    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    fixture.server.abort();
}

async fn assert_protocol_recognition_before_log(behavior: Behavior) {
    let fixture = start_fixture_with(behavior).await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    set_protocol_recognition_test_hook(
        fixture.endpoint,
        Box::new(move || {
            let _ = entered_tx.send(());
            std::thread::sleep(Duration::from_millis(100));
        }),
    );
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("protocol-recognition hook did not fire")
        .expect("protocol-recognition hook channel closed");
    let evidence = verdict
        .terminal_evidence()
        .expect("recognition must publish terminal evidence before logging");
    assert_eq!(evidence.class, ExitClass::Incompatible);
    assert!(evidence.at <= std::time::Instant::now());
    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    fixture.server.abort();
}

/// A CONNECT response without a parseable `:status` is recognized as a
/// deterministic protocol refusal at header validation, before the warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_status_protocol_recognition_is_published_before_log() {
    assert_protocol_recognition_before_log(Behavior {
        omit_connect_status: true,
        ..Behavior::default()
    })
    .await;
}

/// A non-numeric `:status` takes the same validation failure branch as a
/// missing one; neither may wait for teardown to become terminal evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unparseable_status_protocol_recognition_is_published_before_log() {
    assert_protocol_recognition_before_log(Behavior {
        invalid_connect_status: true,
        ..Behavior::default()
    })
    .await;
}

/// A malformed known control capsule is deterministic refusal evidence at
/// the parser error edge, before the warning or asynchronous teardown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_capsule_protocol_recognition_is_published_before_log() {
    assert_protocol_recognition_before_log(Behavior {
        post_capsule: Some(vec![0x03, 0x01, 0x04]),
        ..Behavior::default()
    })
    .await;
}

/// FIN inside a partially consumed TLV is the same recognition-boundary
/// failure even though the parser only learns it at stream finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fin_inside_capsule_protocol_recognition_is_published_before_log() {
    assert_protocol_recognition_before_log(Behavior {
        post_capsule: Some(vec![0x03, 0x02, 0x04]),
        fin_after_post_capsule: true,
        ..Behavior::default()
    })
    .await;
}

/// A malformed H3 control stream produces a non-Done poll error; that
/// recognition point owns the terminal evidence, not driver teardown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_h3_protocol_recognition_is_published_before_log() {
    assert_protocol_recognition_before_log(Behavior {
        malformed_h3_control: true,
        ..Behavior::default()
    })
    .await;
}

/// A capsule larger than one 256 KiB drain round must not strand the
/// CONNECT stream: quiche does not re-arm DATA until recv_body reaches
/// Done, so the driver has to resume the pending stream across passes.
/// The malformed trailing TLV is the sentinel proving the tail arrived.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_capsule_drain_resumes_across_rounds() {
    let body_len = 300_000u64;
    let mut capsule = Vec::new();
    encode_varint(0x1f, &mut capsule).unwrap();
    encode_varint(body_len, &mut capsule).unwrap();
    capsule.resize(capsule.len() + body_len as usize, 0);
    // Known ROUTE_ADVERTISEMENT type, one-byte body: structurally
    // impossible and therefore a deterministic terminal sentinel.
    capsule.extend_from_slice(&[0x03, 0x01, 0x04]);
    let fixture = start_fixture_with(Behavior {
        post_capsule: Some(capsule),
        ..Behavior::default()
    })
    .await;
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    fixture.server.abort();
}

/// A peer whose SETTINGS never signal Extended CONNECT must not see a
/// CONNECT request at all — the gate fires before any request bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_extended_connect_blocks_connect() {
    let fixture = start_fixture_with(Behavior {
        extended_connect: false,
        ..Behavior::default()
    })
    .await;
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    assert!(
        fixture.capture.lock().unwrap().connect_stream.is_none(),
        "CONNECT must never be sent past the failed gate"
    );
    fixture.server.abort();
}

/// The SETTINGS gate is deterministic rejection evidence at the instant it
/// evaluates the peer capabilities, not only after asynchronous teardown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_refusal_evidence_is_published_before_log() {
    let fixture = start_fixture_with(Behavior {
        extended_connect: false,
        ..Behavior::default()
    })
    .await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    set_settings_refusal_test_hook(
        fixture.endpoint,
        Box::new(move || {
            let _ = entered_tx.send(());
            std::thread::sleep(Duration::from_millis(100));
        }),
    );
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("settings refusal hook did not fire")
        .expect("settings refusal hook channel closed");
    let evidence = verdict
        .terminal_evidence()
        .expect("recognition must publish terminal evidence before logging");
    assert_eq!(evidence.class, ExitClass::Incompatible);
    assert!(evidence.at <= std::time::Instant::now());
    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    fixture.server.abort();
}

/// DATAGRAM tokens in SETTINGS mean nothing when the QUIC transport
/// itself cannot carry datagrams — no CONNECT leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_transport_dgram_blocks_connect() {
    let fixture = start_fixture_with(Behavior {
        transport_dgram: false,
        ..Behavior::default()
    })
    .await;
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    assert!(fixture.capture.lock().unwrap().connect_stream.is_none());
    fixture.server.abort();
}

/// A structurally impossible ROUTE_ADVERTISEMENT — a one-byte body —
/// is a capsule protocol error, not a consumable record: the session
/// ends incompatible even when the violation arrives after Ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_route_advertisement_capsule_ends_session() {
    let fixture = start_fixture_with(Behavior {
        post_capsule: Some(vec![0x03, 0x01, 0x04]),
        ..Behavior::default()
    })
    .await;
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    fixture.server.abort();
}

/// RFC 9114 §4.4 permits only DATA on a completed CONNECT stream.
/// Additional CONNECT-stream HEADERS are therefore H3_FRAME_UNEXPECTED
/// even when their contents resemble an establishment response; after
/// Ready this is runtime session loss with the proven-session bit kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_ready_headers_are_h3_frame_unexpected() {
    let fixture = start_fixture_with(Behavior {
        post_ready_rejecting_headers: true,
        ..Behavior::default()
    })
    .await;
    let (tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    conn.write_packet(b"late-headers", &target)
        .await
        .expect("udp write");

    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    assert!(!verdict.is_ready());
    assert!(
        verdict.was_ready(),
        "post-Ready frame loss must preserve timely Ready history"
    );
    fixture.server.abort();
}

async fn trigger_post_ready_headers(
    tx: &mpsc::Sender<MasqueMsg>,
) -> Box<dyn meow_common::ProxyPacketConn> {
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    conn.write_packet(b"late-headers", &target)
        .await
        .expect("udp write");
    conn
}

fn only_peer_close(capture: &Arc<Mutex<Capture>>) -> Option<(bool, u64)> {
    let captured = capture.lock().unwrap();
    let port = captured.source_ports.iter().next()?;
    captured.peer_close.get(port).copied()
}

async fn await_peer_close(capture: &Arc<Mutex<Capture>>) -> (bool, u64) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(close) = only_peer_close(capture) {
                return close;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("peer must observe the H3 close")
}

/// The terminal close is independent ciphertext: a stale paced data-plane
/// head must neither go out first nor prevent the peer from receiving
/// H3_FRAME_UNEXPECTED, even after the original establishment deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_ready_headers_send_close_past_paced_outbox() {
    let fixture = start_fixture_with(Behavior {
        post_ready_rejecting_headers: true,
        ..Behavior::default()
    })
    .await;
    pace_close_outbox_for_test(fixture.endpoint);
    expire_close_deadline_for_test(fixture.endpoint);
    let (tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    let _conn = trigger_post_ready_headers(&tx).await;

    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    assert_eq!(
        await_peer_close(&fixture.capture).await,
        (true, h3::WireErrorCode::FrameUnexpected as u64)
    );
    fixture.server.abort();
}

async fn spawn_cancellable_driver(
    fixture: &Fixture,
    cancel: tokio::sync::watch::Receiver<u64>,
) -> (
    mpsc::Sender<MasqueMsg>,
    tokio::task::JoinHandle<()>,
    super::driver::ExitVerdict,
) {
    let socket = raw_socket_for(fixture.endpoint).await.unwrap();
    spawn_driver_with_cancel(
        DriverInput {
            name: "close-cancel-test".into(),
            sni: "consumer-masque.cloudflareclient.com".into(),
            identity: fixture.client_identity.clone(),
            pin: fixture.pin(),
            socket,
            peer: fixture.endpoint,
            src_v4: Some(CLIENT_INNER),
            src_v6: None,
            inner_mtu: 1280,
            handshake_deadline: StdInstant::now() + Duration::from_secs(8),
            tcp_socket_buf: 64 * 1024,
            congestion_control: None,
        },
        Some(cancel),
        None,
    )
    .expect("driver construction")
}

/// A generation advance observed at the close-egress boundary revokes
/// even the terminal close itself: the old candidate must go silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_headers_close_is_suppressed_by_reset() {
    let fixture = start_fixture_with(Behavior {
        post_ready_rejecting_headers: true,
        ..Behavior::default()
    })
    .await;
    let (generation, generation_rx) = tokio::sync::watch::channel(0u64);
    set_close_egress_test_hook(
        fixture.endpoint,
        Box::new(move || {
            generation.send_modify(|value| *value += 1);
        }),
    );
    let (tx, task, verdict) = spawn_cancellable_driver(&fixture, generation_rx).await;
    let _conn = trigger_post_ready_headers(&tx).await;

    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("driver joins")
        .expect("driver task");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        only_peer_close(&fixture.capture),
        None,
        "a reset candidate emitted its H3 close after revocation"
    );
    fixture.server.abort();
}

/// A reset landing after the close decision but inside the commit itself
/// is indistinguishable from one landing just before it: the generation
/// advance interposed at the serialized commit point must still suppress
/// the emission, because verification and the socket commit share one
/// revocation read span.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_headers_close_is_suppressed_by_reset_at_commit() {
    let fixture = start_fixture_with(Behavior {
        post_ready_rejecting_headers: true,
        ..Behavior::default()
    })
    .await;
    let (generation, generation_rx) = tokio::sync::watch::channel(0u64);
    set_close_commit_test_hook(
        fixture.endpoint,
        Box::new(move || {
            generation.send_modify(|value| *value += 1);
        }),
    );
    let (tx, task, verdict) = spawn_cancellable_driver(&fixture, generation_rx).await;
    let _conn = trigger_post_ready_headers(&tx).await;

    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("driver joins")
        .expect("driver task");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        only_peer_close(&fixture.capture),
        None,
        "a reset completing inside the commit window still emitted the H3 close"
    );
    fixture.server.abort();
}

/// The emission budget is anchored at protocol recognition, so a wake
/// that reaches the send branch after the budget expired must not emit:
/// the commit re-verifies the deadline inside its serialized span. The
/// hook consuming the budget stands for any scheduling delay between the
/// pacing decision and the actual commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_headers_close_is_suppressed_when_budget_expires_at_commit() {
    let fixture = start_fixture_with(Behavior {
        post_ready_rejecting_headers: true,
        ..Behavior::default()
    })
    .await;
    set_close_commit_test_hook(
        fixture.endpoint,
        Box::new(|| {
            std::thread::sleep(Duration::from_millis(30));
        }),
    );
    let (tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    let _conn = trigger_post_ready_headers(&tx).await;

    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        only_peer_close(&fixture.capture),
        None,
        "a wake past the recognition-anchored budget still emitted the H3 close"
    );
    fixture.server.abort();
}

/// For a candidate that never committed Ready, the establishment deadline
/// remains the final wire-emission cutoff even after timely publication of
/// the protocol evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_headers_close_is_suppressed_by_expiry() {
    let fixture = start_fixture_with(Behavior {
        trailing_headers_after_response: true,
        ..Behavior::default()
    })
    .await;
    expire_close_deadline_for_test(fixture.endpoint);
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;

    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        only_peer_close(&fixture.capture),
        None,
        "an expired never-Ready candidate emitted its H3 close"
    );
    fixture.server.abort();
}

/// quiche pops an oversize DATAGRAM reporting BufferTooShort; the
/// drain must not end the round there — legal frames queued behind it
/// still flow, which the working UDP echo proves end to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversize_datagram_does_not_stall_legal_frames() {
    let fixture = start_fixture_with(Behavior {
        inject_oversize_dgram: true,
        ..Behavior::default()
    })
    .await;
    let tx = spawn_test_driver(&fixture).await;
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    conn.write_packet(b"after-oversize", &target)
        .await
        .expect("udp write");
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut buf))
        .await
        .expect("echo within deadline — legal frames survive an oversize predecessor")
        .expect("udp read");
    assert_eq!(&buf[..n], b"after-oversize");
    assert_eq!(from, target);
    tx.send(MasqueMsg::Shutdown).await.ok();
    fixture.server.abort();
}

// ── §6 freeze negative paths (P1-2) ──

/// A v6-only node whose path budget never reaches the 1280 floor fails
/// establishment deterministically instead of blackholing every inner
/// packet — and the window closing is what ends the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v6_only_node_below_floor_fails_establishment() {
    let fixture = start_fixture().await;
    let (_tx, verdict) =
        spawn_driver_full(&fixture, None, Some("2001:db8::2".parse().unwrap()), 1000).await;
    assert_eq!(await_terminal(&verdict).await, ExitClass::Incompatible);
    assert!(!verdict.was_ready(), "the session must never publish Ready");
    fixture.server.abort();
}

/// The same narrow path with a dual-stack node degrades to a v4-only
/// Ready — IPv4 traffic flows, proving the freeze did not kill the
/// session and the v6 window ended in the v4 judgement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_stack_narrow_path_degrades_to_v4_ready() {
    let fixture = start_fixture().await;
    let (tx, verdict) = spawn_driver_full(
        &fixture,
        Some(CLIENT_INNER),
        Some("2001:db8::2".parse().unwrap()),
        1000,
    )
    .await;
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    conn.write_packet(b"v4-degraded", &target)
        .await
        .expect("write");
    let mut buf = [0u8; 64];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut buf))
        .await
        .expect("echo within deadline")
        .expect("read");
    assert_eq!(&buf[..n], b"v4-degraded");
    assert!(verdict.ready_v4(), "the freeze must publish effective IPv4");
    assert!(
        !verdict.ready_v6(),
        "the below-floor IPv6 family must not publish as Ready"
    );
    tx.send(MasqueMsg::Shutdown).await.ok();
    fixture.server.abort();
}

/// The frozen budget drives the per-family UDP payload ceilings: on
/// the narrow path the v4 ceiling is `effective - 28`, an oversize
/// datagram fails pre-enqueue with InvalidInput, and the association
/// stays healthy for legal datagrams behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_mtu_drives_udp_payload_cap() {
    let fixture = start_fixture().await;
    let (tx, _verdict) = spawn_driver_full(&fixture, Some(CLIENT_INNER), None, 1000).await;
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    // effective = min(1000, budget-side) = 1000 exactly, so the v4
    // ceiling is 1000 - 28 = 972 — one byte past it must fail.
    let oversize = vec![0u8; 973];
    let err = conn
        .write_packet(&oversize, &target)
        .await
        .expect_err("oversize must fail before enqueue");
    assert!(
        matches!(err, meow_common::MeowError::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidInput),
        "expected per-packet InvalidInput, got {err:?}"
    );
    // Legal datagrams still pass on the same healthy association.
    conn.write_packet(&vec![7u8; 972], &target)
        .await
        .expect("legal-size write");
    // The first echo proves the legal-size datagram transited; drain it
    // before the small-packet assertion.
    let mut big = [0u8; 1100];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut big))
        .await
        .expect("first echo within deadline")
        .expect("read");
    assert_eq!(n, 972);
    conn.write_packet(b"still-healthy", &target)
        .await
        .expect("small write");
    let mut buf = [0u8; 64];
    let (n, _from) = tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut buf))
        .await
        .expect("echo within deadline — association survived the oversize rejection")
        .expect("read");
    assert_eq!(&buf[..n], b"still-healthy");
    tx.send(MasqueMsg::Shutdown).await.ok();
    fixture.server.abort();
}

/// A socket that starts rejecting sends with EMSGSIZE only after the
/// session is Ready — the runtime path-shrink signal, not a handshake
/// failure.
#[cfg(any(unix, windows))]
struct SizeRejectingIo {
    inner: UdpSocket,
    reject: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(any(unix, windows))]
impl meow_transport::datagram::SocketIo for SizeRejectingIo {
    fn poll_send(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.reject.load(std::sync::atomic::Ordering::Relaxed) && buf.len() > 800 {
            return std::task::Poll::Ready(Err(std::io::Error::from_raw_os_error(
                crate::test_socket_errno::SOCKET_EMSGSIZE,
            )));
        }
        use tokio::net::UdpSocket as U;
        U::poll_send(&self.inner, cx, buf)
    }
    fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use tokio::net::UdpSocket as U;
        U::poll_recv(&self.inner, cx, buf)
    }
    fn local_addr_hint(&self) -> Option<SocketAddr> {
        self.inner.local_addr().ok()
    }
}

/// EMSGSIZE is not a per-packet drop for MASQUE: the kernel has
/// contradicted the path budget, so the session closes network-class
/// and publishes a strict shrink hint for the next establishment.
#[cfg(any(unix, windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emsgsize_closes_network_and_records_shrink_hint() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let fixture = start_fixture().await;
    let reject = Arc::new(AtomicBool::new(false));
    let raw = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    raw.connect(fixture.endpoint).await.unwrap();
    let io = SizeRejectingIo {
        inner: raw,
        reject: Arc::clone(&reject),
    };
    let (tx, _handle, verdict) = spawn_driver(DriverInput {
        name: "loopback-emsg".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket: super::driver::MasqueSocket::Io { io: Box::new(io) },
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() + Duration::from_secs(8),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    conn.write_packet(b"pre", &target).await.expect("pre write");
    let mut buf = [0u8; 64];
    tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut buf))
        .await
        .expect("pre echo")
        .expect("read");

    reject.store(true, Ordering::Relaxed);
    conn.write_packet(&vec![7u8; 900], &target)
        .await
        .expect("the datagram is admitted before the kernel rejection is known");
    assert_eq!(await_terminal(&verdict).await, ExitClass::Network);
    let hint = verdict
        .shrink_hint()
        .expect("EMSGSIZE must publish shrink memory");
    assert!(
        (576..1000).contains(&hint),
        "hint must be a plausible strict ceiling below the rejected packet, got {hint}"
    );
    fixture.server.abort();
}

/// The verdict's EMSGSIZE distinction: a path that carries the
/// confirmed 1200-byte ceiling but rejects probe-inflated sizes must
/// not lose the session — the refused probe is loss to PMTUD, and
/// traffic at the confirmed size keeps flowing. Before the probe /
/// confirmed split, any rejection tore the session down network-class.
#[cfg(any(unix, windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emsgsize_probe_inflated_rejection_lets_session_survive() {
    use crate::test_socket_errno as test_errno;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ProbeRejectingIo {
        inner: UdpSocket,
        reject: Arc<AtomicBool>,
        rejections: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl meow_transport::datagram::SocketIo for ProbeRejectingIo {
        fn poll_send(
            &mut self,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            // Everything above the QUIC floor is refused from the very
            // first flight: handshake Initials are exactly-floor padded
            // and pass, PMTUD probes never leave the host.
            if self.reject.load(Ordering::Relaxed) && buf.len() > 1200 {
                self.rejections.fetch_add(1, Ordering::Relaxed);
                return std::task::Poll::Ready(Err(std::io::Error::from_raw_os_error(
                    test_errno::SOCKET_EMSGSIZE,
                )));
            }
            use tokio::net::UdpSocket as U;
            U::poll_send(&self.inner, cx, buf)
        }
        fn poll_recv(
            &mut self,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            use tokio::net::UdpSocket as U;
            U::poll_recv(&self.inner, cx, buf)
        }
        fn local_addr_hint(&self) -> Option<SocketAddr> {
            self.inner.local_addr().ok()
        }
    }
    impl crate::dialer::TrackedSocketIo for ProbeRejectingIo {
        fn tracked_write_capability(&self) -> bool {
            true
        }
    }

    let fixture = start_fixture().await;
    let reject = Arc::new(AtomicBool::new(true));
    let rejections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let raw = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    raw.connect(fixture.endpoint).await.unwrap();
    let io = ProbeRejectingIo {
        inner: raw,
        reject: Arc::clone(&reject),
        rejections: Arc::clone(&rejections),
    };
    let (tx, _handle, verdict) = spawn_driver(DriverInput {
        name: "loopback-emsg-probe".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket: super::driver::MasqueSocket::Io { io: Box::new(io) },
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1200,
        handshake_deadline: StdInstant::now() + Duration::from_secs(8),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");

    // Give PMTUD time to probe past the floor. The echo assertion is
    // meaningful only after at least one inflated datagram was actually
    // refused; merely waiting three seconds could pass with PMTUD silent.
    tokio::time::timeout(Duration::from_secs(5), async {
        while rejections.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the test must observe a probe-size EMSGSIZE rejection");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    conn.write_packet(&vec![9u8; 600], &target)
        .await
        .expect("write at the confirmed size");
    let mut buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut buf))
        .await
        .expect("echo must still arrive after probe rejections")
        .expect("read");
    assert_eq!(n, 600);
    assert_eq!(
        verdict.class(),
        ExitClass::Running,
        "probe-inflated rejections must not end the session"
    );
    fixture.server.abort();
}

/// The same probe survival contract through the production async-only
/// bridge: no `PollPacketConn` fast lane exists here, so every send is
/// accepted by `PacketConnSocket`'s write pump and EMSGSIZE arrives later
/// through `SocketSendError`. The exact rejected length is what lets the
/// driver classify this as probe-inflated loss rather than path shrinkage.
#[cfg(any(unix, windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn async_bridge_probe_rejection_uses_exact_rejected_length() {
    use crate::test_socket_errno as test_errno;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct AsyncProbeConn {
        inner: UdpSocket,
        reject: Arc<AtomicBool>,
        rejections: Arc<std::sync::atomic::AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl meow_common::ProxyPacketConn for AsyncProbeConn {
        async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            self.inner
                .recv(buf)
                .await
                .map(|n| (n, self.inner.peer_addr().unwrap()))
                .map_err(meow_common::MeowError::Io)
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> meow_common::Result<usize> {
            if self.reject.load(Ordering::Relaxed) && buf.len() > 1200 {
                self.rejections.fetch_add(1, Ordering::Relaxed);
                return Err(meow_common::MeowError::Io(
                    std::io::Error::from_raw_os_error(test_errno::SOCKET_EMSGSIZE),
                ));
            }
            self.inner
                .send(buf)
                .await
                .map_err(meow_common::MeowError::Io)
        }
        fn tracked_write_capability(&self) -> bool {
            true
        }
        async fn write_packet_tracked(
            &self,
            buf: &[u8],
            addr: &SocketAddr,
            writes: &mut Option<meow_common::WritePermitBatch>,
        ) -> meow_common::Result<usize> {
            let writes = writes.take().unwrap_or_default();
            let result = self.write_packet(buf, addr).await;
            drop(writes);
            result
        }
        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            self.inner.local_addr().map_err(meow_common::MeowError::Io)
        }
        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
    }

    let fixture = start_fixture().await;
    let reject = Arc::new(AtomicBool::new(true));
    let rejections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let raw = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    raw.connect(fixture.endpoint).await.unwrap();
    let conn: Arc<dyn meow_common::ProxyPacketConn> = Arc::new(AsyncProbeConn {
        inner: raw,
        reject,
        rejections: Arc::clone(&rejections),
    });
    assert!(
        Arc::clone(&conn).poll_packet_conn().is_none(),
        "this regression must exercise the async pump lane"
    );
    let bridge = crate::dialer::PacketConnSocket::new_source_filtered(
        conn,
        fixture.endpoint,
        crate::dialer::UdpTarget::Addr(fixture.endpoint),
    );
    let (tx, _handle, verdict) = spawn_driver(DriverInput {
        name: "loopback-async-emsg-probe".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket: super::driver::MasqueSocket::Io {
            io: Box::new(bridge),
        },
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1200,
        handshake_deadline: StdInstant::now() + Duration::from_secs(8),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");

    tokio::time::timeout(Duration::from_secs(5), async {
        while rejections.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the async pump must report a probe-size EMSGSIZE rejection");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    conn.write_packet(&vec![9u8; 600], &target)
        .await
        .expect("write at the confirmed size");
    let mut buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut buf))
        .await
        .expect("echo must still arrive after asynchronous probe feedback")
        .expect("read");
    assert_eq!(n, 600);
    assert_eq!(
        verdict.class(),
        ExitClass::Running,
        "exact probe-length feedback must keep the session alive"
    );
    fixture.server.abort();
}

// ── §3 backpressure acceptance (P1-3) ──

/// A send-throttling `SocketIo`: while the flag is set every send
/// answers `Pending` — the `try_send` noop-poll maps that to
/// `WouldBlock`, exactly the wedged-endpoint shape the review demands.
struct ThrottledIo {
    inner: UdpSocket,
    blocked: Arc<std::sync::atomic::AtomicBool>,
}

impl meow_transport::datagram::SocketIo for ThrottledIo {
    fn poll_send(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.blocked.load(std::sync::atomic::Ordering::Relaxed) {
            return std::task::Poll::Pending;
        }
        use tokio::net::UdpSocket as U;
        U::poll_send(&self.inner, cx, buf)
    }
    fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use tokio::net::UdpSocket as U;
        U::poll_recv(&self.inner, cx, buf)
    }
    fn local_addr_hint(&self) -> Option<SocketAddr> {
        self.inner.local_addr().ok()
    }
}

/// Sustained RX + blocked TX + command pressure at once: the session
/// keeps answering local commands, never dies of starved timers, and
/// the datagrams queued through the block flush in exact FIFO order
/// once the endpoint unwedges — the queue-head retry contract.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stress_blocked_tx_rx_flood_and_commands() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let fixture = start_fixture_with(Behavior {
        flood_datagrams: 400,
        ..Behavior::default()
    })
    .await;
    let blocked = Arc::new(AtomicBool::new(false));
    let raw = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    raw.connect(fixture.endpoint).await.unwrap();
    let io = ThrottledIo {
        inner: raw,
        blocked: Arc::clone(&blocked),
    };
    let (tx, _handle, verdict) = spawn_driver(DriverInput {
        name: "loopback-stress".into(),
        sni: "consumer-masque.cloudflareclient.com".into(),
        identity: fixture.client_identity.clone(),
        pin: fixture.pin(),
        socket: super::driver::MasqueSocket::Io { io: Box::new(io) },
        peer: fixture.endpoint,
        src_v4: Some(CLIENT_INNER),
        src_v6: None,
        inner_mtu: 1280,
        handshake_deadline: StdInstant::now() + Duration::from_secs(8),
        tcp_socket_buf: 64 * 1024,
        congestion_control: None,
    })
    .expect("driver construction");

    // Reach Ready first: bind and echo once.
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    let conn = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("udp bind succeeds");
    let target = SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT);
    conn.write_packet(b"pre-block", &target)
        .await
        .expect("write");
    let mut buf = [0u8; 64];
    tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut buf))
        .await
        .expect("pre-block echo")
        .expect("read");

    // Wedge the endpoint. Under sustained RX flood + a full write pipe:
    // command pressure must still be answered — UDP binds are local
    // admissions, so their replies prove the mailbox rounds and pass
    // structure survive.
    blocked.store(true, Ordering::Relaxed);
    for i in 0..4u8 {
        let (reply, answer) = oneshot::channel();
        tx.send(MasqueMsg::UdpBind {
            has_v4: true,
            has_v6: false,
            reply,
        })
        .await
        .expect("mailbox open");
        tokio::time::timeout(Duration::from_secs(5), answer)
            .await
            .unwrap_or_else(|_| panic!("command {i} answered under blocked TX"))
            .expect("reply channel")
            .expect("bind succeeds under pressure");
    }

    // Queue the ordering probe through the block: ten datagrams whose
    // echo sequence must come back in exact FIFO order — the TX queue
    // head is retried, never dropped or reordered.
    for i in 0..10u8 {
        conn.write_packet(&[b's', i], &target)
            .await
            .expect("write during block");
    }
    // Hold the wedge long enough that starved timers would cost the
    // session, then release.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        verdict.class(),
        ExitClass::Running,
        "the session must survive the pressure window"
    );
    blocked.store(false, Ordering::Relaxed);

    for i in 0..10u8 {
        let (n, _) = tokio::time::timeout(Duration::from_secs(8), conn.read_packet(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("echo {i} arrives after release"))
            .expect("read");
        assert_eq!(&buf[..n], &[b's', i], "FIFO head-retry order at {i}");
    }

    assert_eq!(verdict.class(), ExitClass::Running);
    tx.send(MasqueMsg::Shutdown).await.ok();
    fixture.server.abort();
}

async fn await_terminal_prompt(verdict: &super::driver::ExitVerdict) -> ExitClass {
    tokio::time::timeout(Duration::from_millis(750), async {
        loop {
            let class = verdict.class();
            if class != ExitClass::Running {
                return class;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("malformed CONNECT status must terminate recognition promptly")
}

/// RFC 9112/9114 status grammar is part of the CONNECT gate: success-looking
/// duplicates and overlong digit strings must never reach Advertising.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_success_statuses_are_incompatible_before_advertising() {
    for behavior in [
        Behavior {
            duplicate_connect_status: true,
            ..Behavior::default()
        },
        Behavior {
            connect_status_bytes: Some("0200"),
            ..Behavior::default()
        },
    ] {
        let fixture = start_fixture_with(behavior).await;
        let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
        assert_eq!(
            await_terminal_prompt(&verdict).await,
            ExitClass::Incompatible
        );
        assert!(
            !verdict.was_ready(),
            "malformed status must never publish Ready"
        );
        fixture.server.abort();
    }
}

/// Validation precedes informational-response branching: even a duplicate
/// 103 is malformed rather than permission to wait for the final response.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_informational_status_is_incompatible() {
    let fixture = start_fixture_with(Behavior {
        informational_status_bytes: Some("103"),
        duplicate_informational_status: true,
        ..Behavior::default()
    })
    .await;
    let (_tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    assert_eq!(
        await_terminal_prompt(&verdict).await,
        ExitClass::Incompatible
    );
    assert!(!verdict.was_ready());
    fixture.server.abort();
}

/// A valid informational response is not final: the driver remains in
/// AwaitResponse, accepts the final 2xx that follows and reaches Ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_informational_response_precedes_final_ready() {
    let fixture = start_fixture_with(Behavior {
        informational_status_bytes: Some("103"),
        connect_status: 299,
        ..Behavior::default()
    })
    .await;
    let (tx, verdict) = spawn_test_driver_verdict(&fixture).await;
    let (reply, answer) = oneshot::channel();
    tx.send(MasqueMsg::UdpBind {
        has_v4: true,
        has_v6: false,
        reply,
    })
    .await
    .expect("mailbox open");
    tokio::time::timeout(Duration::from_secs(5), answer)
        .await
        .expect("bind reply")
        .expect("reply channel")
        .expect("valid 103 then final 299 must reach Ready");
    assert!(verdict.is_ready());
    tx.send(MasqueMsg::Shutdown).await.ok();
    fixture.server.abort();
}

// ── §4 typed failure classification (P1-6) ──

async fn adapter_dial_error(adapter: &MasqueAdapter) -> meow_common::MeowError {
    let meta = tcp_metadata(SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT));
    match adapter.dial_tcp(&meta).await {
        Err(e) => e,
        Ok(_) => panic!("dial must fail against the rejecting peer"),
    }
}

/// 401/403/407 are proxy authentication — deterministic terminal,
/// cached until reset: the second dial inside the window fails fast
/// with the same typed result and never spawns another attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_statuses_are_typed_terminal_and_cached() {
    for status in [401u16, 403, 407] {
        let fixture = start_fixture_with(Behavior {
            connect_status: status,
            ..Behavior::default()
        })
        .await;
        let adapter = MasqueAdapter::new(fixture_config(&fixture, &format!("t{status}")));
        let first = adapter_dial_error(&adapter).await;
        assert!(
            matches!(first, meow_common::MeowError::ProxyAuthFailed),
            "status {status} must surface ProxyAuthFailed, got {first:?}"
        );
        let attempts = fixture.capture.lock().unwrap().source_ports.len();
        let second = adapter_dial_error(&adapter).await;
        assert!(
            matches!(second, meow_common::MeowError::ProxyAuthFailed),
            "status {status}: the cached result must keep the typed auth failure, got {second:?}"
        );
        assert_eq!(
            fixture.capture.lock().unwrap().source_ports.len(),
            attempts,
            "status {status}: a cached terminal failure must not spawn a second attempt"
        );
        fixture.server.abort();
    }
}

/// 503 is the network backoff class — also cached inside its window —
/// while 404/405/501-class deterministic rejections are terminal; both
/// must surface as typed adapter errors rather than opaque strings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_503_backoff_and_501_terminal_are_cached() {
    for status in [503u16, 501] {
        let fixture = start_fixture_with(Behavior {
            connect_status: status,
            ..Behavior::default()
        })
        .await;
        let adapter = MasqueAdapter::new(fixture_config(&fixture, "t5xx"));
        let first = adapter_dial_error(&adapter).await;
        assert!(
            matches!(first, meow_common::MeowError::HttpConnectFailed(s) if s == status),
            "status {status} must survive as HttpConnectFailed, got {first:?}"
        );
        let attempts = fixture.capture.lock().unwrap().source_ports.len();
        let second = adapter_dial_error(&adapter).await;
        assert!(
            matches!(second, meow_common::MeowError::HttpConnectFailed(s) if s == status),
            "status {status}: the cached result must preserve the typed status, got {second:?}"
        );
        assert_eq!(
            fixture.capture.lock().unwrap().source_ports.len(),
            attempts,
            "status {status}: the cached typed result must suppress respawn inside its cache window"
        );

        // Past the one-second network backoff the two classes part:
        // 503 must redial (and fail again), while deterministic 501 is
        // still the same terminal record and must not touch the wire.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let third = adapter_dial_error(&adapter).await;
        let after_window = fixture.capture.lock().unwrap().source_ports.len();
        if status == 503 {
            assert!(
                after_window > attempts,
                "503's backoff expiry must permit a fresh connection attempt"
            );
            // The fixture accepts the replacement Initial on a fresh
            // source port, so the post-backoff attempt reaches HTTP again.
            // A fresh typed 503 (with an increased wire-attempt count) is
            // distinct from replaying the expired cache entry inside the
            // backoff window.
            assert!(
                matches!(third, meow_common::MeowError::HttpConnectFailed(503)),
                "503's fresh post-backoff attempt must reach HTTP again, got {third:?}"
            );
        } else {
            assert!(
                matches!(third, meow_common::MeowError::HttpConnectFailed(501)),
                "501 must remain the typed terminal cache entry, got {third:?}"
            );
            assert_eq!(
                after_window, attempts,
                "501 is deterministic terminal: backoff expiry must not uncache it"
            );
        }
        fixture.server.abort();
    }
}

/// Spec §4: 429/non-deterministic 5xx are backoff-class, but they are
/// still definitive server responses. They must not be treated as an
/// endpoint-address failure that legitimizes trying the next resolved
/// address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_429_and_503_do_not_fall_back_to_second_endpoint() {
    use meow_common::HostResolver;

    struct TwoEndpointResolver;
    #[async_trait::async_trait]
    impl HostResolver for TwoEndpointResolver {
        async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
        async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ])
        }
    }

    for status in [429u16, 503] {
        let first = start_fixture_with(Behavior {
            connect_status: status,
            ..Behavior::default()
        })
        .await;
        let port = first.endpoint.port();
        let second = start_fixture_on(
            Behavior::default(),
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port),
        )
        .await;
        let mut config = fixture_config(&first, "no-http-fallback");
        config.server = "endpoint.example".into();
        let adapter = MasqueAdapter::new(config).with_resolver(Arc::new(TwoEndpointResolver));

        let err = adapter_dial_error(&adapter).await;
        assert!(
            matches!(err, meow_common::MeowError::HttpConnectFailed(s) if s == status),
            "status {status} must remain typed, got {err:?}"
        );
        assert!(
            !first.capture.lock().unwrap().source_ports.is_empty(),
            "status {status}: the first endpoint must have received the attempt"
        );
        assert!(
            second.capture.lock().unwrap().source_ports.is_empty(),
            "status {status}: a definitive server response must not fall back to endpoint two"
        );
        first.server.abort();
        second.server.abort();
    }
}

/// Concurrent same-generation dials share the whole establishment
/// round's final typed result: one connection attempt, and both waiters
/// observe the same `HttpConnectFailed` instead of whichever partial
/// candidate error happened to land first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_same_generation_dials_share_typed_round_result() {
    let fixture = start_fixture_with(Behavior {
        connect_status: 501,
        ..Behavior::default()
    })
    .await;
    struct GatedEndpointResolver {
        release: std::sync::Arc<tokio::sync::Notify>,
        ip: IpAddr,
    }
    #[async_trait::async_trait]
    impl meow_common::HostResolver for GatedEndpointResolver {
        async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
            Ok(self.ip)
        }
        async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            self.release.notified().await;
            Ok(vec![self.ip])
        }
    }

    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let mut config = fixture_config(&fixture, "shared-round");
    config.server = "endpoint.example".into();
    let adapter = std::sync::Arc::new(MasqueAdapter::new(config).with_resolver(
        std::sync::Arc::new(GatedEndpointResolver {
            release: std::sync::Arc::clone(&release),
            ip: fixture.endpoint.ip(),
        }),
    ));
    let meta = tcp_metadata(SocketAddr::new(IpAddr::V4(SERVER_INNER), ECHO_PORT));
    let a = {
        let adapter = std::sync::Arc::clone(&adapter);
        let meta = meta.clone();
        tokio::spawn(async move { adapter.dial_tcp(&meta).await })
    };
    // Deterministic interleaving: the owner is parked inside preparation,
    // so the second dial can only join its registered round. Release the
    // preparation gate only after that waiter exists.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let b = {
        let adapter = std::sync::Arc::clone(&adapter);
        tokio::spawn(async move { adapter.dial_tcp(&meta).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        fixture.capture.lock().unwrap().source_ports.is_empty(),
        "the preparation gate must hold before either dial reaches the wire"
    );
    release.notify_waiters();
    let Err(ra) = a.await.expect("first waiter joins") else {
        panic!("first waiter must fail")
    };
    let Err(rb) = b.await.expect("second waiter joins") else {
        panic!("second waiter must fail")
    };
    assert!(
        matches!(ra, meow_common::MeowError::HttpConnectFailed(501)),
        "first waiter must see the typed final status, got {ra:?}"
    );
    assert!(
        matches!(rb, meow_common::MeowError::HttpConnectFailed(501)),
        "second waiter must share the same typed final status, got {rb:?}"
    );
    assert_eq!(
        fixture.capture.lock().unwrap().source_ports.len(),
        1,
        "same-generation waiters must share exactly one establishment round"
    );
    fixture.server.abort();
}

macro_rules! test_tracked_socket_io {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl crate::dialer::TrackedSocketIo for $ty {
                fn tracked_write_capability(&self) -> bool { true }
            }
        )+
    };
}

test_tracked_socket_io!(ThrottledIo);

#[cfg(unix)]
test_tracked_socket_io!(StoppedWriteSocket, StoppedWriteReadErrorSocket);

#[cfg(any(unix, windows))]
test_tracked_socket_io!(SizeRejectingIo);
