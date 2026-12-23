#![cfg(feature = "tuic")]

//! Real 0-RTT rejection fallback: a minimal in-test quiche TUIC server keeps
//! the same ticket key across two phases but disables early data in phase 2,
//! so the client must send early data, have it rejected, and still complete
//! the request in 1-RTT without falsely reporting early data as used.

use meow_proxy::tuic::{Config, Target, TuicClient, UdpRelayMode};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

const CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIC/TCCAeWgAwIBAgIQQ0Rn0ZYjImv+uyNobQ6+mDANBgkqhkiG9w0BAQsFADAU
MRIwEAYDVQQDEwkxMjcuMC4wLjEwHhcNMjYxMjIzMTI1NTUzWhcNMjcwMTIzMTM1
NTUzWjAUMRIwEAYDVQQDEwkxMjcuMC4wLjEwggEiMA0GCSqGSIb3DQEBAQUAA4IB
DwAwggEKAoIBAQDipW0hYA1B9I8rkL2v5p0CxNoGJRWcWncccob1SnL70Rj8gjdU
vQyTIij56GPaOECjYw709SVILcDRNghASbBLHMO33Tunm8UQbyvxf8xiyDRWO7Cr
5oULTkbIQrbDnDczJwtwTwGuUkyrlkaoE+EmSxE+De/HnWfjRzN/BVD9uYxj3eXs
B9f2OLoW2e7F/TUBc2X04TLoUR/QmzqwUY/AU+RQwohwBZGm3a9gH75mSE1lBgl2
2qFBRZ8ZWCxmy2iqPxiSKibEUBnAP754HKR9K1Lh8ZwqfujGiYq0qSzveEfW94dJ
IgSrjbh7ngha3I5k7Cco4ooWt6CeFZbHk1jZAgMBAAGjSzBJMA4GA1UdDwEB/wQE
AwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAAMBQGA1UdEQQN
MAuCCTEyNy4wLjAuMTANBgkqhkiG9w0BAQsFAAOCAQEAD0oJlgRm8PXnY1HMpio6
hnt1fbWnJfJQe95FdZbxxMbaiZrUTAF4oP/IvMRVdwKFBCEV0lXAHhhv5EVBnyfI
+XxN/x6YnAZQKZVhFZT8KXL9xHTwbDH5SF0DFY9UBY6hcDrxkLIyhY3Clhohca2Y
+161G3AfRkVWMYdDujVT7a95j/5KE0cWEi+5oD8N23YoPIicIAe/JOcLPMhvvi9+
Qarz7T482BB+mvy6L7HS/P113DmOwvpVcUKTOw7QiWVIu+lH2dGnOP/foIrksIv7
oEfA34Hr+v85DKXieLyglbTH93GUB9y+DNNYSTm5KPtnB1EbbXpymHGyncvHofWc
vw==
-----END CERTIFICATE-----
"#;
const KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDipW0hYA1B9I8r
kL2v5p0CxNoGJRWcWncccob1SnL70Rj8gjdUvQyTIij56GPaOECjYw709SVILcDR
NghASbBLHMO33Tunm8UQbyvxf8xiyDRWO7Cr5oULTkbIQrbDnDczJwtwTwGuUkyr
lkaoE+EmSxE+De/HnWfjRzN/BVD9uYxj3eXsB9f2OLoW2e7F/TUBc2X04TLoUR/Q
mzqwUY/AU+RQwohwBZGm3a9gH75mSE1lBgl22qFBRZ8ZWCxmy2iqPxiSKibEUBnA
P754HKR9K1Lh8ZwqfujGiYq0qSzveEfW94dJIgSrjbh7ngha3I5k7Cco4ooWt6Ce
FZbHk1jZAgMBAAECggEAA43YvfO9vkfuZATM7+O1ZZqecqDSC6KHIjz3hp3IWzbA
GUGV4/AwMMrepDozl3OKkliJnpsmuDcjdWrPMVB857vUcKv5W5tmBgGmr9uAFUwS
nTsqMSyxvGfAIc00axfZhvKFshkP3sk8M43TnziElaJxHq1LeJb5NWEWwSPdTV7V
pdzsNyYiSx6n8W16AJmp/nE5gsUHvvDurHIffN0StZIKVP+E2hCC3gAEn4fyQHPh
0uirC/YOHNQwjq8F3wafXqlkI+hfbZIikDo6s1pgBq+UYgFZYywmxTVpw6F4SP78
Af4MapUs1R7GuzFgHLBxRazRk6yrAkBTxhsZibSKkwKBgQDq3Nk1K0vZcukKEUG2
nvqrhWOkYDADhpBNnAlo9sr0DX+todr/FOraNMfuag+BnA85Tnl/bdBLMZI4p7Mo
Eibu/iN68/N6ZchDQ6FHM51ueRGRTK12QjoFV+B2imTc8YCT8FMU48zKMucBB/ZY
d5gtMwz1xbp1fi6dgaOgUBrSuwKBgQD3C0XV4DVR+RLKurw08dxAeMswziyV2AGi
HA8br5JSmg5aWEE5mSOzgc6OIfACGiz0AZoGzVsGs7uGNfcU6JWhSHpF72RZbtsa
ebs0fP+zslg2nS364eHpDAVghzjzFhaKVPrIYJomi2Gg3bhZwf+poPKievv4EbA9
N8crP+07ewKBgEkPaJZMoKzFPU8/bQTFUc83kHaa4XTHUG6EIr0/QIVJCbXWysxd
Em3My4EUBzzXcjjue4czfv9VLVpoeKf3dZsU/a6K4uvpa7HZAPuoR8oM6XUcuD04
ftoYqx/VD2lXyxq6QO4XqyYfTZMZif2dPn6ZCegOmWFhXljq8h61rJJvAoGBAKOX
HWmhjO15aE5DFbphpp4y3yq0fKXFYl99ASwuOVDlnzeIVbjUheWqwaMxKgPaXYY/
QUXb2rk3b6hSOAnqcptYqU+CVQs78282yRba52CRawTPVNFbnwN56F2hbb7bE5YK
6/6gqbN4fO/PovIdGzWy1Llvg0ckP3ZqZ0Nmk6vdAoGAB5QGjENwTYF0UiirmzI4
3wBnd2tDBLneRsIZQcINebngx9HrpAgMfZQblwMVEZWweax1cbzM8lU+THwUbnYA
W7a7cbBh08607JhpD/Zj5okMtBDS9IKAVglNVv8+yijsKZjep+F6BUFuUsCJdoHg
oeOPRKSLfLSmg+ajHfl8SN0=
-----END PRIVATE KEY-----
"#;
const TICKET_KEY: [u8; 48] = [0x42; 48];

fn write_cert_files() -> (TempCertDir, PathBuf, PathBuf) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("meow-tuic-0rtt-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, CERT_PEM).unwrap();
    std::fs::write(&key, KEY_PEM).unwrap();
    (TempCertDir(dir), cert, key)
}

/// Removes the embedded-certificate scratch directory on success or panic.
struct TempCertDir(PathBuf);

impl Drop for TempCertDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn client_config(port: u16) -> Config {
    Config {
        server_addr: format!("127.0.0.1:{port}"),
        server_ip: None,
        server_name: "localhost".into(),
        disable_sni: false,
        uuid: [0x11; 16],
        password: "zero-rtt-test".into(),
        insecure: true,
        alpn: vec![b"h3".to_vec()],
        congestion_control: "cubic".into(),
        udp_relay_mode: UdpRelayMode::Native,
        zero_rtt: true,
        heartbeat_interval: Duration::from_secs(10),
        request_timeout: Duration::from_secs(5),
    }
}

fn server_config(cert: &Path, key: &Path, early_data: bool) -> quiche::Config {
    let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    cfg.load_cert_chain_from_pem_file(cert.to_str().unwrap())
        .unwrap();
    cfg.load_priv_key_from_pem_file(key.to_str().unwrap())
        .unwrap();
    cfg.set_application_protos(&[b"h3"]).unwrap();
    cfg.set_ticket_key(&TICKET_KEY).unwrap();
    cfg.set_initial_max_data(1024 * 1024);
    cfg.set_initial_max_stream_data_bidi_local(256 * 1024);
    cfg.set_initial_max_stream_data_bidi_remote(256 * 1024);
    cfg.set_initial_max_stream_data_uni(256 * 1024);
    cfg.set_initial_max_streams_bidi(16);
    cfg.set_initial_max_streams_uni(16);
    cfg.set_max_idle_timeout(10_000);
    cfg.verify_peer(false);
    if early_data {
        cfg.enable_early_data();
    }
    cfg
}

/// Length of the TUIC Connect frame header (`version`, `cmd`, address, port).
fn connect_header_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 3 {
        return None;
    }
    if buf[0] != 5 || buf[1] != 1 {
        return Some(2);
    }
    match buf[2] {
        0x00 => {
            if buf.len() < 4 {
                None
            } else {
                Some(2 + 1 + 1 + usize::from(buf[3]) + 2)
            }
        }
        0x01 => Some(2 + 1 + 4 + 2),
        0x02 => Some(2 + 1 + 16 + 2),
        _ => Some(2),
    }
}

/// One-connection-at-a-time minimal TUIC server that echoes bytes on every
/// client bidi stream after its Connect header. Returns the bound socket on
/// stop so the next phase can reuse the exact same port.
///
/// `hold_for_zero_rtt` makes the server withhold its handshake response until
/// the client's 0-RTT packet arrives (or a grace period proves it is not
/// coming), so the rejection is genuinely exercised rather than raced.
async fn serve_until_stop(
    socket: UdpSocket,
    mut cfg: quiche::Config,
    hold_for_zero_rtt: bool,
    mut stop: oneshot::Receiver<()>,
) -> (UdpSocket, usize, HashMap<u64, Vec<u8>>) {
    let local = socket.local_addr().unwrap();
    let mut conn: Option<quiche::Connection> = None;
    let mut zero_rtt_packets = 0usize;
    let mut client_uni: HashMap<u64, Vec<u8>> = HashMap::new();
    // bidi stream id -> (received bytes, bytes echoed so far after header)
    let mut streams: HashMap<u64, (Vec<u8>, usize)> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut out = vec![0u8; 65535];
    loop {
        tokio::select! {
            _ = &mut stop => break,
            recv = socket.recv_from(&mut buf) => {
                let Ok((len, from)) = recv else { break };
                let pkt = &mut buf[..len];
                let Ok(hdr) = quiche::Header::from_slice(pkt, quiche::MAX_CONN_ID_LEN) else {
                    continue;
                };
                if hdr.ty == quiche::Type::ZeroRTT {
                    zero_rtt_packets += 1;
                }
                let mut newly_accepted = false;
                if conn.is_none() {
                    if hdr.ty != quiche::Type::Initial {
                        continue;
                    }
                    let scid = hdr.dcid.clone();
                    let Ok(c) = quiche::accept(&scid, None, local, from, &mut cfg) else {
                        continue;
                    };
                    conn = Some(c);
                    newly_accepted = true;
                }
                let Some(conn) = conn.as_mut() else { break };
                let info = quiche::RecvInfo { from, to: local };
                if conn.recv(pkt, info).is_err() {
                    continue;
                }
                if newly_accepted && hold_for_zero_rtt {
                    let grace = tokio::time::Instant::now() + Duration::from_millis(2_000);
                    while zero_rtt_packets == 0 {
                        let remaining =
                            grace.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let Ok(Ok((len, from))) =
                            tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await
                        else {
                            break;
                        };
                        let pkt = &mut buf[..len];
                        let Ok(hdr) =
                            quiche::Header::from_slice(pkt, quiche::MAX_CONN_ID_LEN)
                        else {
                            continue;
                        };
                        let is_zero_rtt = hdr.ty == quiche::Type::ZeroRTT;
                        if is_zero_rtt {
                            zero_rtt_packets += 1;
                        }
                        let info = quiche::RecvInfo { from, to: local };
                        let _ = conn.recv(pkt, info);
                        if is_zero_rtt {
                            break;
                        }
                    }
                }
                let readable: Vec<u64> = conn.readable().collect();
                for id in readable {
                    if (id & 0x3) == 0x2 || (id & 0x3) == 0x3 {
                        let mut data = Vec::new();
                        while let Ok((n, fin)) = conn.stream_recv(id, &mut buf) {
                            if n > 0 {
                                data.extend_from_slice(&buf[..n]);
                            }
                            if n == 0 || fin {
                                break;
                            }
                        }
                        if (id & 0x3) == 0x2 && !data.is_empty() {
                            client_uni.entry(id).or_default().extend_from_slice(&data);
                        }
                        continue;
                    }
                    let entry = streams.entry(id).or_default();
                    while let Ok((n, fin)) = conn.stream_recv(id, &mut buf) {
                        entry.0.extend_from_slice(&buf[..n]);
                        if n == 0 || fin {
                            break;
                        }
                    }
                    if let Some(hlen) = connect_header_len(&entry.0) {
                        let start = hlen + entry.1;
                        if entry.0.len() > start {
                            let data = entry.0[start..].to_vec();
                            if conn.stream_send(id, &data, false).is_ok() {
                                entry.1 += data.len();
                            }
                        }
                    }
                }
                while let Ok((write, _send_info)) = conn.send(&mut out) {
                    let _ = socket.send_to(&out[..write], from).await;
                }
            }
        }
    }
    (socket, zero_rtt_packets, client_uni)
}

async fn echo_once(client: &TuicClient, payload: &[u8]) {
    let target = Target::Ip("127.0.0.1:80".parse().unwrap());
    let mut stream = client.tcp_connect(&target).await.expect("connect");
    stream.write_all(payload).await.expect("write");
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await.expect("read echo");
    assert_eq!(got, payload);
    drop(stream);
}

#[tokio::test]
async fn zero_rtt_rejection_falls_back_to_one_rtt() {
    let (dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();

    // Phase 1: early data enabled, same ticket key; warm a session ticket.
    let (stop_tx, stop_rx) = oneshot::channel();
    let phase1 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, true),
        false,
        stop_rx,
    ));
    // Pool width 2: the first dial fills slot 0 and learns a ticket; the
    // second `tcp_connect` rotates to slot 1 and dials a fresh connection
    // using that cached ticket, which is the path that offers 0-RTT.
    let client = std::sync::Arc::new(TuicClient::new(client_config(port), 2));
    echo_once(&client, b"warm session ticket").await;
    for _ in 0..200 {
        if client.has_cached_session() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        client.has_cached_session(),
        "first connection must cache a TLS session ticket"
    );
    let _ = stop_tx.send(());
    let (socket, _, _) = phase1.await.expect("phase1 server task");

    // Phase 2: same ticket key, early data disabled -> client offers 0-RTT,
    // server rejects it, and the stream must still complete in 1-RTT.
    let (stop_tx, stop_rx) = oneshot::channel();
    let phase2 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, false),
        true,
        stop_rx,
    ));
    echo_once(&client, b"echo after rejected 0-RTT").await;
    assert!(
        !client.last_connection_early_data(),
        "a rejected 0-RTT handshake must not report early data as accepted"
    );
    let _ = stop_tx.send(());
    let (_socket, rejected_zero_rtt_packets, client_uni) =
        phase2.await.expect("phase2 server task");
    assert!(
        rejected_zero_rtt_packets > 0,
        "the client must actually send 0-RTT packets before the server rejects them"
    );
    let auth = client_uni
        .get(&2)
        .expect("Authenticate must own client uni stream 2");
    assert_eq!(&auth[..2], &[5, 0], "stream 2 must be Authenticate");
    assert_eq!(auth.len(), 50);
    drop(_socket);
    drop(dir);
}

#[tokio::test]
async fn quic_udp_queued_in_early_data_waits_after_authenticate() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();

    // Phase 1: warm a ticket that permits 0-RTT.
    let (stop_tx, stop_rx) = oneshot::channel();
    let phase1 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, true),
        false,
        stop_rx,
    ));
    let mut cfg = client_config(port);
    cfg.udp_relay_mode = UdpRelayMode::Quic;
    let client = std::sync::Arc::new(TuicClient::new(cfg, 2));
    echo_once(&client, b"warm ticket for quic udp").await;
    for _ in 0..200 {
        if client.has_cached_session() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.has_cached_session());
    let _ = stop_tx.send(());
    let (socket, _, _) = phase1.await.expect("phase1 server task");

    // Phase 2: the next pooled connection rides 0-RTT; a quic-mode UDP send
    // queued immediately must not allocate/emit a uni stream before auth.
    let (stop_tx, stop_rx) = oneshot::channel();
    let phase2 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, true),
        false,
        stop_rx,
    ));
    let session = client.udp_session().await.expect("udp session");
    let sent = tokio::time::timeout(
        Duration::from_secs(5),
        session.send(
            b"early quic udp",
            &Target::Ip("127.0.0.1:9".parse().unwrap()),
        ),
    )
    .await
    .expect("send must not hang")
    .expect("send accepted");
    assert_eq!(sent, "early quic udp".len());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = stop_tx.send(());
    let (_socket, _, client_uni) = phase2.await.expect("phase2 server task");
    let auth = client_uni
        .get(&2)
        .expect("Authenticate must own client uni stream 2");
    assert_eq!(&auth[..2], &[5, 0], "stream 2 must be Authenticate");
    assert_eq!(auth.len(), 50);
    drop(_socket);
}

#[tokio::test]
async fn self_signed_certificate_is_rejected_unless_insecure() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, false),
        false,
        stop_rx,
    ));
    let mut cfg = client_config(port);
    cfg.insecure = false;
    let client = std::sync::Arc::new(TuicClient::new(cfg, 1));
    let target = Target::Ip("127.0.0.1:80".parse().unwrap());
    let result = tokio::time::timeout(Duration::from_secs(5), client.tcp_connect(&target)).await;
    assert!(
        matches!(result, Ok(Err(_))),
        "self-signed server must fail verification"
    );
    let _ = stop_tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn disable_sni_with_insecure_false_still_skips_verification() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, false),
        false,
        stop_rx,
    ));
    let mut cfg = client_config(port);
    cfg.insecure = false;
    cfg.disable_sni = true;
    let client = std::sync::Arc::new(TuicClient::new(cfg, 1));
    echo_once(&client, b"disable-sni parity").await;
    let _ = stop_tx.send(());
    let _ = server.await;
}
