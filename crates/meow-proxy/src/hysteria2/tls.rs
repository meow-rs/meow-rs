//! quiche QUIC configuration for the hysteria2 client, built on BoringSSL.
//!
//! quiche links the same vendored BoringSSL as `meow-transport` (via the
//! `boring` crate), so this reuses `boring::ssl::SslContextBuilder` for the
//! server-certificate trust decision — a SHA-256 leaf pin, `insecure` (no
//! verification), or normal chain and hostname validation against the Mozilla
//! CA bundle — and hands the builder to quiche.

use super::{Config, Error, Result};
use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode};
use boring::x509::X509StoreContextRef;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::time::Duration;

const ALPN_H3: &[u8] = b"h3";
/// Initial windows, as Hysteria's client (8 MiB stream, 20 MiB connection).
const STREAM_RECEIVE_WINDOW: u64 = 8 * 1024 * 1024;
const CONN_RECEIVE_WINDOW: u64 = STREAM_RECEIVE_WINDOW * 5 / 2;
/// quiche's auto-tuning ceilings.
const MAX_STREAM_WINDOW: u64 = 16 * 1024 * 1024;
const MAX_CONN_WINDOW: u64 = 24 * 1024 * 1024;
const MAX_CONFIGURED_STREAM_WINDOW: u64 = 32 * 1024 * 1024;
const MAX_CONFIGURED_CONN_WINDOW: u64 = 64 * 1024 * 1024;
/// Floor of the memory-scaled connection ceiling.
const MIN_AUTO_CONN_WINDOW: u64 = 4 * 1024 * 1024;
const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_STREAMS: u64 = 1024;
const DGRAM_QUEUE_LEN: usize = 1024;
/// quic-go's ceiling (1500 − IPv6 40 − UDP 8); PMTUD finds the path's.
pub(super) const MAX_SEND_UDP_PAYLOAD: usize = 1452;

/// Flow-control windows in effect, bytes.
#[derive(Debug, PartialEq, Eq)]
struct Windows {
    initial_stream: u64,
    max_stream: u64,
    initial_conn: u64,
    max_conn: u64,
}

/// The configured windows, defaults filled in. Unset, the connection ceiling
/// scales with RAM (MemTotal / 16, 4..=24 MiB — the crossover is 384 MB of
/// total RAM): a client reading slower than the server sends parks a whole
/// window in this process, and the stock 20-24 MiB per connection is a third
/// of a 64 MB router (meow-openwrt; tunbench, 20 Mbit/s client: 29-33 MB
/// anon). Initials never exceed their ceilings.
///
/// `max_stream` defaults to `min(16 MiB, max_conn)` — mihomo advertises the
/// independent 16 MiB, but a stream can never outrun the connection credit
/// anyway, so clamping the advertised window is functionally equivalent and
/// keeps the QUIC `conn ≥ stream` invariant explicit.
fn resolve_windows(cfg: super::ReceiveWindows, mem_total: Option<u64>) -> Windows {
    let auto_conn = mem_total.map_or(MAX_CONN_WINDOW, |m| {
        (m / 16).clamp(MIN_AUTO_CONN_WINDOW, MAX_CONN_WINDOW)
    });
    if cfg.max_conn.is_none() && auto_conn < MAX_CONN_WINDOW {
        tracing::debug!(
            "hysteria2: RAM-scaled connection window ceiling: {} MiB",
            auto_conn / (1024 * 1024)
        );
    }
    let max_conn = cfg
        .max_conn
        .map_or(auto_conn, |v| v.min(MAX_CONFIGURED_CONN_WINDOW));
    let max_stream = cfg
        .max_stream
        .map_or(MAX_STREAM_WINDOW, |v| v.min(MAX_CONFIGURED_STREAM_WINDOW))
        .min(max_conn);
    Windows {
        initial_stream: cfg
            .initial_stream
            .unwrap_or(STREAM_RECEIVE_WINDOW)
            .min(max_stream),
        max_stream,
        initial_conn: cfg
            .initial_conn
            .unwrap_or(CONN_RECEIVE_WINDOW)
            .min(max_conn),
        max_conn,
    }
}

/// `MemTotal` in bytes, read once (Linux; `None` elsewhere). Deliberately
/// the host's physical RAM, not the cgroup limit: physical RAM is static
/// and explicit config overrides the scaling, so a container seeing more
/// than its cgroup allowance keeps the stock windows rather than guessing
/// at quota files that vary by runtime.
fn mem_total() -> Option<u64> {
    static MEM: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *MEM.get_or_init(|| {
        let s = std::fs::read_to_string("/proc/meminfo").ok()?;
        let kb: u64 = s
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))?
            .trim()
            .trim_end_matches("kB")
            .trim()
            .parse()
            .ok()?;
        Some(kb.saturating_mul(1024))
    })
}

/// Parse an IP literal from a TLS server name (accepting optional IPv6
/// brackets such as `[::1]`).
pub(super) fn parse_ip_literal(name: &str) -> Option<IpAddr> {
    let bare = name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(name);
    bare.parse().ok()
}

/// Build a client `quiche::Config` for the given hysteria2 config.
///
/// When `verify_ip` is `Some(ip)`, the caller omits TLS SNI from
/// `quiche::connect` (RFC 6066 §3 forbids IP literals in SNI) and WebPKI mode
/// pins `set_ip(ip)` on the verify store so BoringSSL matches the certificate's
/// `iPAddress` SAN.
pub(super) fn build_quiche_config(
    config: &Config,
    verify_ip: Option<IpAddr>,
) -> Result<quiche::Config> {
    build_quiche_config_inner(config, verify_ip, &[])
}

fn build_quiche_config_inner(
    config: &Config,
    verify_ip: Option<IpAddr>,
    extra_roots: &[&boring::x509::X509],
) -> Result<quiche::Config> {
    let mut ssl = SslContextBuilder::new(SslMethod::tls())
        .map_err(|e| Error::tls(format!("boring SslContextBuilder: {e}")))?;

    let pin = parse_sha256_pin(&config.pin_sha256)?;
    match server_cert_verifier(config.insecure, pin) {
        CertVerifier::Pin(expected) => {
            ssl.set_verify_callback(SslVerifyMode::PEER, move |_preverify_ok, ctx| {
                leaf_matches_pin(ctx, &expected)
            });
        }
        CertVerifier::Insecure => ssl.set_verify(SslVerifyMode::NONE),
        CertVerifier::WebPki => {
            seed_roots(&mut ssl, verify_ip, extra_roots)?;
            ssl.set_verify_callback(
                SslVerifyMode::PEER,
                meow_transport::tls::distrust::verify_callback,
            );
        }
    }

    // For a DNS name, quiche installs the SNI as the verify-param hostname per
    // connection and only touches the verify mode through `verify_peer`, which
    // the client never calls, so the choice above is what BoringSSL enforces.
    // For an IP literal, `quiche::connect` receives `None` and `seed_roots`
    // pins `set_ip` on the store so BoringSSL verifies the `iPAddress` SAN.
    let mut quic = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl)
        .map_err(|e| Error::tls(format!("quiche config: {e}")))?;

    quic.set_application_protos(&[ALPN_H3])
        .map_err(|e| Error::tls(format!("quiche alpn: {e}")))?;
    quic.set_max_idle_timeout(u64::try_from(MAX_IDLE_TIMEOUT.as_millis()).unwrap_or(u64::MAX));
    let w = resolve_windows(config.windows, mem_total());
    quic.set_initial_max_data(w.initial_conn);
    quic.set_max_connection_window(w.max_conn);
    quic.set_initial_max_stream_data_bidi_local(w.initial_stream);
    quic.set_initial_max_stream_data_bidi_remote(w.initial_stream);
    quic.set_initial_max_stream_data_uni(w.initial_stream);
    quic.set_max_stream_window(w.max_stream);
    quic.set_initial_max_streams_bidi(MAX_CONCURRENT_STREAMS);
    quic.set_initial_max_streams_uni(MAX_CONCURRENT_STREAMS);
    // hysteria2 disables the QUIC bit greasing.
    quic.grease(false);
    // UDP relay rides QUIC datagrams.
    quic.enable_dgram(true, DGRAM_QUEUE_LEN, DGRAM_QUEUE_LEN);
    // Hysteria 2 clients run BBR or, with a bandwidth set, Brutal —
    // which quiche lacks, so meow always runs BBRv2, never a
    // loss-driven CC: quiche's default CUBIC collapses its window on
    // the datagram loss a saturated UDP relay sees, and the upload rate
    // with it (OpenWrt TUN benchmark: 0.4 Mbit/s at 300 Mbit/s offered).
    quic.set_cc_algorithm(quiche::CongestionControlAlgorithm::Bbr2Gcongestion);
    // quiche sends 1200-byte packets by default: a 1200-byte UDP payload
    // plus the Hysteria 2 header then no longer fits one DATAGRAM frame and
    // goes out as two fragments — twice the packets, and a lost half drops
    // the whole datagram at the server's defragger. quic-go (Hysteria,
    // mihomo) grows to 1452 with DPLPMTUD; do the same, probing so a
    // smaller path MTU (PPPoE + IPv6) is found rather than black-holed.
    // Subtract Salamander's 8-byte salt when obfs is active so wire datagrams stay <= 1452 B.
    let max_send = if config.obfs.is_some() {
        MAX_SEND_UDP_PAYLOAD.saturating_sub(super::obfs::SALAMANDER_SALT_LEN)
    } else {
        MAX_SEND_UDP_PAYLOAD
    };
    quic.set_max_send_udp_payload_size(max_send);
    quic.discover_pmtu(true);

    Ok(quic)
}

/// How the server certificate is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertVerifier {
    /// Trust exactly the certificate whose DER SHA-256 digest matches.
    Pin([u8; 32]),
    /// `skip-cert-verify` without a pin: accept anything.
    Insecure,
    /// Chain and hostname validation against the bundled Mozilla roots.
    WebPki,
}

/// Pick the certificate verifier for a client config.
///
/// A configured fingerprint remains mandatory even when `insecure` is set.
///
/// A leaf pin replaces chain and hostname validation in meow-rs, matching
/// mihomo's leaf-fingerprint path and allowing self-signed certificates.
/// Hysteria's CLI differs: its pin is an additional leaf check, while its
/// `insecure` setting independently controls chain and hostname validation.
fn server_cert_verifier(insecure: bool, pin: Option<[u8; 32]>) -> CertVerifier {
    match (pin, insecure) {
        (Some(expected), _) => CertVerifier::Pin(expected),
        (None, true) => CertVerifier::Insecure,
        (None, false) => CertVerifier::WebPki,
    }
}

/// BoringSSL verify callback for a leaf pin (`fingerprint` / `pin-sha256`).
///
/// BoringSSL invokes the callback once per chain position and once per
/// verification error, passing its own verdict as `preverify_ok`. That verdict
/// is ignored: a pinned self-signed certificate fails chain building, and the
/// SNI need not match either. Positions above the leaf are accepted so
/// verification reaches depth 0, where only the end-entity digest decides.
/// Unrelated certificates appended to the chain therefore cannot satisfy the
/// pin. Possession of the private key is still proven: BoringSSL checks the
/// `CertificateVerify` signature independently of this callback.
fn leaf_matches_pin(ctx: &mut X509StoreContextRef, expected: &[u8; 32]) -> bool {
    if ctx.error_depth() != 0 {
        return true;
    }
    let leaf = ctx
        .chain()
        .and_then(|chain| chain.get(0))
        .or_else(|| ctx.current_cert());
    let Some(leaf) = leaf else {
        return false;
    };
    let Ok(der) = leaf.to_der() else {
        return false;
    };
    Sha256::digest(&der).as_slice() == expected
}

/// Seed the BoringSSL verify store with the Mozilla CA bundle. The default
/// store is empty. A context is built per QUIC connection, so the roots come
/// pre-parsed and shared (`meow_transport::tls::mozilla_roots`): parsing
/// ~120 certificates each time cost CPU per connect and kept a private copy
/// alive with every connection.
fn seed_roots(
    ssl: &mut SslContextBuilder,
    verify_ip: Option<IpAddr>,
    extra_roots: &[&boring::x509::X509],
) -> Result<()> {
    let mut store = boring::x509::store::X509StoreBuilder::new()
        .map_err(|e| Error::tls(format!("X509StoreBuilder: {e}")))?;
    for x509 in meow_transport::tls::mozilla_roots() {
        store
            .add_cert(x509.clone())
            .map_err(|e| Error::tls(format!("root store add_cert: {e}")))?;
    }
    for x509 in extra_roots {
        store
            .add_cert((*x509).clone())
            .map_err(|e| Error::tls(format!("extra root add_cert: {e}")))?;
    }
    if let Some(ip) = verify_ip {
        store
            .verify_param_mut()
            .set_ip(ip)
            .map_err(|e| Error::tls(format!("verify IP {ip}: {e}")))?;
    }
    ssl.set_cert_store_builder(store);
    Ok(())
}

fn parse_sha256_pin(raw: &str) -> Result<Option<[u8; 32]>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let without_prefix = ["sha256 fingerprint=", "sha256=", "sha256:"]
        .into_iter()
        .find_map(|prefix| {
            raw.get(..prefix.len())
                .filter(|head| head.eq_ignore_ascii_case(prefix))
                .map(|_| raw[prefix.len()..].trim())
        })
        .unwrap_or(raw);
    let normalized: String = without_prefix
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':')
        .flat_map(char::to_lowercase)
        .collect();
    if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::config(
            "pin-sha256/fingerprint must be a SHA-256 hex digest",
        ));
    }
    let decoded = hex::decode(normalized)
        .map_err(|e| Error::config(format!("invalid SHA-256 fingerprint: {e}")))?;
    let mut pin = [0u8; 32];
    pin.copy_from_slice(&decoded);
    Ok(Some(pin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::pkey::{PKey, Private};
    use boring::x509::X509;
    use tokio::net::UdpSocket;

    #[test]
    fn parses_sha256_pin_variants() {
        let raw = "sha256=AA:BB cc";
        let mut padded = String::from(raw);
        padded.push_str(&"00".repeat(29));
        let pin = parse_sha256_pin(&padded).unwrap().unwrap();
        assert_eq!(pin[0], 0xaa);
        assert_eq!(pin[1], 0xbb);
        assert_eq!(pin[2], 0xcc);
    }

    #[test]
    fn rejects_invalid_sha256_pin() {
        assert!(parse_sha256_pin("abc").is_err());
    }

    #[test]
    fn builds_config_for_insecure() {
        let cfg = Config {
            insecure: true,
            ..Config::default()
        };
        assert!(build_quiche_config(&cfg, None).is_ok());
    }

    /// `skip-cert-verify: true` alongside a `fingerprint` used to win, quietly
    /// turning a pinned config into an unauthenticated one. The stricter
    /// setting must survive (mihomo applies the pin last, for the same reason).
    #[test]
    fn a_pin_overrides_skip_cert_verify() {
        assert_eq!(
            server_cert_verifier(true, Some([0x22; 32])),
            CertVerifier::Pin([0x22; 32])
        );
        assert_eq!(
            server_cert_verifier(false, Some([0x22; 32])),
            CertVerifier::Pin([0x22; 32])
        );
    }

    #[test]
    fn skip_cert_verify_without_a_pin_accepts_anything() {
        assert_eq!(server_cert_verifier(true, None), CertVerifier::Insecure);
    }

    #[test]
    fn windows_scale_with_ram_unless_configured() {
        const M: u64 = 1024 * 1024;
        let auto = |mem| resolve_windows(super::super::ReceiveWindows::default(), mem);
        // 64 MB router: 4 MiB ceiling, initials clamped under it.
        assert_eq!(
            auto(Some(64 * M)),
            Windows {
                initial_stream: 4 * M,
                max_stream: 4 * M,
                initial_conn: 4 * M,
                max_conn: 4 * M
            }
        );
        // 128 MB: 8 MiB.
        assert_eq!(auto(Some(128 * M)).max_conn, 8 * M);
        // Plenty of RAM / unknown: the stock windows.
        for mem in [Some(4096 * M), None] {
            assert_eq!(
                auto(mem),
                Windows {
                    initial_stream: 8 * M,
                    max_stream: 16 * M,
                    initial_conn: 20 * M,
                    max_conn: 24 * M
                }
            );
        }
        // Configured values win over the RAM scaling.
        let cfg = super::super::ReceiveWindows {
            max_conn: Some(32 * M),
            initial_stream: Some(M),
            ..Default::default()
        };
        let w = resolve_windows(cfg, Some(64 * M));
        assert_eq!(
            (w.initial_stream, w.max_stream, w.max_conn),
            (M, 16 * M, 32 * M)
        );
        // An explicit max_stream above max_conn clamps to the ceiling —
        // the advertised conn ≥ stream invariant holds either way.
        let cfg = super::super::ReceiveWindows {
            max_stream: Some(20 * M),
            max_conn: Some(4 * M),
            ..Default::default()
        };
        let w = resolve_windows(cfg, None);
        assert_eq!(w.max_stream, 4 * M);
        assert_eq!(w.initial_stream, 4 * M);

        // Huge untrusted window values clamp to hard ceilings.
        let huge = super::super::ReceiveWindows {
            initial_stream: Some(u64::MAX),
            max_stream: Some(u64::MAX),
            initial_conn: Some(u64::MAX),
            max_conn: Some(u64::MAX),
        };
        let clamped = resolve_windows(huge, Some(64 * M));
        assert_eq!(clamped.max_conn, MAX_CONFIGURED_CONN_WINDOW);
        assert_eq!(clamped.max_stream, MAX_CONFIGURED_STREAM_WINDOW);
    }

    #[test]
    fn plain_config_keeps_the_webpki_roots() {
        assert_eq!(server_cert_verifier(false, None), CertVerifier::WebPki);
    }

    /// A self-signed certificate and its `fingerprint`, as a hysteria2 server
    /// set up by the upstream install script would present.
    struct SelfSigned {
        cert: X509,
        key: PKey<Private>,
        pin: String,
    }

    fn self_signed(name: &str) -> SelfSigned {
        let ck = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
        SelfSigned {
            cert: X509::from_der(ck.cert.der()).unwrap(),
            key: PKey::private_key_from_der(&ck.key_pair.serialize_der()).unwrap(),
            pin: hex::encode(Sha256::digest(ck.cert.der())),
        }
    }

    /// Server TLS context presenting `leaf`, optionally with an unrelated
    /// certificate appended to the chain.
    fn server_ssl(leaf: &SelfSigned, appended: Option<&SelfSigned>) -> SslContextBuilder {
        let mut ssl = SslContextBuilder::new(SslMethod::tls()).unwrap();
        ssl.set_certificate(&leaf.cert).unwrap();
        ssl.set_private_key(&leaf.key).unwrap();
        if let Some(extra) = appended {
            ssl.add_extra_chain_cert(extra.cert.clone()).unwrap();
        }
        ssl
    }

    fn client_config(server_name: &str, insecure: bool, pin: &str) -> Config {
        Config {
            server_name: server_name.into(),
            insecure,
            pin_sha256: pin.into(),
            ..Config::default()
        }
    }

    async fn flush(
        conn: &mut quiche::Connection,
        socket: &UdpSocket,
    ) -> std::result::Result<(), String> {
        let mut out = [0u8; 1500];
        loop {
            match conn.send(&mut out) {
                Ok((n, info)) => {
                    socket
                        .send_to(&out[..n], info.to)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                Err(quiche::Error::Done) => return Ok(()),
                Err(e) => return Err(format!("send: {e}")),
            }
        }
    }

    /// Drive a real QUIC handshake between the production client config and a
    /// local quiche server presenting `server_ssl`'s certificate. Returns the
    /// client's verdict: the whole BoringSSL path (certificate *and*
    /// `CertificateVerify` signature), not just the digest comparison.
    async fn handshake(
        client_cfg: &Config,
        server_ssl: SslContextBuilder,
    ) -> std::result::Result<(), String> {
        handshake_with_roots(client_cfg, server_ssl, &[]).await
    }

    async fn handshake_with_roots(
        client_cfg: &Config,
        server_ssl: SslContextBuilder,
        extra_roots: &[&X509],
    ) -> std::result::Result<(), String> {
        tokio::time::timeout(
            Duration::from_secs(10),
            handshake_inner(client_cfg, server_ssl, extra_roots),
        )
        .await
        .map_err(|_| "local QUIC handshake must finish".to_string())?
    }

    async fn handshake_inner(
        client_cfg: &Config,
        server_ssl: SslContextBuilder,
        extra_roots: &[&X509],
    ) -> std::result::Result<(), String> {
        let mut server_config =
            quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, server_ssl)
                .map_err(|e| e.to_string())?;
        server_config.set_application_protos(&[ALPN_H3]).unwrap();
        server_config.set_max_idle_timeout(5_000);
        server_config.set_initial_max_data(1 << 20);
        server_config.set_initial_max_streams_bidi(16);
        server_config.set_initial_max_streams_uni(16);
        server_config.set_initial_max_stream_data_bidi_remote(64 * 1024);
        server_config.set_initial_max_stream_data_uni(64 * 1024);

        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        let verify_ip = parse_ip_literal(&client_cfg.server_name);
        let mut client_config = build_quiche_config_inner(client_cfg, verify_ip, extra_roots)
            .map_err(|e| e.to_string())?;
        let scid = quiche::ConnectionId::from_ref(&[7u8; quiche::MAX_CONN_ID_LEN]);
        let quiche_sni = if verify_ip.is_some() {
            None
        } else {
            Some(client_cfg.server_name.as_str())
        };
        let mut client = quiche::connect(
            quiche_sni,
            &scid,
            client_addr,
            server_addr,
            &mut client_config,
        )
        .map_err(|e| e.to_string())?;
        let mut server: Option<quiche::Connection> = None;
        let mut sbuf = [0u8; 65535];
        let mut cbuf = [0u8; 65535];

        loop {
            flush(&mut client, &client_sock).await?;
            if let Some(conn) = server.as_mut() {
                flush(conn, &server_sock).await?;
            }
            if client.is_established() {
                return Ok(());
            }
            if client.is_closed() || client.local_error().is_some() || client.peer_error().is_some()
            {
                return Err(format!(
                    "client closed: local={:?} peer={:?}",
                    client.local_error(),
                    client.peer_error()
                ));
            }
            let wait = client
                .timeout()
                .into_iter()
                .chain(server.as_ref().and_then(quiche::Connection::timeout))
                .min()
                .unwrap_or(Duration::from_millis(100));
            tokio::select! {
                r = server_sock.recv_from(&mut sbuf) => {
                    let (n, from) = r.map_err(|e| e.to_string())?;
                    if server.is_none() {
                        let hdr = quiche::Header::from_slice(&mut sbuf[..n], quiche::MAX_CONN_ID_LEN)
                            .map_err(|e| e.to_string())?;
                        let conn = quiche::accept(&hdr.dcid, None, server_addr, from, &mut server_config)
                            .map_err(|e| e.to_string())?;
                        server = Some(conn);
                    }
                    let conn = server.as_mut().unwrap();
                    let _ = conn.recv(&mut sbuf[..n], quiche::RecvInfo { from, to: server_addr });
                }
                r = client_sock.recv_from(&mut cbuf) => {
                    let (n, from) = r.map_err(|e| e.to_string())?;
                    // A rejected certificate surfaces here as `TlsFail` and
                    // sets the client's local error.
                    let _ = client.recv(&mut cbuf[..n], quiche::RecvInfo { from, to: client_addr });
                }
                () = tokio::time::sleep(wait) => {
                    client.on_timeout();
                    if let Some(conn) = server.as_mut() {
                        conn.on_timeout();
                    }
                }
            }
        }
    }

    /// Production `build_quiche_config` never calls `set_curves_list`, and
    /// quiche keeps the BoringSSL context it is given. The handshake must
    /// therefore select X25519MLKEM768. quiche's `Connection` does not
    /// expose the group; the server info callback records it.
    #[tokio::test]
    async fn production_quic_config_negotiates_x25519mlkem768() {
        let server = self_signed("hy2.example");
        let mut ssl = server_ssl(&server, None);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let slot = std::sync::Arc::clone(&seen);
        ssl.set_info_callback(move |ssl, _mode, _value| {
            if let Some(name) = ssl.curve_name() {
                *slot.lock().expect("curve slot") = Some(name.to_owned());
            }
        });
        handshake(&client_config("hy2.example", true, ""), ssl)
            .await
            .expect("production QUIC config must complete");
        assert_eq!(
            seen.lock().expect("curve slot").as_deref(),
            Some("X25519MLKEM768"),
            "quiche must keep BoringSSL's default hybrid group"
        );
    }

    /// The point of pinning: a self-signed server plus the matching
    /// `fingerprint` completes a handshake whatever `skip-cert-verify` says, a
    /// wrong fingerprint aborts it even with `skip-cert-verify`, and without a
    /// pin the two insecure settings keep their usual meaning.
    #[tokio::test]
    async fn production_quic_config_pin_matrix() {
        let server = self_signed("hy2.example");
        for (insecure, pin, expected) in [
            (false, server.pin.clone(), true),
            (true, server.pin.clone(), true),
            (false, "11".repeat(32), false),
            (true, "11".repeat(32), false),
            (false, String::new(), false),
            (true, String::new(), true),
        ] {
            let result = handshake(
                &client_config("hy2.example", insecure, &pin),
                server_ssl(&server, None),
            )
            .await;
            assert_eq!(
                result.is_ok(),
                expected,
                "insecure={insecure}, pin={}, result={result:?}",
                !pin.is_empty()
            );
            if let Err(e) = &result {
                assert!(is_tls_alert(e), "expected a TLS alert, got {e}");
            }
        }
    }

    /// A refused certificate closes the connection with a CRYPTO_ERROR
    /// (0x0100 + the TLS alert), not an application or transport error.
    fn is_tls_alert(err: &str) -> bool {
        err.split("error_code: ")
            .nth(1)
            .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|code| code.parse::<u64>().ok())
            .is_some_and(|code| (0x100..0x200).contains(&code))
    }

    /// The pin is the trust decision: it also replaces hostname validation,
    /// as in mihomo's leaf-fingerprint path.
    #[tokio::test]
    async fn a_pin_replaces_hostname_validation() {
        let server = self_signed("hy2.example");
        handshake(
            &client_config("other.example", false, &server.pin),
            server_ssl(&server, None),
        )
        .await
        .expect("a pinned certificate is trusted regardless of the SNI");
    }

    /// Only the end-entity certificate is compared: an unrelated certificate
    /// appended to the chain cannot satisfy the pin.
    #[tokio::test]
    async fn appending_pinned_certificate_does_not_authenticate_another_leaf() {
        let pinned = self_signed("hy2.example");
        let other = self_signed("hy2.example");
        let result = handshake(
            &client_config("hy2.example", true, &pinned.pin),
            server_ssl(&other, Some(&pinned)),
        )
        .await;
        let err = result.expect_err("an unrelated leaf must be rejected");
        assert!(is_tls_alert(&err), "expected a TLS alert, got {err}");
    }

    /// Bare-IP targets verify against `iPAddress` SANs via `set_ip` (without
    /// sending an invalid IP SNI) and reject mismatched IP SAN certificates.
    #[tokio::test]
    async fn webpki_verifies_ip_literal_san() {
        let matching = self_signed("127.0.0.1");
        handshake_with_roots(
            &client_config("127.0.0.1", false, ""),
            server_ssl(&matching, None),
            &[&matching.cert],
        )
        .await
        .expect("matching iPAddress SAN must succeed");

        let mismatched = self_signed("127.0.0.2");
        let err = handshake_with_roots(
            &client_config("127.0.0.1", false, ""),
            server_ssl(&mismatched, None),
            &[&mismatched.cert],
        )
        .await
        .expect_err("mismatched iPAddress SAN must be rejected");
        assert!(is_tls_alert(&err), "expected a TLS alert, got {err}");
    }
}
