//! TUIC QUIC/TLS configuration over quiche + BoringSSL.

use super::{Config, Error, Result};
use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode};
use std::net::IpAddr;

/// Largest UDP payload quiche may put in one QUIC packet.
pub(crate) const MAX_SEND_UDP_PAYLOAD: usize = 1452;
const STREAM_RECEIVE_WINDOW: u64 = 8 * 1024 * 1024;
const CONN_RECEIVE_WINDOW: u64 = STREAM_RECEIVE_WINDOW * 5 / 2;
const MAX_STREAM_WINDOW: u64 = 16 * 1024 * 1024;
const MAX_CONN_WINDOW: u64 = 24 * 1024 * 1024;
const MIN_AUTO_CONN_WINDOW: u64 = 4 * 1024 * 1024;

/// Flow-control windows in effect, bytes. The connection ceiling scales with
/// physical RAM on Linux (hysteria2 parity) so a 64 MB router does not park
/// 24 MiB per connection (two pool slots = 48 MiB).
#[derive(Debug, PartialEq, Eq)]
struct Windows {
    initial_stream: u64,
    max_stream: u64,
    initial_conn: u64,
    max_conn: u64,
}

fn resolve_windows(mem_total: Option<u64>) -> Windows {
    let auto_conn = mem_total.map_or(MAX_CONN_WINDOW, |m| {
        (m / 16).clamp(MIN_AUTO_CONN_WINDOW, MAX_CONN_WINDOW)
    });
    let max_conn = auto_conn;
    let max_stream = MAX_STREAM_WINDOW.min(max_conn);
    Windows {
        initial_stream: STREAM_RECEIVE_WINDOW.min(max_stream),
        max_stream,
        initial_conn: CONN_RECEIVE_WINDOW.min(max_conn),
        max_conn,
    }
}

/// `MemTotal` in bytes, read once (Linux; `None` elsewhere). Physical RAM,
/// not the cgroup limit, mirrors hysteria2's resolve_windows.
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
const MAX_IDLE_TIMEOUT_MS: u64 = 60_000;
const MAX_CONCURRENT_STREAMS: u64 = 1024;
const DGRAM_QUEUE_LEN: usize = 1024;

fn seed_roots(ssl: &mut SslContextBuilder, verify_ip: Option<IpAddr>) -> Result<()> {
    let mut store = boring::x509::store::X509StoreBuilder::new()
        .map_err(|e| Error::tls(format!("X509StoreBuilder: {e}")))?;
    for x509 in meow_transport::tls::mozilla_roots() {
        store
            .add_cert(x509.clone())
            .map_err(|e| Error::tls(format!("root store add_cert: {e}")))?;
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

/// Build the quiche config for a TUIC client connection.
pub(crate) fn build_quiche_config(
    config: &Config,
    verify_ip: Option<IpAddr>,
) -> Result<quiche::Config> {
    let mut ssl = SslContextBuilder::new(SslMethod::tls())
        .map_err(|e| Error::tls(format!("BoringSSL SslContextBuilder: {e}")))?;
    if config.insecure || config.disable_sni {
        // `disable-sni` is mihomo parity: disabling SNI also skips
        // certificate verification (enforced here too for direct `Config`
        // users, not only via `TuicOptions`).
        ssl.set_verify(SslVerifyMode::NONE);
    } else {
        seed_roots(&mut ssl, verify_ip)?;
        ssl.set_verify_callback(
            SslVerifyMode::PEER,
            meow_transport::tls::distrust::verify_callback,
        );
    }

    let mut quic = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl)
        .map_err(|e| Error::tls(format!("quiche config: {e}")))?;
    let alpn = if config.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        config.alpn.clone()
    };
    let alpn_refs: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
    quic.set_application_protos(&alpn_refs)
        .map_err(|e| Error::tls(format!("quiche ALPN: {e}")))?;
    let heartbeat_ms = u64::try_from(config.heartbeat_interval.as_millis()).unwrap_or(u64::MAX);
    let idle_timeout = MAX_IDLE_TIMEOUT_MS.max(heartbeat_ms.saturating_mul(3));
    quic.set_max_idle_timeout(idle_timeout);
    let w = resolve_windows(mem_total());
    quic.set_initial_max_data(w.initial_conn);
    quic.set_max_connection_window(w.max_conn);
    quic.set_initial_max_stream_data_bidi_local(w.initial_stream);
    quic.set_initial_max_stream_data_bidi_remote(w.initial_stream);
    quic.set_initial_max_stream_data_uni(w.initial_stream);
    quic.set_max_stream_window(w.max_stream);
    quic.set_initial_max_streams_bidi(MAX_CONCURRENT_STREAMS);
    quic.set_initial_max_streams_uni(MAX_CONCURRENT_STREAMS);
    quic.enable_dgram(true, DGRAM_QUEUE_LEN, DGRAM_QUEUE_LEN);
    let cc = match config
        .congestion_control
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "bbr" | "bbr2" | "bbr2_gcongestion" => quiche::CongestionControlAlgorithm::Bbr2Gcongestion,
        "cubic" | "" => quiche::CongestionControlAlgorithm::CUBIC,
        "new_reno" | "reno" => quiche::CongestionControlAlgorithm::Reno,
        other => {
            return Err(Error::config(format!(
                "unsupported TUIC congestion controller: {other}"
            )));
        }
    };
    quic.set_cc_algorithm(cc);
    quic.set_max_send_udp_payload_size(MAX_SEND_UDP_PAYLOAD);
    quic.discover_pmtu(true);
    if config.zero_rtt {
        quic.enable_early_data();
    }
    Ok(quic)
}

/// Export TUIC's 32-byte auth token via the RFC 5705 TLS exporter.
///
/// The TUIC v5 wire format uses the raw 16 UUID bytes as the exporter label
/// and the raw password bytes as the context. BoringSSL's safe Rust wrapper
/// only accepts a UTF-8 `&str` label, so call the FFI directly with the raw
/// bytes after the handshake has completed.
pub(crate) fn export_auth_token(
    conn: &mut quiche::Connection,
    uuid: &[u8; 16],
    password: &[u8],
) -> Result<[u8; 32]> {
    use foreign_types::ForeignTypeRef;

    let mut token = [0u8; 32];
    let ssl = conn.as_mut();
    // SAFETY: `ssl` is the live BoringSSL SSL object owned by the established
    // quiche connection; the output slice and the label/context byte slices
    // remain valid for the duration of the FFI call. `label` is the raw
    // 16-byte UUID, not a NUL-terminated C string, and the explicit length is
    // passed to SSL_export_keying_material.
    let ok = unsafe {
        boring_sys::SSL_export_keying_material(
            ssl.as_ptr(),
            token.as_mut_ptr(),
            token.len(),
            uuid.as_ptr().cast(),
            uuid.len(),
            password.as_ptr(),
            password.len(),
            1,
        )
    };
    if ok == 1 {
        Ok(token)
    } else {
        Err(Error::tls("TUIC TLS exporter failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_scale_down_on_small_ram() {
        let w = resolve_windows(Some(64 * 1024 * 1024));
        assert_eq!(w.max_conn, MIN_AUTO_CONN_WINDOW);
        assert_eq!(w.initial_conn, MIN_AUTO_CONN_WINDOW);
        assert_eq!(w.max_stream, MIN_AUTO_CONN_WINDOW);
        let w = resolve_windows(None);
        assert_eq!(w.max_conn, MAX_CONN_WINDOW);
        assert_eq!(w.max_stream, MAX_STREAM_WINDOW);
        assert_eq!(w.initial_conn, CONN_RECEIVE_WINDOW);
    }
}
