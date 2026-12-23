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
    if config.insecure {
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
    quic.set_max_idle_timeout(MAX_IDLE_TIMEOUT_MS);
    quic.set_initial_max_data(CONN_RECEIVE_WINDOW);
    quic.set_max_connection_window(MAX_CONN_WINDOW);
    quic.set_initial_max_stream_data_bidi_local(STREAM_RECEIVE_WINDOW);
    quic.set_initial_max_stream_data_bidi_remote(STREAM_RECEIVE_WINDOW);
    quic.set_initial_max_stream_data_uni(STREAM_RECEIVE_WINDOW);
    quic.set_max_stream_window(MAX_STREAM_WINDOW);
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
#[allow(unsafe_code)]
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
