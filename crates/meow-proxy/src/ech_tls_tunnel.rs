//! Built-in `ech-tls-tunnel` SIP003 client transport.
//!
//! Native, no-subprocess port of the client side of
//! <https://github.com/shadowsocks/ech-tls-tunnel>. Wraps each Shadowsocks
//! stream in WebSocket-over-TLS on port 443, with the TLS `ClientHello`
//! protected by **ECH** (Encrypted Client Hello). To passive observers the
//! connection looks like an HTTPS request to a benign public name embedded
//! in the `ECHConfigList`; the real tunnel hostname (`sni`) lives in the
//! encrypted `ClientHelloInner`.
//!
//! Architecture (mirrors `v2ray_plugin.rs` minus mux + plus ECH):
//!
//! ```text
//! TcpStream
//!   → BoringSSL TLS (with ECH + inner SNI override, ALPN=http/1.1)
//!   → HTTP/1.1 WebSocket upgrade (Host = inner SNI, path = cfg.path)
//!   → caller wraps with Shadowsocks ProxyClientStream
//! ```
//!
//! Server side (ACME issuance, ECH key publication) is **not** implemented —
//! run upstream `ech-tls-tunnel` as the ssserver-side plugin.

use base64::Engine;
use meow_common::{MeowError, Result};

use crate::plugin_util::{format_ws_authority, parse_bool, sip003_opts};
use meow_transport::{
    tls::{EchOpts, TlsConfig, TlsLayer},
    ws::{WsConfig, WsLayer},
    Transport,
};
use tracing::{debug, warn};

use crate::transport_to_proxy_err;

/// Parsed `ech-tls-tunnel` client options.
#[derive(Debug, Clone)]
pub struct EchTlsTunnelConfig {
    /// Inner SNI / Host header / cert-validation name. Required.
    pub sni: String,
    /// WebSocket upgrade path. Must start with `/`. Required.
    pub path: String,
    /// Wire-format `ECHConfigList`, base64-decoded. Required.
    pub ech_config: Vec<u8>,
    /// Optional uTLS client-fingerprint (e.g. `chrome`). When set, the TLS
    /// backend routing prefers BoringSSL.
    pub fingerprint: Option<String>,
    /// Whether `plugin-opts` explicitly set `fingerprint=` (distinguishing an
    /// explicit opt-out like `fingerprint=none` from an omitted opt so
    /// node/global `client-fingerprint` can inherit cleanly).
    pub fingerprint_explicit: bool,
}

/// Parse a SIP003 opts string for `ech-tls-tunnel`.
///
/// Recognised keys:
/// * `mode`   — REQUIRED, must be `client`. `server` returns an error.
/// * `sni`    — REQUIRED, inner SNI / cert name / Host header.
/// * `path`   — REQUIRED, must start with `/`.
/// * `ech_config` — REQUIRED, base64-encoded `ECHConfigList`.
/// * `fingerprint` — OPTIONAL, uTLS client-fingerprint (e.g. `chrome`).
///   Routes the TLS handshake through the BoringSSL backend. Defaults to
///   `chrome` when the opt is absent (so ECH traffic mimics a real browser
///   by default). Pass `fingerprint=none` to opt out.
/// * `fast_open` — accepted, ignored (we don't TFO outbound today).
///
/// Unknown keys are warned and ignored to stay forward-compatible.
pub fn parse_opts(s: &str) -> Result<EchTlsTunnelConfig> {
    let mut mode: Option<String> = None;
    let mut sni: Option<String> = None;
    let mut path: Option<String> = None;
    let mut ech_b64: Option<String> = None;
    let mut fingerprint: Option<String> = Some("chrome".to_string());
    let mut fingerprint_explicit = false;

    for (key, value) in sip003_opts(s) {
        match key.as_str() {
            "mode" => mode = Some(value),
            "sni" => sni = Some(value),
            "path" => path = Some(value),
            "ech_config" | "ech-config" => ech_b64 = Some(value),
            "fingerprint" | "client-fingerprint" | "client_fingerprint" => {
                fingerprint_explicit = true;
                let lower = value.to_ascii_lowercase();
                fingerprint = match lower.as_str() {
                    "" | "none" | "off" | "disable" | "disabled" => None,
                    _ => Some(lower),
                };
            }
            "fast_open" | "fast-open" => {
                // Accepted-but-ignored compat knob; shared parse_bool
                // still warns on garbage values.
                let _ = parse_bool(&value, "ech-tls-tunnel", "fast-open");
            }
            other => warn!("ech-tls-tunnel: ignoring unknown opt '{}'", other),
        }
    }

    let mode = mode
        .ok_or_else(|| MeowError::Config("ech-tls-tunnel: missing required 'mode' opt".into()))?;
    if !mode.eq_ignore_ascii_case("client") {
        return Err(MeowError::Config(format!(
            "ech-tls-tunnel: unsupported mode '{mode}' — only 'client' is implemented"
        )));
    }
    let sni = sni
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MeowError::Config("ech-tls-tunnel: missing 'sni' opt".into()))?;
    let path = path
        .filter(|p| !p.is_empty())
        .ok_or_else(|| MeowError::Config("ech-tls-tunnel: missing 'path' opt".into()))?;
    if !path.starts_with('/') {
        return Err(MeowError::Config(
            "ech-tls-tunnel: 'path' must start with '/'".into(),
        ));
    }
    if path.chars().any(|c| c.is_ascii_control() || c == ' ') {
        return Err(MeowError::Config(
            "ech-tls-tunnel: 'path' contains an invalid character".into(),
        ));
    }
    let ech_b64 = ech_b64
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MeowError::Config("ech-tls-tunnel: missing 'ech_config' opt".into()))?;
    let ech_config = base64::engine::general_purpose::STANDARD
        .decode(ech_b64.as_bytes())
        .map_err(|e| {
            MeowError::Config(format!(
                "ech-tls-tunnel: 'ech_config' not valid base64: {e}"
            ))
        })?;
    if ech_config.is_empty() {
        return Err(MeowError::Config(
            "ech-tls-tunnel: 'ech_config' decoded to zero bytes".into(),
        ));
    }

    Ok(EchTlsTunnelConfig {
        sni,
        path,
        ech_config,
        fingerprint,
        fingerprint_explicit,
    })
}

impl EchTlsTunnelConfig {
    /// Resolve the effective uTLS fingerprint: an explicit plugin `fingerprint`
    /// wins (`fingerprint=none` opts out), otherwise inherit the node/global
    /// `client-fingerprint`, falling back to the plugin's Chrome default.
    pub(crate) fn resolved_fingerprint(&self, client_fingerprint: Option<&str>) -> Option<String> {
        if self.fingerprint_explicit {
            self.fingerprint.clone()
        } else {
            client_fingerprint
                .map(str::to_ascii_lowercase)
                .or_else(|| self.fingerprint.clone())
        }
    }
}

/// Build a reusable `TlsLayer` from the parsed ECH config.
///
/// Call once at adapter construction time; the returned layer's
/// `Transport::connect()` is safe to call from many tasks concurrently.
pub fn build_tls_layer(
    cfg: &EchTlsTunnelConfig,
    client_fingerprint: Option<&str>,
) -> Result<TlsLayer> {
    let mut tls_config = TlsConfig::new(cfg.sni.clone());
    tls_config.alpn = vec!["http/1.1".to_string()];
    tls_config.ech = Some(EchOpts::Config(cfg.ech_config.clone()));
    tls_config.fingerprint = cfg.resolved_fingerprint(client_fingerprint);
    TlsLayer::new(&tls_config).map_err(transport_to_proxy_err)
}

/// Build a reusable `WsLayer` once at adapter construction time so malformed
/// SNI/Host authorities or paths fail eagerly at config load.
pub fn build_ws_layer(cfg: &EchTlsTunnelConfig) -> Result<WsLayer> {
    let host_header = format_ws_authority("ech-tls-tunnel", &cfg.sni)?;
    WsLayer::new(WsConfig {
        path: cfg.path.clone(),
        host_header: Some(host_header),
        ..WsConfig::default()
    })
    .map_err(transport_to_proxy_err)
}

/// Dial a TLS-with-ECH + WebSocket connection to `server_host:server_port`
/// and return the framed stream ready for the SS encryption layer.
#[allow(clippy::too_many_arguments)]
pub async fn dial(
    cfg: &EchTlsTunnelConfig,
    tls_layer: &TlsLayer,
    ws_layer: &WsLayer,
    server_host: &str,
    server_port: u16,
    dialer: &dyn crate::dialer::TcpDialer,
    internal: bool,
) -> Result<Box<dyn meow_transport::Stream>> {
    // 1) Raw TCP.
    let tcp = dialer
        .dial(server_host, server_port, internal)
        .await
        .map_err(MeowError::Io)?;

    handshake_over(cfg, tls_layer, ws_layer, server_host, server_port, tcp).await
}

/// Apply the TLS-with-ECH handshake + WebSocket upgrade on `stream`, which
/// must already terminate at `server_host:server_port` — `dial` obtains it
/// from `dialer.dial`, the SS adapter's `connect_over` receives it from the
/// relay chain.
pub async fn handshake_over(
    cfg: &EchTlsTunnelConfig,
    tls_layer: &TlsLayer,
    ws_layer: &WsLayer,
    server_host: &str,
    server_port: u16,
    stream: Box<dyn meow_transport::Stream>,
) -> Result<Box<dyn meow_transport::Stream>> {
    debug!(
        "ech-tls-tunnel: dialing {}:{} sni={} path={} ech_config_len={}",
        server_host,
        server_port,
        cfg.sni,
        cfg.path,
        cfg.ech_config.len(),
    );

    // 2) TLS (with ECH). Reuse the pre-built TlsLayer (no double boxing).
    let tls_stream = tls_layer
        .connect(stream)
        .await
        .map_err(transport_to_proxy_err)?;

    // 3) HTTP/1.1 WebSocket upgrade via pre-built WsLayer.
    ws_layer
        .connect(tls_stream)
        .await
        .map_err(transport_to_proxy_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_ECH_B64: &str = "AEX+DQBBRwAgACBs1mZ0bOlNXgMxOAxJgD/h+pSyM6F7nGhmGyR0R0p3agAEAAEAAQAOcHVibGljLmV4YW1wbGUAAA==";

    #[test]
    fn parse_minimal_client_config() {
        let s =
            format!("mode=client;sni=tunnel.example.com;path=/ws-secret;ech_config={FAKE_ECH_B64}");
        let cfg = parse_opts(&s).expect("ok");
        assert_eq!(cfg.sni, "tunnel.example.com");
        assert_eq!(cfg.path, "/ws-secret");
        assert!(!cfg.ech_config.is_empty());
    }

    #[test]
    fn parse_rejects_server_mode() {
        let err = parse_opts(&format!(
            "mode=server;sni=tunnel.example.com;path=/ws;ech_config={FAKE_ECH_B64}"
        ))
        .unwrap_err();
        let MeowError::Config(msg) = err else {
            panic!("expected Config error");
        };
        assert!(msg.contains("only 'client' is implemented"));
    }

    #[test]
    fn parse_rejects_missing_sni() {
        let err =
            parse_opts(&format!("mode=client;path=/ws;ech_config={FAKE_ECH_B64}")).unwrap_err();
        assert!(format!("{err}").contains("'sni'"));
    }

    #[test]
    fn parse_rejects_missing_path() {
        let err = parse_opts(&format!(
            "mode=client;sni=tunnel.example.com;ech_config={FAKE_ECH_B64}"
        ))
        .unwrap_err();
        assert!(format!("{err}").contains("'path'"));
    }

    #[test]
    fn parse_rejects_relative_path() {
        let err = parse_opts(&format!(
            "mode=client;sni=tunnel.example.com;path=ws;ech_config={FAKE_ECH_B64}"
        ))
        .unwrap_err();
        assert!(format!("{err}").contains("must start with '/'"));
    }

    #[test]
    fn parse_rejects_missing_ech_config() {
        let err = parse_opts("mode=client;sni=tunnel.example.com;path=/ws").unwrap_err();
        assert!(format!("{err}").contains("'ech_config'"));
    }

    #[test]
    fn parse_rejects_invalid_base64() {
        let err =
            parse_opts("mode=client;sni=t.example;path=/ws;ech_config=not!!base64==").unwrap_err();
        assert!(format!("{err}").contains("base64"));
    }

    #[test]
    fn parse_accepts_fast_open_ignored() {
        let cfg = parse_opts(&format!(
            "mode=client;sni=t.example;path=/ws;ech_config={FAKE_ECH_B64};fast_open=true"
        ))
        .expect("ok");
        assert_eq!(cfg.sni, "t.example");
    }

    #[test]
    fn parse_fingerprint_cases() {
        // (label, opts suffix appended to the minimal client opts, expected cfg.fingerprint)
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("explicit chrome", ";fingerprint=chrome", Some("chrome")),
            ("absent defaults to chrome", "", Some("chrome")),
            ("none opts out", ";fingerprint=none", None),
        ];

        for (label, suffix, expected) in cases {
            let cfg = parse_opts(&format!(
                "mode=client;sni=t.example;path=/ws;ech_config={FAKE_ECH_B64}{suffix}"
            ))
            .unwrap_or_else(|e| panic!("case {label}: parse_opts failed: {e}"));
            assert_eq!(cfg.fingerprint.as_deref(), *expected, "case: {label}");
        }
    }

    #[test]
    fn parse_unknown_key_ignored() {
        let cfg = parse_opts(&format!(
            "mode=client;sni=t.example;path=/ws;ech_config={FAKE_ECH_B64};unknown_key=1"
        ))
        .expect("ok");
        assert_eq!(cfg.path, "/ws");
    }

    #[test]
    fn parse_fingerprint_case_insensitive_and_inherits_node_fp() {
        let omitted = parse_opts(&format!(
            "mode=client;sni=t.example;path=/ws;ech_config={FAKE_ECH_B64}"
        ))
        .unwrap();
        assert!(!omitted.fingerprint_explicit);
        assert_eq!(
            omitted.resolved_fingerprint(Some("firefox")).as_deref(),
            Some("firefox")
        );
        assert_eq!(
            omitted.resolved_fingerprint(None).as_deref(),
            Some("chrome")
        );

        let upper_none = parse_opts(&format!(
            "mode=client;sni=t.example;path=/ws;ech_config={FAKE_ECH_B64};fingerprint=NONE"
        ))
        .unwrap();
        assert!(upper_none.fingerprint_explicit);
        assert_eq!(upper_none.resolved_fingerprint(Some("firefox")), None);

        let upper_safari = parse_opts(&format!(
            "mode=client;sni=t.example;path=/ws;ech_config={FAKE_ECH_B64};fingerprint=Safari"
        ))
        .unwrap();
        assert!(upper_safari.fingerprint_explicit);
        assert_eq!(
            upper_safari
                .resolved_fingerprint(Some("firefox"))
                .as_deref(),
            Some("safari")
        );
    }

    #[test]
    fn parse_invalid_path_redacts_secret_query() {
        const SECRET: &str = "s3cr3tTok3n98765";
        let err = parse_opts(&format!(
            "mode=client;sni=t.example;path=relative?k={SECRET};ech_config={FAKE_ECH_B64}"
        ))
        .unwrap_err()
        .to_string();
        assert!(!err.contains(SECRET), "error leaked path secret: {err}");
    }
}
