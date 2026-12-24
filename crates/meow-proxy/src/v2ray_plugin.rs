//! Built-in `v2ray-plugin` SIP003 client transport (M1.A-2 migration).
//!
//! Implements the WebSocket (and optional TLS) transport used by the
//! `v2ray-plugin` SIP003 plugin for Shadowsocks, natively in Rust.
//!
//! TLS is provided by `meow_transport::tls::TlsLayer`; WebSocket by
//! `meow_transport::ws::WsLayer`. With `mux` on (the default, as in the
//! upstream plugin) the WebSocket carries Mux.Cool frames (`mux_cool`);
//! with `mux` off it carries the Shadowsocks stream raw, which only a
//! server started with `mux=0` accepts.
//!
//! Entry points:
//! - [`parse_opts`] converts a SIP003 `k=v;k=v` opts string into a
//!   [`V2rayPluginConfig`].
//! - [`dial`] opens a TCP (optionally TLS) + WebSocket stream to the server
//!   and returns a `Box<dyn meow_transport::Stream>` that callers layer
//!   Shadowsocks encryption on top of via `ProxyClientStream::from_stream`.

use std::collections::HashMap;

use meow_common::{MeowError, Result};
use meow_transport::{
    tls::{ClientCert, EchOpts, TlsConfig, TlsLayer},
    ws::{WsConfig, WsLayer},
    Transport,
};
use tracing::{debug, warn};

use crate::plugin_util::{
    format_ws_authority, load_pem_or_path, normalize_ws_path, parse_bool_strict, parse_cert_pin,
    sip003_opts,
};
use crate::transport_to_proxy_err;

const PLUGIN: &str = "v2ray-plugin";

mod mux_cool;

/// Transport mode.  Only WebSocket is supported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Websocket,
}

/// Parsed v2ray-plugin client options.
#[derive(Debug, Clone)]
pub struct V2rayPluginConfig {
    pub mode: Mode,
    pub tls: bool,
    /// Host header and TLS SNI.  Falls back to `headers.Host` or the SS server
    /// address if not set in the opts string.
    pub host: String,
    /// WebSocket upgrade path.  Defaults to `/`.
    pub path: String,
    pub headers: HashMap<String, String>,
    pub skip_cert_verify: bool,
    /// Certificate-verification hostname override (`name-cert-verify`).
    pub name_cert_verify: Option<String>,
    /// SHA-256 certificate pin (`fingerprint` — SSL pinning, not uTLS).
    pub cert_pin: Option<[u8; 32]>,
    /// Mutual-TLS client certificate (`certificate` + `private-key`).
    pub client_cert: Option<ClientCert>,
    /// ECH config (`ech-opts.enable` + base64 `ech-opts.config`).
    pub ech: Option<EchOpts>,
    /// Frame the stream as Mux.Cool, one sub-connection per WebSocket
    /// connection. Must match the server: v2ray-plugin's `mux` defaults
    /// to 1 on both ends, and a server started that way rejects a raw
    /// stream (`common/mux: invalid metalen`), while a `mux=0` server
    /// expects one. Defaults to `true`, as upstream; set `mux: false` for a
    /// `mux=0` server.
    pub mux: bool,
}

impl Default for V2rayPluginConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Websocket,
            tls: false,
            host: String::new(),
            path: "/".to_string(),
            headers: HashMap::new(),
            skip_cert_verify: false,
            name_cert_verify: None,
            cert_pin: None,
            client_cert: None,
            ech: None,
            mux: true,
        }
    }
}

/// Parse `mux`: upstream takes a connection count (`0` off, anything else
/// on; a single sub-connection per connection is all we open), mihomo a
/// bool. Anything else keeps the default, as upstream does.
fn parse_mux(value: &str) -> bool {
    if let Ok(count) = value.parse::<u32>() {
        return count != 0;
    }
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => true,
        "false" | "no" | "off" => false,
        other => {
            warn!("v2ray-plugin: unrecognised mux value '{other}', keeping the default (on)");
            true
        }
    }
}
/// Parse a SIP003 opts string (`mode=websocket;tls;host=...;path=/ws;mux=1`).
///
/// - Bare keys (e.g. `tls`) are treated as `key=true`.
/// - Unknown keys are logged at `warn` level and ignored.
/// - Only `mode=websocket` is accepted; other modes return an error.
pub fn parse_opts(s: &str) -> Result<V2rayPluginConfig> {
    let mut cfg = V2rayPluginConfig::default();
    let mut cert_pem: Option<Vec<u8>> = None;
    let mut key_pem: Option<Vec<u8>> = None;
    let mut ech_enable = false;
    let mut ech_config: Option<String> = None;

    for (key, value) in sip003_opts(s) {
        match key.as_str() {
            "mode" => {
                if value.eq_ignore_ascii_case("websocket") || value.eq_ignore_ascii_case("ws") {
                    cfg.mode = Mode::Websocket;
                } else {
                    return Err(MeowError::Config(format!(
                        "{PLUGIN}: unsupported mode '{value}' (only 'websocket' is supported)"
                    )));
                }
            }
            "tls" => cfg.tls = parse_bool_strict(&value, PLUGIN, "tls")?,
            "host" => cfg.host = value,
            "path" => cfg.path = normalize_ws_path(PLUGIN, &value)?,
            "mux" => cfg.mux = parse_mux(&value),
            "skip-cert-verify" => {
                cfg.skip_cert_verify = parse_bool_strict(&value, PLUGIN, "skip-cert-verify")?;
            }
            "name-cert-verify" => {
                cfg.name_cert_verify = (!value.is_empty()).then_some(value);
            }
            "fingerprint" => {
                cfg.cert_pin = if value.is_empty() {
                    None
                } else {
                    Some(parse_cert_pin(&value, PLUGIN)?)
                };
            }
            "certificate" => cert_pem = Some(load_pem_or_path(&value, "certificate", PLUGIN)?),
            "private-key" => key_pem = Some(load_pem_or_path(&value, "private-key", PLUGIN)?),
            "ech-opts.enable" | "ech-enable" => {
                ech_enable = parse_bool_strict(&value, PLUGIN, "ech-opts.enable")?;
            }
            "ech-opts.config" | "ech-config" => ech_config = Some(value),
            "v2ray-http-upgrade" => {
                if parse_bool_strict(&value, PLUGIN, "v2ray-http-upgrade")? {
                    return Err(MeowError::Config(format!(
                        "{PLUGIN}: 'v2ray-http-upgrade=true' is not supported"
                    )));
                }
            }
            "header" => {
                // Form: header=Key:Value
                if let Some((k, v)) = value.split_once(':') {
                    let k = if k.trim().eq_ignore_ascii_case("host") {
                        "Host"
                    } else {
                        k.trim()
                    };
                    // Provider opts can repeat `header=` — the map is
                    // re-serialized per dial, so bound it like the xhttp
                    // `headers` cap (issue #648).
                    if cfg.headers.len() >= meow_transport::MAX_EXTRA_HEADERS
                        && !cfg.headers.contains_key(k)
                    {
                        return Err(MeowError::Config(format!(
                            "{PLUGIN}: more than {} header= entries",
                            meow_transport::MAX_EXTRA_HEADERS
                        )));
                    }
                    cfg.headers.insert(k.to_string(), v.trim().to_string());
                } else {
                    // The value may be a credential (e.g. a bare Bearer
                    // token) — log shape, not content; the node still
                    // constructs, so no later redaction pass ever sees it
                    // (codex r3; same contract as the gost-plugin branch).
                    warn!("{PLUGIN}: ignoring malformed header entry (expected 'Key:Value')");
                }
            }
            other => {
                warn!("{PLUGIN}: ignoring unknown opt '{}'", other);
            }
        }
    }

    match (cert_pem, key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            cfg.client_cert = Some(ClientCert { cert_pem, key_pem });
        }
        (None, None) => {}
        _ => {
            return Err(MeowError::Config(format!(
                "{PLUGIN}: 'certificate' and 'private-key' must both be set"
            )));
        }
    }

    if ech_enable {
        if !cfg.tls {
            return Err(MeowError::Config(format!(
                "{PLUGIN}: ech-opts.enable requires tls=true"
            )));
        }
        match ech_config {
            Some(b64) => {
                use base64::Engine;
                let list = base64::engine::general_purpose::STANDARD
                    .decode(&b64)
                    .map_err(|e| {
                        MeowError::Config(format!(
                            "{PLUGIN}: base64 decode ech-opts.config failed: {e}"
                        ))
                    })?;
                if list.is_empty() {
                    return Err(MeowError::Config(format!(
                        "{PLUGIN}: ech-opts.config decoded to zero bytes"
                    )));
                }
                cfg.ech = Some(EchOpts::Config(list));
            }
            None => {
                return Err(MeowError::Config(format!(
                    "{PLUGIN}: ech-opts.enable without ech-opts.config \
                     (DNS-queried ECH is not supported)"
                )));
            }
        }
    }

    Ok(cfg)
}

fn effective_host<'a>(cfg: &'a V2rayPluginConfig, server_host: &'a str) -> &'a str {
    if !cfg.host.is_empty() {
        return &cfg.host;
    }
    cfg.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .filter(|h| !h.is_empty())
        .unwrap_or(server_host)
}

/// Build a reusable `TlsLayer` for a v2ray-plugin config with `tls=true`.
///
/// Call once at adapter construction time. Returns `None` when TLS is disabled.
pub fn build_tls_layer(
    cfg: &V2rayPluginConfig,
    server_host: &str,
    client_fingerprint: Option<&str>,
) -> Result<Option<TlsLayer>> {
    if !cfg.tls {
        return Ok(None);
    }
    let sni = effective_host(cfg, server_host).to_string();
    let mut tls_config = TlsConfig::new(sni);
    tls_config.alpn = vec!["http/1.1".to_string()];
    tls_config.skip_cert_verify = cfg.skip_cert_verify;
    tls_config.verify_name = cfg.name_cert_verify.clone();
    tls_config.cert_pin = cfg.cert_pin;
    tls_config.client_cert = cfg.client_cert.clone();
    tls_config.ech = cfg.ech.clone();
    tls_config.fingerprint = client_fingerprint.map(str::to_string);
    TlsLayer::new(&tls_config)
        .map(Some)
        .map_err(transport_to_proxy_err)
}

/// Build a reusable `WsLayer` once at adapter construction time so malformed
/// paths, headers, or host authorities fail eagerly at config load instead of
/// after TCP+TLS handshakes on every dial.
pub fn build_ws_layer(cfg: &V2rayPluginConfig, server_host: &str) -> Result<WsLayer> {
    let host_header = format_ws_authority(PLUGIN, effective_host(cfg, server_host))?;
    let extra_headers: Vec<(String, String)> = cfg
        .headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    WsLayer::new(WsConfig {
        path: cfg.path.clone(),
        host_header: Some(host_header),
        extra_headers,
        ..WsConfig::default()
    })
    .map_err(transport_to_proxy_err)
}

/// Dial a TCP (+ optional TLS) + WebSocket connection to `server_host:server_port`
/// and return the framed stream ready to be wrapped by the SS encryption layer.
///
/// When `tls_layer` is `Some`, it is reused across connections so the
/// BoringSSL `SSL_CTX` and root cert store are allocated only once.
#[allow(clippy::too_many_arguments)]
pub async fn dial(
    cfg: &V2rayPluginConfig,
    tls_layer: Option<&TlsLayer>,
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

/// Apply the optional TLS handshake + WebSocket upgrade on `stream`, which
/// must already terminate at `server_host:server_port` — `dial` obtains it
/// from `dialer.dial`, the SS adapter's `connect_over` receives it from the
/// relay chain.
pub async fn handshake_over(
    cfg: &V2rayPluginConfig,
    tls_layer: Option<&TlsLayer>,
    ws_layer: &WsLayer,
    server_host: &str,
    server_port: u16,
    stream: Box<dyn meow_transport::Stream>,
) -> Result<Box<dyn meow_transport::Stream>> {
    if cfg.tls && tls_layer.is_none() {
        return Err(MeowError::Config(format!(
            "{PLUGIN}: tls=true but no TLS layer was built"
        )));
    }

    debug!(
        "{PLUGIN}: dialing {}:{} tls={} host={} path={} mux={}",
        server_host,
        server_port,
        cfg.tls,
        effective_host(cfg, server_host),
        cfg.path,
        cfg.mux
    );

    // 2) Optional TLS handshake via the pre-built TlsLayer (no double boxing).
    let stream: Box<dyn meow_transport::Stream> = if let Some(tls) = tls_layer {
        tls.connect(stream).await.map_err(transport_to_proxy_err)?
    } else {
        stream
    };

    // 3) WebSocket upgrade via pre-built WsLayer.
    let ws = ws_layer
        .connect(stream)
        .await
        .map_err(transport_to_proxy_err)?;

    // 4) Mux.Cool framing, one sub-connection per WebSocket connection.
    if cfg.mux {
        Ok(Box::new(mux_cool::MuxCoolStream::new(ws)))
    } else {
        Ok(ws)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Provider-controlled `header=` opts repeat unboundedly and the map is
    /// re-serialized per dial — same bound as xhttp `headers` (issue #648).
    #[test]
    fn parse_opts_caps_header_count() {
        let mut opts = String::from("mode=websocket");
        for i in 0..meow_transport::MAX_EXTRA_HEADERS {
            use std::fmt::Write;
            write!(opts, ";header=H{i}:v").unwrap();
        }
        // At the cap: still parses (re-`insert` of a known key is a replace).
        assert!(parse_opts(&opts).is_ok());
        use std::fmt::Write;
        write!(opts, ";header=one-more:v").unwrap();
        let Err(err) = parse_opts(&opts) else {
            panic!(
                "{} headers must be rejected",
                meow_transport::MAX_EXTRA_HEADERS + 1
            )
        };
        assert!(err.to_string().contains("header"), "msg: {err}");
    }

    #[test]
    fn parse_opts_cases() {
        struct Case {
            name: &'static str,
            input: &'static str,
            /// `None` means `parse_opts` must return `Err`.
            expect: Option<V2rayPluginConfig>,
        }

        let cases = [
            Case {
                name: "websocket_mux",
                input: "mode=websocket;mux=1;host=example.com;path=/ws",
                expect: Some(V2rayPluginConfig {
                    mode: Mode::Websocket,
                    tls: false,
                    host: "example.com".to_string(),
                    path: "/ws".to_string(),
                    headers: Default::default(),
                    skip_cert_verify: false,
                    mux: true,
                    ..V2rayPluginConfig::default()
                }),
            },
            Case {
                name: "tls_websocket_mux_skip_verify",
                input: "mode=websocket;tls;mux=1;host=example.com;path=/ws;skip-cert-verify=true",
                expect: Some(V2rayPluginConfig {
                    mode: Mode::Websocket,
                    tls: true,
                    host: "example.com".to_string(),
                    path: "/ws".to_string(),
                    headers: Default::default(),
                    skip_cert_verify: true,
                    mux: true,
                    ..V2rayPluginConfig::default()
                }),
            },
            Case {
                name: "defaults_on_empty",
                input: "",
                expect: Some(V2rayPluginConfig {
                    mode: Mode::Websocket,
                    tls: false,
                    host: String::new(),
                    path: "/".to_string(),
                    headers: Default::default(),
                    skip_cert_verify: false,
                    mux: true,
                    ..V2rayPluginConfig::default()
                }),
            },
            Case {
                name: "bare_tls_and_mux",
                input: "tls;mux",
                expect: Some(V2rayPluginConfig {
                    mode: Mode::Websocket,
                    tls: true,
                    host: String::new(),
                    path: "/".to_string(),
                    headers: Default::default(),
                    skip_cert_verify: false,
                    mux: true,
                    ..V2rayPluginConfig::default()
                }),
            },
            Case {
                name: "unknown_key_ignored",
                input: "mode=websocket;foo=bar;path=/ws",
                expect: Some(V2rayPluginConfig {
                    mode: Mode::Websocket,
                    tls: false,
                    host: String::new(),
                    path: "/ws".to_string(),
                    headers: Default::default(),
                    skip_cert_verify: false,
                    mux: true,
                    ..V2rayPluginConfig::default()
                }),
            },
            Case {
                name: "header_opt",
                input: "mode=websocket;header=X-Foo:bar;host=example.com",
                expect: Some(V2rayPluginConfig {
                    mode: Mode::Websocket,
                    tls: false,
                    host: "example.com".to_string(),
                    path: "/".to_string(),
                    headers: [("X-Foo".to_string(), "bar".to_string())]
                        .into_iter()
                        .collect(),
                    skip_cert_verify: false,
                    mux: true,
                    ..V2rayPluginConfig::default()
                }),
            },
            Case {
                name: "bad_mode_errors",
                input: "mode=quic",
                expect: None,
            },
        ];

        let mut failures = Vec::new();
        for case in &cases {
            match (parse_opts(case.input), case.expect.as_ref()) {
                (Ok(cfg), Some(want)) => {
                    if cfg.mode != want.mode
                        || cfg.tls != want.tls
                        || cfg.host != want.host
                        || cfg.path != want.path
                        || cfg.headers != want.headers
                        || cfg.skip_cert_verify != want.skip_cert_verify
                        || cfg.mux != want.mux
                    {
                        failures.push(format!("{}: got {cfg:?}, want {want:?}", case.name));
                    }
                }
                (Ok(cfg), None) => {
                    failures.push(format!("{}: expected Err, got Ok({cfg:?})", case.name));
                }
                (Err(e), Some(_)) => {
                    failures.push(format!("{}: expected Ok, got Err({e})", case.name));
                }
                (Err(_), None) => {}
            }
        }

        assert!(
            failures.is_empty(),
            "parse_opts case failures:\n{}",
            failures.join("\n")
        );
    }

    /// `mux` is upstream's connection count or mihomo's bool; absent or
    /// unparseable, it is on, as upstream.
    #[test]
    fn parse_opts_mux_values() {
        for (opts, want) in [
            ("", true),
            ("mux", true),
            ("mux=1", true),
            ("mux=8", true),
            ("mux=true", true),
            ("mux=On", true),
            ("mux=bogus", true),
            ("mux=", true),
            ("mux=0", false),
            ("mux=false", false),
            ("mux=no", false),
            ("mux=OFF", false),
        ] {
            assert_eq!(parse_opts(opts).unwrap().mux, want, "opts {opts:?}");
        }
    }

    #[test]
    fn parse_opts_rejects_invalid_tls_and_skip_cert_verify_bools() {
        assert!(parse_opts("mode=websocket;tls=yesplease").is_err());
        assert!(parse_opts("mode=websocket;skip-cert-verify=bogus").is_err());
    }

    #[test]
    fn parse_opts_hardening_ech_pin_http_upgrade_path_and_authority() {
        // v2ray-http-upgrade=true must fail closed rather than dialing WS.
        assert!(parse_opts("mode=websocket;v2ray-http-upgrade=true").is_err());
        // ECH requires tls=true and a non-empty config.
        assert!(parse_opts("mode=websocket;ech-opts.enable=true;ech-opts.config=QUJD").is_err());
        assert!(parse_opts("mode=websocket;tls=true;ech-opts.enable=true").is_err());
        assert!(
            parse_opts("mode=websocket;tls=true;ech-opts.enable=true;ech-opts.config=").is_err()
        );
        let ech_cfg = parse_opts(
            "mode=websocket;tls=true;ech-opts.enable=true;ech-opts.config=QUJD;\
             fingerprint=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef;\
             path=ws",
        )
        .unwrap();
        assert_eq!(ech_cfg.path, "/ws");
        assert!(ech_cfg.cert_pin.is_some());
        assert!(ech_cfg.ech.is_some());
        // IPv6 host brackets cleanly when building WsLayer.
        let ipv6_cfg = parse_opts("mode=websocket;host=2001:db8::1;path=/ws").unwrap();
        assert!(build_ws_layer(&ipv6_cfg, "2001:db8::1").is_ok());
        // Authority smuggling in host is rejected.
        let bad_host = parse_opts("mode=websocket;host=evil.com/path;path=/ws").unwrap();
        assert!(build_ws_layer(&bad_host, "1.2.3.4").is_err());
        // headers.Host takes precedence over unset host.
        let hdr_host = parse_opts("mode=websocket;header=Host:cdn.example.com").unwrap();
        assert!(build_ws_layer(&hdr_host, "1.2.3.4").is_ok());
    }
}
