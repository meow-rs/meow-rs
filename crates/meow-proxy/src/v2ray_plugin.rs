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
    tls::{TlsConfig, TlsLayer},
    ws::{WsConfig, WsLayer},
    Transport,
};
use tracing::{debug, warn};

use crate::plugin_util::{parse_bool_strict, sip003_opts};
use crate::transport_to_proxy_err;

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
    /// Host header and TLS SNI.  Falls back to the SS server address if not
    /// set in the opts string.
    pub host: String,
    /// WebSocket upgrade path.  Defaults to `/`.
    pub path: String,
    pub headers: HashMap<String, String>,
    pub skip_cert_verify: bool,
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

    for (key, value) in sip003_opts(s) {
        match key.as_str() {
            "mode" => {
                if value.eq_ignore_ascii_case("websocket") || value.eq_ignore_ascii_case("ws") {
                    cfg.mode = Mode::Websocket;
                } else {
                    return Err(MeowError::Config(format!(
                        "v2ray-plugin: unsupported mode '{value}' (only 'websocket' is supported)"
                    )));
                }
            }
            "tls" => cfg.tls = parse_bool_strict(&value, "v2ray-plugin", "tls")?,
            "host" => cfg.host = value,
            "path" => cfg.path = value,
            "mux" => cfg.mux = parse_mux(&value),
            "skip-cert-verify" => {
                cfg.skip_cert_verify =
                    parse_bool_strict(&value, "v2ray-plugin", "skip-cert-verify")?;
            }
            "header" => {
                // Form: header=Key:Value
                if let Some((k, v)) = value.split_once(':') {
                    // Provider opts can repeat `header=` — the map is
                    // re-serialized per dial, so bound it like the xhttp
                    // `headers` cap (issue #648).
                    if cfg.headers.len() >= meow_transport::MAX_EXTRA_HEADERS
                        && !cfg.headers.contains_key(k.trim())
                    {
                        return Err(MeowError::Config(format!(
                            "v2ray-plugin: more than {} header= entries",
                            meow_transport::MAX_EXTRA_HEADERS
                        )));
                    }
                    cfg.headers
                        .insert(k.trim().to_string(), v.trim().to_string());
                } else {
                    // The value may be a credential (e.g. a bare Bearer
                    // token) — log shape, not content; the node still
                    // constructs, so no later redaction pass ever sees it
                    // (codex r3; same contract as the gost-plugin branch).
                    warn!("v2ray-plugin: ignoring malformed header entry (expected 'Key:Value')");
                }
            }
            other => {
                warn!("v2ray-plugin: ignoring unknown opt '{}'", other);
            }
        }
    }

    Ok(cfg)
}

/// Build a reusable `TlsLayer` for a v2ray-plugin config with `tls=true`.
///
/// Call once at adapter construction time. Returns `None` when TLS is disabled.
pub fn build_tls_layer(cfg: &V2rayPluginConfig) -> Result<Option<TlsLayer>> {
    if !cfg.tls {
        return Ok(None);
    }
    let tls_config = TlsConfig {
        skip_cert_verify: cfg.skip_cert_verify,
        ..TlsConfig::new(cfg.host.clone())
    };
    TlsLayer::new(&tls_config)
        .map(Some)
        .map_err(transport_to_proxy_err)
}

/// Dial a TCP (+ optional TLS) + WebSocket connection to `server_host:server_port`
/// and return the framed stream ready to be wrapped by the SS encryption layer.
///
/// When `tls_layer` is `Some`, it is reused across connections so the
/// BoringSSL `SSL_CTX` and root cert store are allocated only once.
pub async fn dial(
    cfg: &V2rayPluginConfig,
    tls_layer: Option<&TlsLayer>,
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

    handshake_over(cfg, tls_layer, server_host, server_port, tcp).await
}

/// Apply the optional TLS handshake + WebSocket upgrade on `stream`, which
/// must already terminate at `server_host:server_port` — `dial` obtains it
/// from `dialer.dial`, the SS adapter's `connect_over` receives it from the
/// relay chain.
pub async fn handshake_over(
    cfg: &V2rayPluginConfig,
    tls_layer: Option<&TlsLayer>,
    server_host: &str,
    server_port: u16,
    stream: Box<dyn meow_transport::Stream>,
) -> Result<Box<dyn meow_transport::Stream>> {
    let host_header = if cfg.host.is_empty() {
        server_host.to_string()
    } else {
        cfg.host.clone()
    };

    debug!(
        "v2ray-plugin: dialing {}:{} tls={} host={} path={} mux={}",
        server_host, server_port, cfg.tls, host_header, cfg.path, cfg.mux
    );

    // 2) Optional TLS handshake via the pre-built TlsLayer.
    let stream: Box<dyn meow_transport::Stream> = if let Some(tls) = tls_layer {
        tls.connect(Box::new(stream))
            .await
            .map_err(transport_to_proxy_err)?
    } else {
        stream
    };

    // 3) WebSocket upgrade via WsLayer.
    let extra_headers: Vec<(String, String)> = cfg
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let ws_config = WsConfig {
        path: cfg.path.clone(),
        // host_header wins over any Host entry in cfg.headers (WsLayer warns if
        // both are set — that's a user misconfiguration, not a code bug).
        host_header: Some(host_header),
        extra_headers,
        ..WsConfig::default()
    };
    let ws_layer = WsLayer::new(ws_config).map_err(transport_to_proxy_err)?;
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
}
