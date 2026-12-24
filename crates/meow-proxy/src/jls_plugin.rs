use meow_common::error::{MeowError, Result};
use meow_transport::{jls::JlsConfig, Stream};
use tracing::{debug, warn};

use crate::plugin_util::sip003_opts;
use crate::transport_to_proxy_err;

const PLUGIN: &str = "jls";

#[derive(Clone)]
pub struct JlsPluginConfig {
    pub host: String,
    pub username: String,
    pub password: String,
    pub alpn: Vec<String>,
}

impl std::fmt::Debug for JlsPluginConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JlsPluginConfig")
            .field("host", &self.host)
            .field("username", &"[redacted]")
            .field("password", &"[redacted]")
            .field("alpn", &self.alpn)
            .finish()
    }
}

pub fn parse_opts(s: &str) -> Result<JlsPluginConfig> {
    let mut cfg = JlsPluginConfig {
        host: String::new(),
        username: String::new(),
        password: String::new(),
        alpn: Vec::new(),
    };

    let mut alpn_seen = false;
    for (key, value) in sip003_opts(s) {
        match key.as_str() {
            "host" => cfg.host = value,
            "username" => cfg.username = value,
            "password" => cfg.password = value,
            "alpn" => {
                alpn_seen = true;
                cfg.alpn = value
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            "skip-cert-verify" | "skip_cert_verify" => {
                return Err(MeowError::Config(format!(
                    "{PLUGIN}: 'skip-cert-verify' is not supported — jls \
                     authenticates inside the TLS handshake itself"
                )));
            }
            other => warn!("{PLUGIN}: ignoring unknown opt '{other}'"),
        }
    }

    for (key, val) in [
        ("host", &cfg.host),
        ("username", &cfg.username),
        ("password", &cfg.password),
    ] {
        if val.is_empty() {
            return Err(MeowError::Config(format!(
                "{PLUGIN}: missing required '{key}' opt"
            )));
        }
    }
    if cfg
        .host
        .chars()
        .any(|c| c.is_ascii_control() || c.is_whitespace() || c == ':' || c == '/')
    {
        return Err(MeowError::Config(format!(
            "{PLUGIN}: invalid 'host' opt {:?}",
            cfg.host
        )));
    }
    // Absent `alpn` uses default; explicit empty `alpn=` means no ALPN.
    if !alpn_seen {
        cfg.alpn = vec!["h2".to_string(), "http/1.1".to_string()];
    }
    // Validate TLS ALPN wire bounds (1-byte per-id, 2-byte list) at parse time.
    let mut alpn_wire = 0usize;
    for proto in &cfg.alpn {
        if proto.len() > u8::MAX as usize {
            return Err(MeowError::Config(format!(
                "{PLUGIN}: ALPN id too long ({} bytes)",
                proto.len()
            )));
        }
        alpn_wire += 1 + proto.len();
    }
    if alpn_wire > u16::MAX as usize - 2 {
        return Err(MeowError::Config(format!(
            "{PLUGIN}: ALPN list too long ({alpn_wire} bytes)"
        )));
    }
    Ok(cfg)
}

pub async fn handshake_over(
    cfg: &JlsPluginConfig,
    stream: Box<dyn Stream>,
) -> Result<Box<dyn Stream>> {
    let config = JlsConfig {
        server_name: cfg.host.clone(),
        username: cfg.username.clone(),
        password: cfg.password.clone(),
        alpn: cfg.alpn.clone(),
        additional_roots: Vec::new(),
    };
    meow_transport::jls::dial(stream, &config)
        .await
        .map_err(transport_to_proxy_err)
}

pub async fn dial(
    cfg: &JlsPluginConfig,
    server_host: &str,
    server_port: u16,
    dialer: &dyn crate::dialer::TcpDialer,
    internal: bool,
) -> Result<Box<dyn Stream>> {
    debug!(
        "{PLUGIN}: dialing {}:{} via host={}",
        server_host, server_port, cfg.host
    );
    let tcp = dialer
        .dial(server_host, server_port, internal)
        .await
        .map_err(MeowError::Io)?;
    handshake_over(cfg, Box::new(tcp)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_username_and_password() {
        let cfg = parse_opts("host=example.com;username=secret-user;password=secret-pw").unwrap();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-user"), "username leaked: {dbg}");
        assert!(!dbg.contains("secret-pw"), "password leaked: {dbg}");
    }

    #[test]
    fn parse_opts_cases() {
        let cases: &[(&str, bool)] = &[
            ("host=cover.example.com;username=u;password=p", true),
            ("host=h;username=u;password=p;alpn=h2,http/1.1", true),
            ("host=h;username=u;password=p;alpn=", true),
            ("username=u;password=p", false),
            ("host=h;password=p", false),
            ("host=h;username=u", false),
            ("host=h;username=;password=p", false),
            ("", false),
            ("host=h;username=u;password=p;skip-cert-verify=true", false),
            ("host=h;username=u;password=p;skip_cert_verify=false", false),
            ("host=bad\r\nhost;username=u;password=p", false),
            ("host=bad\0host;username=u;password=p", false),
        ];
        for (opts, ok) in cases {
            assert_eq!(
                parse_opts(opts).is_ok(),
                *ok,
                "opts {opts:?} expected ok={ok}"
            );
        }
    }

    #[test]
    fn parse_opts_case_insensitive_keys() {
        let cfg = parse_opts("Host=cover.example.com;USERNAME=u;Password=p").unwrap();
        assert_eq!(cfg.host, "cover.example.com");
        assert_eq!(cfg.username, "u");
        assert_eq!(cfg.password, "p");
    }

    #[test]
    fn parse_opts_full() {
        let cfg =
            parse_opts("host=cover.example.com;username=alice;password=secret;alpn=h3,h2").unwrap();
        assert_eq!(cfg.host, "cover.example.com");
        assert_eq!(cfg.username, "alice");
        assert_eq!(cfg.password, "secret");
        assert_eq!(cfg.alpn, ["h3", "h2"]);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret"), "Debug must redact password: {dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");
    }
}
