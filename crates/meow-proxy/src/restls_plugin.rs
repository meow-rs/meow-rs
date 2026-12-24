use meow_common::error::{MeowError, Result};
use meow_transport::{restls::RestlsConfig, Stream};
use tracing::{debug, warn};

use crate::plugin_util::{parse_bool_strict, parse_cert_pin, sip003_opts};
use crate::transport_to_proxy_err;

const PLUGIN: &str = "restls";

fn validate_tls_host(opt: &str, value: &str) -> Result<()> {
    let bare = value
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(value);
    let is_ip = bare.parse::<std::net::IpAddr>().is_ok();
    if value
        .chars()
        .any(|c| c.is_ascii_control() || c.is_whitespace() || c == '/' || (!is_ip && c == ':'))
    {
        return Err(MeowError::Config(format!(
            "{PLUGIN}: invalid '{opt}' opt {value:?}"
        )));
    }
    Ok(())
}

#[derive(Clone)]
pub struct RestlsPluginConfig {
    pub host: String,
    pub password: String,
    pub version_hint: String,
    pub restls_script: Option<String>,
    pub skip_cert_verify: bool,
    pub verify_name: Option<String>,
    /// SHA-256 certificate pin (not a uTLS ClientHello profile).
    pub cert_pin: Option<[u8; 32]>,
}

impl std::fmt::Debug for RestlsPluginConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestlsPluginConfig")
            .field("host", &self.host)
            .field("password", &"[redacted]")
            .field("version_hint", &self.version_hint)
            .field("restls_script", &self.restls_script)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("verify_name", &self.verify_name)
            .field("cert_pin", &self.cert_pin)
            .finish()
    }
}

pub fn parse_opts(s: &str) -> Result<RestlsPluginConfig> {
    let mut cfg = RestlsPluginConfig {
        host: String::new(),
        password: String::new(),
        version_hint: String::new(),
        restls_script: None,
        skip_cert_verify: false,
        verify_name: None,
        cert_pin: None,
    };
    let mut force_tls12 = false;

    for (key, value) in sip003_opts(s) {
        match key.as_str() {
            "host" => cfg.host = value,
            "password" => cfg.password = value,
            "version-hint" => cfg.version_hint = value.to_ascii_lowercase(),
            "restls-script" => {
                if value.is_empty() {
                    cfg.restls_script = None;
                } else {
                    // Validate at parse time so malformed scripts fail fast instead of per-dial.
                    meow_transport::restls::check_record_script(&value)
                        .map_err(transport_to_proxy_err)?;
                    cfg.restls_script = Some(value);
                }
            }
            "skip-cert-verify" => {
                cfg.skip_cert_verify = parse_bool_strict(&value, PLUGIN, "skip-cert-verify")?;
            }
            "force-tls12" => force_tls12 = parse_bool_strict(&value, PLUGIN, "force-tls12")?,
            "name-cert-verify" => {
                cfg.verify_name = (!value.is_empty()).then_some(value);
            }
            "fingerprint" => {
                cfg.cert_pin = if value.is_empty() {
                    None
                } else {
                    Some(parse_cert_pin(&value, PLUGIN)?)
                };
            }
            other => warn!("{PLUGIN}: ignoring unknown opt '{other}'"),
        }
    }

    for (key, val) in [
        ("host", &cfg.host),
        ("password", &cfg.password),
        ("version-hint", &cfg.version_hint),
    ] {
        if val.is_empty() {
            return Err(MeowError::Config(format!(
                "{PLUGIN}: missing required '{key}' opt"
            )));
        }
    }
    validate_tls_host("host", &cfg.host)?;
    if let Some(name) = &cfg.verify_name {
        validate_tls_host("name-cert-verify", name)?;
    }
    match cfg.version_hint.as_str() {
        "tls12" | "tls13" => {}
        other => {
            return Err(MeowError::Config(format!(
                "{PLUGIN}: 'version-hint' must be tls12 or tls13, got '{other}'"
            )));
        }
    }
    if force_tls12 {
        if cfg.version_hint == "tls13" {
            warn!("{PLUGIN}: 'force-tls12' overrides version-hint=tls13");
        }
        cfg.version_hint = "tls12".to_string();
    }
    Ok(cfg)
}

pub async fn handshake_over(
    cfg: &RestlsPluginConfig,
    stream: Box<dyn Stream>,
) -> Result<Box<dyn Stream>> {
    let config = RestlsConfig {
        server_name: cfg.host.clone(),
        password: cfg.password.clone(),
        record_script: cfg.restls_script.clone(),
        version_hint: cfg.version_hint.clone(),
        skip_cert_verify: cfg.skip_cert_verify,
        verify_name: cfg.verify_name.clone(),
        cert_pin: cfg.cert_pin,
        additional_roots: Vec::new(),
    };
    meow_transport::restls::dial(stream, &config)
        .await
        .map_err(transport_to_proxy_err)
}

pub async fn dial(
    cfg: &RestlsPluginConfig,
    server_host: &str,
    server_port: u16,
    dialer: &dyn crate::dialer::TcpDialer,
    internal: bool,
) -> Result<Box<dyn Stream>> {
    debug!(
        "{PLUGIN}: dialing {}:{} via cover={} version-hint={}",
        server_host, server_port, cfg.host, cfg.version_hint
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
    fn parse_opts_cases() {
        let cases: &[(&str, bool)] = &[
            ("host=cover.example.com;password=p;version-hint=tls13", true),
            ("host=cover.example.com;password=p;version-hint=tls12", true),
            ("host=cover.example.com;password=p;version-hint=TLS13", true),
            (
                "host=h;password=p;version-hint=tls13;restls-script=200?100<1",
                true,
            ),
            ("host=h;password=p;version-hint=tls13;skip-cert-verify=true", true),
            ("host=h;password=p;version-hint=tls13;name-cert-verify=v.example.com", true),
            (
                "host=h;password=p;version-hint=tls13;fingerprint=aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:\
                 88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
                true,
            ),
            ("host=h;password=p;version-hint=tls13;force-tls12=true", true),
            ("password=p;version-hint=tls13", false),
            ("host=h;version-hint=tls13", false),
            ("host=h;password=p", false),
            ("host=h;password=p;version-hint=", false),
            ("host=h;password=p;version-hint=tls11", false),
            ("host=h;password=p;version-hint=1.3", false),
            ("", false),
            ("host=h;password=p;version-hint=tls13;fingerprint=chrome", false),
            ("host=h;password=p;version-hint=tls13;fingerprint=zz", false),
            ("host=h;password=p;version-hint=tls13;restls-script=abc", false),
            ("host=h;password=p;version-hint=tls13;restls-script=20000<300", false),
            ("Host=cover.example.com;Password=p;Version-Hint=tls13", true),
            ("host=h;password=p;version-hint=tls13;skip-cert-verify=bogus", false),
            ("host=h;password=p;version-hint=tls13;force-tls12=maybe", false),
            ("host=bad\r\nhost;password=p;version-hint=tls13", false),
            ("host=bad:443;password=p;version-hint=tls13", false),
            ("host=[2001:db8::1];password=p;version-hint=tls13", true),
            ("host=h;password=p;version-hint=tls13;name-cert-verify=bad/name", false),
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
    fn parse_opts_full() {
        let cfg = parse_opts(
            "host=cover.example.com;password=psk;version-hint=tls12;\
             restls-script=100?50<1;skip-cert-verify=true;\
             name-cert-verify=real.example.com;\
             fingerprint=AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
        )
        .unwrap();
        assert_eq!(cfg.version_hint, "tls12");
        assert_eq!(cfg.restls_script.as_deref(), Some("100?50<1"));
        assert!(cfg.skip_cert_verify);
        assert_eq!(cfg.verify_name.as_deref(), Some("real.example.com"));
        assert!(cfg.cert_pin.is_some());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("psk"), "Debug must redact password: {dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");
    }

    #[test]
    fn force_tls12_overrides_hint() {
        let cfg = parse_opts("host=h;password=p;version-hint=tls13;force-tls12=true").unwrap();
        assert_eq!(cfg.version_hint, "tls12");
        let cfg = parse_opts("host=h;password=p;version-hint=tls12;force-tls12=true").unwrap();
        assert_eq!(cfg.version_hint, "tls12");
    }
}
