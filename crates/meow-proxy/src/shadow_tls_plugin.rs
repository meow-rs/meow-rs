use meow_common::error::{MeowError, Result};
use meow_transport::{
    shadow_tls,
    tls::{ClientCert, TlsConfig, TlsLayer, TlsVersion},
    Stream,
};
use tracing::{debug, warn};

use crate::plugin_util::{load_pem_or_path, parse_bool_strict, parse_cert_pin, sip003_opts};
use crate::transport_to_proxy_err;

const PLUGIN: &str = "shadow-tls";

#[derive(Clone)]
pub struct ShadowTlsConfig {
    /// Cover server name (TLS SNI).
    pub host: String,
    /// Per-user PSK (ignored by v1).
    pub password: String,
    pub version: u8,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    /// Cert-verify hostname override (`name-cert-verify`, meow extension).
    pub verify_name: Option<String>,
    /// SHA-256 cert pin (`fingerprint`, not a uTLS profile).
    pub cert_pin: Option<[u8; 32]>,
    pub client_cert: Option<ClientCert>,
    /// v3 only: reject covers negotiating below TLS 1.3.
    pub strict_mode: bool,
}

impl std::fmt::Debug for ShadowTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowTlsConfig")
            .field("host", &self.host)
            .field("password", &"[redacted]")
            .field("version", &self.version)
            .field("alpn", &self.alpn)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("verify_name", &self.verify_name)
            .field("cert_pin", &self.cert_pin)
            .field("client_cert", &self.client_cert.as_ref().map(|_| "[set]"))
            .field("strict_mode", &self.strict_mode)
            .finish()
    }
}

pub fn parse_opts(s: &str) -> Result<ShadowTlsConfig> {
    let mut cfg = ShadowTlsConfig {
        host: String::new(),
        password: String::new(),
        version: 0,
        alpn: Vec::new(),
        skip_cert_verify: false,
        verify_name: None,
        cert_pin: None,
        client_cert: None,
        strict_mode: false,
    };
    let mut version_seen = false;
    let mut alpn_seen = false;
    let mut cert_pem: Option<Vec<u8>> = None;
    let mut key_pem: Option<Vec<u8>> = None;

    for (key, value) in sip003_opts(s) {
        match key.as_str() {
            "host" => cfg.host = value,
            "password" => cfg.password = value,
            "version" => {
                version_seen = true;
                cfg.version = value
                    .parse::<u8>()
                    .ok()
                    .filter(|v| (1..=3).contains(v))
                    .ok_or_else(|| {
                        MeowError::Config(format!(
                            "{PLUGIN}: 'version' must be 1, 2 or 3, got '{value}'"
                        ))
                    })?;
            }
            "alpn" => {
                alpn_seen = true;
                cfg.alpn = value
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            "skip-cert-verify" => {
                cfg.skip_cert_verify = parse_bool_strict(&value, PLUGIN, "skip-cert-verify")?;
            }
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
            "strict-mode" => {
                cfg.strict_mode = parse_bool_strict(&value, PLUGIN, "strict-mode")?;
            }
            "certificate" => cert_pem = Some(load_pem_or_path(&value, "certificate", PLUGIN)?),
            "private-key" => key_pem = Some(load_pem_or_path(&value, "private-key", PLUGIN)?),
            other => warn!("{PLUGIN}: ignoring unknown opt '{other}'"),
        }
    }

    if cfg.host.is_empty() {
        return Err(MeowError::Config(format!(
            "{PLUGIN}: missing required 'host' opt (cover server name)"
        )));
    }
    // Require explicit version (do not guess a wire protocol).
    if !version_seen {
        return Err(MeowError::Config(format!(
            "{PLUGIN}: missing required 'version' opt (1, 2 or 3)"
        )));
    }
    // Explicit empty `alpn=` means no ALPN; only absent `alpn` defaults.
    if !alpn_seen {
        cfg.alpn = shadow_tls::DEFAULT_ALPN
            .iter()
            .map(ToString::to_string)
            .collect();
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
    if cfg.version != 1 && cfg.password.is_empty() {
        warn!(
            "{PLUGIN}: empty password — v{} authentication will fail",
            cfg.version
        );
    }
    Ok(cfg)
}

pub fn build_tls_layer(
    cfg: &ShadowTlsConfig,
    client_fingerprint: Option<&str>,
) -> Result<TlsLayer> {
    if cfg.version == 3
        && (cfg.cert_pin.is_some() || cfg.verify_name.is_some() || cfg.skip_cert_verify)
    {
        warn!(
            "{PLUGIN}: 'fingerprint'/'name-cert-verify'/'skip-cert-verify' only \
             take effect on a TLS 1.2 cover — on a 1.3 cover the post-ServerHello \
             flight is undecryptable, so the embedded record tags are the only \
             authenticator"
        );
    }
    let tls_config = tls_config_for(cfg, client_fingerprint);
    TlsLayer::new(&tls_config).map_err(transport_to_proxy_err)
}

fn tls_config_for(cfg: &ShadowTlsConfig, client_fingerprint: Option<&str>) -> TlsConfig {
    // Drop 1.3-shaped uTLS profiles when v1 caps TLS at 1.2.
    let fingerprint = client_fingerprint
        .filter(|_| cfg.version != 1)
        .map(str::to_string);
    TlsConfig {
        alpn: cfg.alpn.clone(),
        skip_cert_verify: cfg.skip_cert_verify,
        verify_name: cfg.verify_name.clone(),
        cert_pin: cfg.cert_pin,
        client_cert: cfg.client_cert.clone(),
        // v2 servers break on X25519MLKEM768; strip after profile shaping to keep per-profile classical curves.
        curves: None,
        strip_hybrid_pq: cfg.version == 2,
        fingerprint,
        // v3 keeps the TLS 1.2 floor (1.3 is still offered for compat session ID; 1.2 covers auth at ServerHello).
        min_version: Some(TlsVersion::Tls12),
        max_version: (cfg.version == 1).then_some(TlsVersion::Tls12),
        // Session tickets break ClientHello session-id patching and can omit the 32-byte legacy_session_id.
        disable_session_cache: true,
        ..TlsConfig::new(&cfg.host)
    }
}

pub async fn dial(
    cfg: &ShadowTlsConfig,
    tls: &TlsLayer,
    server_host: &str,
    server_port: u16,
    dialer: &dyn crate::dialer::TcpDialer,
    internal: bool,
) -> Result<Box<dyn Stream>> {
    debug!(
        "{PLUGIN}: dialing {server_host}:{server_port} via cover={} version={}",
        cfg.host, cfg.version
    );
    let tcp = dialer
        .dial(server_host, server_port, internal)
        .await
        .map_err(MeowError::Io)?;
    handshake_over(cfg, tls, Box::new(tcp)).await
}

pub async fn handshake_over(
    cfg: &ShadowTlsConfig,
    tls: &TlsLayer,
    stream: Box<dyn Stream>,
) -> Result<Box<dyn Stream>> {
    shadow_tls::dial(
        stream,
        tls,
        cfg.version,
        cfg.password.as_bytes(),
        cfg.strict_mode,
    )
    .await
    .map_err(transport_to_proxy_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_opts_cases() {
        let cases: &[(&str, bool)] = &[
            ("host=cover.example.com", false),
            ("host=cover.example.com;password=psk", false),
            ("host=h;version=1;password=p", true),
            ("host=h;version=2;password=p", true),
            ("host=h;version=3;password=p", true),
            ("host=h;version=2;password=p;alpn=h2,http/1.1", true),
            ("host=h;version=2;alpn=", true),
            ("host=h;version=2;skip-cert-verify=true", true),
            ("host=h;version=2;name-cert-verify=real.example.com", true),
            (
                "host=h;version=2;fingerprint=aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:\
                 88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
                true,
            ),
            ("host=h;version=0", false),
            ("host=h;version=4", false),
            ("host=h;version=three", false),
            ("version=2;password=psk", false),
            ("", false),
            ("host=h;version=2;fingerprint=chrome", false),
            ("host=h;version=2;fingerprint=zz", false),
            ("host=h;version=2;skip-cert-verify=bogus", false),
            ("host=h;version=3;strict-mode=bogus", false),
            ("host=h;version=3;strict-mode=true", true),
            ("host=h;version=2;fingerprint=", true),
            ("host=h;version=2;name-cert-verify=", true),
            ("host=h;version=2;certificate=nonexistent.pem", false),
            ("host=h;version=2;certificate=-----BEGIN X-----\nPEM", false),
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
    fn tls_config_for_strips_v2_hybrid_groups() {
        for (version, strip) in [(1u8, false), (2, true), (3, false)] {
            let cfg = parse_opts(&format!("host=h;version={version};password=p")).unwrap();
            let tls = tls_config_for(&cfg, None);
            assert_eq!(tls.strip_hybrid_pq, strip, "version {version}");
            assert!(
                tls.curves.is_none(),
                "version {version} must not pin a whole list"
            );
        }
        let cfg = parse_opts("host=h;version=2;password=p").unwrap();
        for fp in ["chrome", "firefox", "android", "random", "randomized"] {
            let tls = tls_config_for(&cfg, Some(fp));
            assert!(tls.strip_hybrid_pq, "{fp}");
            assert!(tls.curves.is_none(), "{fp} must keep its own list");
            assert_eq!(tls.fingerprint.as_deref(), Some(fp));
        }
    }

    #[test]
    fn parse_opts_defaults() {
        let cfg = parse_opts("host=cover.example.com;version=2").unwrap();
        assert_eq!(cfg.alpn, ["h2", "http/1.1"], "upstream DefaultALPN");
        assert!(cfg.password.is_empty());
        assert!(cfg.verify_name.is_none());
        assert!(cfg.cert_pin.is_none());

        let cfg = parse_opts("host=cover.example.com;version=2;alpn=").unwrap();
        assert!(cfg.alpn.is_empty(), "explicit alpn= must not re-default");
    }

    #[test]
    fn parse_opts_full() {
        let cfg = parse_opts(
            "host=cover.example.com;password=psk;version=3;alpn=h3,h2;\
             skip-cert-verify=true;name-cert-verify=real.example.com;\
             fingerprint=AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
        )
        .unwrap();
        assert_eq!(cfg.version, 3);
        assert_eq!(cfg.alpn, ["h3", "h2"]);
        assert!(cfg.skip_cert_verify);
        assert_eq!(cfg.verify_name.as_deref(), Some("real.example.com"));
        assert!(cfg.cert_pin.is_some());
    }

    #[test]
    fn build_tls_layer_bounds() {
        for v in 1..=3u8 {
            let cfg = parse_opts(&format!("host=cover.example.com;version={v}")).unwrap();
            build_tls_layer(&cfg, None).unwrap_or_else(|e| panic!("v{v}: {e}"));
        }
        let cfg = parse_opts("host=cover.example.com;version=3").unwrap();
        build_tls_layer(&cfg, Some("chrome")).unwrap();
        let cfg = parse_opts("host=cover.example.com;version=1").unwrap();
        build_tls_layer(&cfg, Some("chrome")).unwrap();
    }

    #[test]
    fn tls_config_for_shapes_per_version() {
        use meow_transport::tls::TlsVersion;
        for v in 1..=3u8 {
            let cfg = parse_opts(&format!("host=cover.example.com;version={v}")).unwrap();
            let c = tls_config_for(&cfg, None);
            assert_eq!(c.min_version, Some(TlsVersion::Tls12), "v{v} floor");
            assert_eq!(
                c.max_version,
                (v == 1).then_some(TlsVersion::Tls12),
                "v{v} cap"
            );
            assert_eq!(
                c.strip_hybrid_pq,
                v == 2,
                "v{v} hybrid-group strip applies to v2"
            );
            assert!(c.curves.is_none(), "v{v} must not replace the group list");
            assert!(
                c.disable_session_cache,
                "v{v} must opt out of BoringSSL's shared session cache"
            );
        }
        let cleared = parse_opts(
            "host=cover.example.com;version=2;\
             name-cert-verify=real.example.com;name-cert-verify=;\
             fingerprint=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef;\
             fingerprint=",
        )
        .unwrap();
        assert!(cleared.verify_name.is_none());
        assert!(cleared.cert_pin.is_none());
        let cfg = parse_opts("host=cover.example.com;version=2").unwrap();
        let c = tls_config_for(&cfg, Some("chrome"));
        assert!(c.strip_hybrid_pq && c.curves.is_none() && c.fingerprint.is_some());
        let cfg = parse_opts("host=cover.example.com;version=1").unwrap();
        let c = tls_config_for(&cfg, Some("chrome"));
        assert!(
            c.fingerprint.is_none(),
            "v1 must not carry a 1.3-shaped profile"
        );
    }

    #[test]
    fn strict_mode_parses() {
        let cfg = parse_opts("host=h;password=supersecret;version=3;strict-mode=true").unwrap();
        assert!(cfg.strict_mode);
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("supersecret"),
            "Debug must redact password: {dbg}"
        );
        assert!(dbg.contains("[redacted]"), "{dbg}");
        let cfg = parse_opts("host=h;version=3").unwrap();
        assert!(!cfg.strict_mode);
    }
}
