use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use meow_common::{MeowError, Result};
use meow_transport::{
    tls::{ClientCert, EchOpts, TlsConfig, TlsLayer},
    ws::{WsConfig, WsLayer},
    Transport,
};
use tracing::{debug, warn};

use crate::plugin_util::{
    format_ws_authority, load_pem_or_path, normalize_ws_path, parse_bool_strict, parse_cert_pin,
    pem_source, read_cert_file, sip003_opts, sni_from_authority,
};
use crate::transport_to_proxy_err;

const PLUGIN: &str = "gost-plugin";
const RELOAD_STAT_COOLDOWN: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct GostPluginConfig {
    pub host: String,
    pub path: String,
    pub tls: bool,
    pub mux: bool,
    pub headers: HashMap<String, String>,
    pub skip_cert_verify: bool,
    pub name_cert_verify: Option<String>,
    pub cert_pin: Option<[u8; 32]>,
    pub client_cert: Option<ClientCert>,
    pub client_cert_source: Option<ClientCertSource>,
    pub ech: Option<EchOpts>,
}

#[derive(Debug, Clone, Default)]
pub struct ClientCertSource {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    // Anchor canonical parent dir from initial load so post-load symlink swaps cannot escape.
    cert_dir: Option<PathBuf>,
    key_dir: Option<PathBuf>,
    // Captured before load so the first dial reuses TlsLayer while catching concurrent rewrites.
    cert_stamp: Option<FileStamp>,
    key_stamp: Option<FileStamp>,
}

fn canonical_parent(path: &std::path::Path) -> Option<PathBuf> {
    std::fs::canonicalize(path)
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
}

fn read_contained_cert(
    path: &std::path::Path,
    allowed_dir: Option<&std::path::Path>,
) -> Option<Vec<u8>> {
    let canon = std::fs::canonicalize(path).ok()?;
    if let Some(dir) = allowed_dir {
        if !canon.starts_with(dir) {
            return None;
        }
    }
    read_cert_file(&canon).ok()
}

pub fn parse_opts(s: &str) -> Result<GostPluginConfig> {
    // Upstream defaults: host="bing.com", mux=true.
    let mut cfg = GostPluginConfig {
        host: "bing.com".to_string(),
        path: "/".to_string(),
        tls: false,
        mux: true,
        headers: HashMap::new(),
        skip_cert_verify: false,
        name_cert_verify: None,
        cert_pin: None,
        client_cert: None,
        client_cert_source: None,
        ech: None,
    };
    let mut mode_seen = false;
    let mut cert_pem: Option<Vec<u8>> = None;
    let mut key_pem: Option<Vec<u8>> = None;
    let mut cert_src = None;
    let mut key_src = None;
    let mut cert_stamp = None;
    let mut key_stamp = None;
    let mut ech_enable = false;
    let mut ech_config: Option<String> = None;

    for (key, value) in sip003_opts(s) {
        match key.as_str() {
            "mode" => {
                if value.eq_ignore_ascii_case("websocket") || value.eq_ignore_ascii_case("ws") {
                    mode_seen = true;
                } else {
                    return Err(MeowError::Config(format!(
                        "{PLUGIN}: unsupported mode '{value}' (only 'websocket'/'ws' is supported)"
                    )));
                }
            }
            "host" => {
                if value.is_empty() {
                    return Err(MeowError::Config(format!(
                        "{PLUGIN}: 'host' must not be empty"
                    )));
                }
                cfg.host = value;
            }
            "path" => cfg.path = normalize_ws_path(PLUGIN, &value)?,
            "tls" => cfg.tls = parse_bool_strict(&value, PLUGIN, "tls")?,
            "mux" => cfg.mux = parse_bool_strict(&value, PLUGIN, "mux")?,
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
            "certificate" => {
                cert_src = pem_source(&value).into_path();
                cert_stamp = cert_src.as_deref().and_then(file_stamp);
                cert_pem = Some(load_pem_or_path(&value, "certificate", PLUGIN)?);
            }
            "private-key" => {
                key_src = pem_source(&value).into_path();
                key_stamp = key_src.as_deref().and_then(file_stamp);
                key_pem = Some(load_pem_or_path(&value, "private-key", PLUGIN)?);
            }
            "ech-opts.enable" | "ech-enable" => {
                ech_enable = parse_bool_strict(&value, PLUGIN, "ech-opts.enable")?;
            }
            "ech-opts.config" | "ech-config" => ech_config = Some(value),
            "header" => {
                // Canonicalize Host so Host/host duplicates cannot race SNI/Host lookup.
                if let Some((k, v)) = value.split_once(':') {
                    let k = if k.trim().eq_ignore_ascii_case("host") {
                        "Host"
                    } else {
                        k.trim()
                    };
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
                    // Omit value from log: malformed header may hold a credential.
                    warn!("{PLUGIN}: ignoring malformed header entry (expected 'Key:Value')");
                }
            }
            other => {
                warn!("{PLUGIN}: ignoring unknown opt '{}'", other);
            }
        }
    }

    if !mode_seen {
        return Err(MeowError::Config(format!(
            "{PLUGIN}: missing required 'mode=websocket' opt"
        )));
    }

    match (cert_pem, key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            cfg.client_cert = Some(ClientCert { cert_pem, key_pem });
            cfg.client_cert_source = Some(ClientCertSource {
                cert_dir: cert_src.as_deref().and_then(canonical_parent),
                key_dir: key_src.as_deref().and_then(canonical_parent),
                cert_path: cert_src,
                key_path: key_src,
                cert_stamp,
                key_stamp,
            });
        }
        (None, None) => {}
        _ => {
            return Err(MeowError::Config(format!(
                "{PLUGIN}: 'certificate' and 'private-key' must both be set"
            )));
        }
    }

    if cfg.cert_pin.is_some() && !cfg.tls {
        return Err(MeowError::Config(format!(
            "{PLUGIN}: 'fingerprint' requires tls=true"
        )));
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

pub struct ReloadableTlsLayer {
    inner: Arc<ReloadableTlsInner>,
}

struct ReloadableTlsInner {
    tls_config: TlsConfig,
    source: Option<ClientCertSource>,
    reload_lock: parking_lot::Mutex<()>,
    stat_in_flight: AtomicBool,
    state: parking_lot::Mutex<TlsReloadState>,
}

struct StatInFlightGuard<'a>(&'a AtomicBool);
impl Drop for StatInFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct TlsReloadState {
    layer: Arc<TlsLayer>,
    cert: ClientCert,
    // Consumed even on reload failure so a broken file is not re-read/re-warned every dial.
    cert_stamp: Option<FileStamp>,
    key_stamp: Option<FileStamp>,
    last_stat: Option<Instant>,
}

// Include ino/ctime on unix to catch preserved-mtime rewrites (cp -p) and chmod fixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    mtime: SystemTime,
    len: u64,
    ext: (u64, i64, i64),
}

// Reject non-regular files (FIFO/device) so reading cannot block under reload_lock.
fn file_stamp(path: &std::path::Path) -> Option<FileStamp> {
    let md = std::fs::metadata(path).ok()?;
    if !md.is_file() {
        return None;
    }
    #[cfg(unix)]
    let ext = {
        use std::os::unix::fs::MetadataExt;
        (md.ino(), md.ctime(), md.ctime_nsec())
    };
    #[cfg(not(unix))]
    let ext = (0, 0, 0);
    Some(FileStamp {
        mtime: md.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        len: md.len(),
        ext,
    })
}

impl ReloadableTlsLayer {
    pub fn fingerprint(&self) -> Option<&str> {
        self.inner.tls_config.fingerprint.as_deref()
    }

    pub fn current(&self) -> Arc<TlsLayer> {
        self.inner.current()
    }

    pub async fn current_async(&self) -> Arc<TlsLayer> {
        let has_file_source = self
            .inner
            .source
            .as_ref()
            .is_some_and(|s| s.cert_path.is_some() || s.key_path.is_some());
        if !has_file_source {
            return Arc::clone(&self.inner.state.lock().layer);
        }
        {
            let st = self.inner.state.lock();
            if st
                .last_stat
                .is_some_and(|t| t.elapsed() < RELOAD_STAT_COOLDOWN)
            {
                return Arc::clone(&st.layer);
            }
        }
        if self
            .inner
            .stat_in_flight
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Arc::clone(&self.inner.state.lock().layer);
        }
        let inner = Arc::clone(&self.inner);
        match tokio::task::spawn_blocking(move || {
            let _guard = StatInFlightGuard(&inner.stat_in_flight);
            inner.current()
        })
        .await
        {
            Ok(layer) => layer,
            Err(_) => Arc::clone(&self.inner.state.lock().layer),
        }
    }
}

impl ReloadableTlsInner {
    fn current(&self) -> Arc<TlsLayer> {
        let Some(src) = &self.source else {
            return Arc::clone(&self.state.lock().layer);
        };
        if src.cert_path.is_none() && src.key_path.is_none() {
            return Arc::clone(&self.state.lock().layer);
        }
        let cert_obs = src.cert_path.as_deref().and_then(file_stamp);
        let key_obs = src.key_path.as_deref().and_then(file_stamp);
        {
            let mut st = self.state.lock();
            if cert_obs == st.cert_stamp && key_obs == st.key_stamp {
                st.last_stat = Some(Instant::now());
                return Arc::clone(&st.layer);
            }
        }

        let _reload_guard = self.reload_lock.lock();
        let cert_obs = src.cert_path.as_deref().and_then(file_stamp);
        let key_obs = src.key_path.as_deref().and_then(file_stamp);
        let (fallback_cert, fallback_key) = {
            let mut st = self.state.lock();
            if cert_obs == st.cert_stamp && key_obs == st.key_stamp {
                st.last_stat = Some(Instant::now());
                return Arc::clone(&st.layer);
            }
            (st.cert.cert_pem.clone(), st.cert.key_pem.clone())
        };

        let cert_pem = match &src.cert_path {
            Some(p) => match cert_obs.and_then(|_| read_contained_cert(p, src.cert_dir.as_deref()))
            {
                Some(b) => b,
                None => {
                    warn!(
                        "{PLUGIN}: cert reload missing, non-regular, escaped, or unreadable \
                         — keeping last pair"
                    );
                    // Only bump `last_stat` so transient read failures recover after cooldown.
                    let mut st = self.state.lock();
                    st.last_stat = Some(Instant::now());
                    return Arc::clone(&st.layer);
                }
            },
            None => fallback_cert,
        };
        let key_pem = match &src.key_path {
            Some(p) => match key_obs.and_then(|_| read_contained_cert(p, src.key_dir.as_deref())) {
                Some(b) => b,
                None => {
                    warn!(
                        "{PLUGIN}: key reload missing, non-regular, escaped, or unreadable \
                         — keeping last pair"
                    );
                    let mut st = self.state.lock();
                    st.last_stat = Some(Instant::now());
                    return Arc::clone(&st.layer);
                }
            },
            None => fallback_key,
        };

        let mut cfg = self.tls_config.clone();
        cfg.client_cert = Some(ClientCert {
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
        });
        let rebuilt = match TlsLayer::new(&cfg) {
            Ok(layer) => {
                debug!("{PLUGIN}: reloaded client certificate/key files");
                Some(Arc::new(layer))
            }
            Err(e) => {
                warn!("{PLUGIN}: cert/key reload invalid, keeping last pair: {e}");
                None
            }
        };

        let mut st = self.state.lock();
        if let Some(layer) = rebuilt {
            st.layer = layer;
            st.cert = ClientCert { cert_pem, key_pem };
        }
        st.cert_stamp = cert_obs;
        st.key_stamp = key_obs;
        st.last_stat = Some(Instant::now());
        Arc::clone(&st.layer)
    }
}

pub fn build_tls_layer(
    cfg: &GostPluginConfig,
    client_fingerprint: Option<&str>,
) -> Result<Option<ReloadableTlsLayer>> {
    if !cfg.tls {
        return Ok(None);
    }
    let raw_sni = cfg
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .filter(|h| !h.is_empty())
        .unwrap_or(cfg.host.as_str());
    let mut tls_config = TlsConfig::new(sni_from_authority(raw_sni).to_string());
    tls_config.alpn = vec!["http/1.1".to_string()];
    tls_config.skip_cert_verify = cfg.skip_cert_verify;
    tls_config.verify_name = cfg.name_cert_verify.clone();
    tls_config.cert_pin = cfg.cert_pin;
    tls_config.client_cert = cfg.client_cert.clone();
    tls_config.ech = cfg.ech.clone();
    tls_config.fingerprint = client_fingerprint.map(str::to_string);
    let layer = TlsLayer::new(&tls_config).map_err(transport_to_proxy_err)?;
    let initial_cert_stamp = cfg.client_cert_source.as_ref().and_then(|s| s.cert_stamp);
    let initial_key_stamp = cfg.client_cert_source.as_ref().and_then(|s| s.key_stamp);
    Ok(Some(ReloadableTlsLayer {
        inner: Arc::new(ReloadableTlsInner {
            tls_config,
            source: cfg.client_cert_source.clone(),
            reload_lock: parking_lot::Mutex::new(()),
            stat_in_flight: AtomicBool::new(false),
            state: parking_lot::Mutex::new(TlsReloadState {
                layer: Arc::new(layer),
                cert: cfg.client_cert.clone().unwrap_or(ClientCert {
                    cert_pem: Vec::new(),
                    key_pem: Vec::new(),
                }),
                cert_stamp: initial_cert_stamp,
                key_stamp: initial_key_stamp,
                last_stat: Some(Instant::now()),
            }),
        }),
    }))
}

pub fn build_ws_layer(cfg: &GostPluginConfig) -> Result<WsLayer> {
    let raw_host = cfg
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .filter(|h| !h.is_empty())
        .unwrap_or(cfg.host.as_str());
    let host_header = format_ws_authority(PLUGIN, raw_host)?;
    let mut extra_headers: Vec<(String, String)> = cfg
        .headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    // Match Go net/http's default User-Agent when the user did not supply one.
    if !cfg
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
    {
        extra_headers.push(("User-Agent".into(), "Go-http-client/1.1".into()));
    }
    WsLayer::new(WsConfig {
        path: cfg.path.clone(),
        host_header: Some(host_header),
        extra_headers,
        ..WsConfig::default()
    })
    .map(|l| l.with_half_close_on_shutdown(!cfg.mux))
    .map_err(transport_to_proxy_err)
}

#[allow(clippy::too_many_arguments)]
pub async fn dial(
    cfg: &GostPluginConfig,
    tls_layer: Option<&ReloadableTlsLayer>,
    ws_layer: &WsLayer,
    server_host: &str,
    server_port: u16,
    dialer: &dyn crate::dialer::TcpDialer,
    internal: bool,
) -> Result<Box<dyn meow_transport::Stream>> {
    let tcp = dialer
        .dial(server_host, server_port, internal)
        .await
        .map_err(MeowError::Io)?;

    handshake_over(cfg, tls_layer, ws_layer, server_host, server_port, tcp).await
}

pub async fn handshake_over(
    cfg: &GostPluginConfig,
    tls_layer: Option<&ReloadableTlsLayer>,
    ws_layer: &WsLayer,
    server_host: &str,
    server_port: u16,
    stream: Box<dyn meow_transport::Stream>,
) -> Result<Box<dyn meow_transport::Stream>> {
    debug!(
        "{PLUGIN}: dialing {}:{} tls={} host={} mux={}",
        server_host, server_port, cfg.tls, cfg.host, cfg.mux
    );

    if cfg.tls && tls_layer.is_none() {
        return Err(MeowError::Config(format!(
            "{PLUGIN}: tls=true but no TLS layer was built"
        )));
    }
    let tls_snapshot = match tls_layer {
        Some(layer) => Some(layer.current_async().await),
        None => None,
    };
    let stream: Box<dyn meow_transport::Stream> = if let Some(tls) = tls_snapshot.as_deref() {
        tls.connect(stream).await.map_err(transport_to_proxy_err)?
    } else {
        stream
    };

    let stream = ws_layer
        .connect(stream)
        .await
        .map_err(transport_to_proxy_err)?;

    if !cfg.mux {
        return Ok(stream);
    }
    // Match upstream `xtaci/smux.DefaultConfig()` keepalive (10s interval / 30s timeout).
    let session = std::sync::Arc::new(
        crate::mux::smux::Session::client_with_keepalive(
            stream,
            crate::mux::smux::MAX_RECEIVE_BUFFER,
            Duration::from_secs(10),
            Duration::from_secs(30),
        )
        .map_err(MeowError::Io)?,
    );
    let stream = session.open_stream().await.map_err(MeowError::Io)?;
    Ok(Box::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_opts_cases() {
        struct Case {
            name: &'static str,
            input: &'static str,
            check: fn(&Result<GostPluginConfig>) -> bool,
        }

        let cases = [
            Case {
                name: "upstream_defaults",
                input: "mode=websocket",
                check: |r| match r {
                    Ok(c) => c.host == "bing.com" && !c.tls && c.path == "/",
                    Err(_) => false,
                },
            },
            Case {
                name: "full",
                input: "mode=websocket;tls;mux=false;host=cdn.example.com;path=/ws;\
                        skip-cert-verify=true;header=CF-Token:abc;\
                        fingerprint=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                check: |r| match r {
                    Ok(c) => {
                        c.tls
                            && !c.mux
                            && c.host == "cdn.example.com"
                            && c.path == "/ws"
                            && c.skip_cert_verify
                            && c.cert_pin == Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
                            && c.headers.get("CF-Token").map(String::as_str) == Some("abc")
                    }
                    Err(_) => false,
                },
            },
            Case {
                name: "fingerprint_without_tls_errors",
                input: "mode=websocket;mux=false;\
                        fingerprint=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                check: |r| r.is_err(),
            },
            Case {
                name: "path_with_hash_errors",
                input: "mode=websocket;mux=false;path=/ws#frag",
                check: |r| r.is_err(),
            },
            Case {
                name: "fingerprint_utls_name_errors",
                input: "mode=websocket;mux=false;fingerprint=chrome",
                check: |r| r.is_err(),
            },
            Case {
                name: "fingerprint_bad_hex_errors",
                input: "mode=websocket;mux=false;fingerprint=zz",
                check: |r| r.is_err(),
            },
            Case {
                name: "fingerprint_wrong_len_errors",
                input: "mode=websocket;mux=false;fingerprint=aabb",
                check: |r| r.is_err(),
            },
            Case {
                name: "missing_mode_errors",
                input: "host=example.com",
                check: |r| r.is_err(),
            },
            Case {
                name: "bad_mode_errors",
                input: "mode=quic",
                check: |r| r.is_err(),
            },
            Case {
                name: "lone_certificate_errors",
                input: "mode=websocket;certificate=PEM",
                check: |r| r.is_err(),
            },
            Case {
                name: "cert_pair_ok",
                input: "mode=websocket;certificate=-----BEGIN CERTIFICATE-----x;\
                        private-key=-----BEGIN KEY-----k",
                check: |r| matches!(r, Ok(c) if c.client_cert.is_some()),
            },
            Case {
                name: "cert_path_unreadable_errors",
                input: "mode=websocket;certificate=/nonexistent/cert.pem",
                check: |r| r.is_err(),
            },
            Case {
                name: "ech_enable_without_config_errors",
                input: "mode=websocket;ech-opts.enable=true",
                check: |r| r.is_err(),
            },
            Case {
                name: "ech_enable_without_tls_errors",
                input: "mode=websocket;ech-opts.enable=true;ech-opts.config=QUJD",
                check: |r| r.is_err(),
            },
            Case {
                name: "ech_empty_decoded_config_errors",
                input: "mode=websocket;tls=true;ech-opts.enable=true;ech-opts.config=",
                check: |r| r.is_err(),
            },
            Case {
                name: "ech_config_decodes",
                input: "mode=websocket;tls=true;ech-opts.enable=true;ech-opts.config=QUJD",
                check: |r| match r {
                    Ok(c) => matches!(&c.ech, Some(EchOpts::Config(b)) if b == b"ABC"),
                    Err(_) => false,
                },
            },
            Case {
                name: "ech_bad_base64_errors",
                input: "mode=websocket;ech-opts.enable=true;ech-opts.config=!!!",
                check: |r| r.is_err(),
            },
            Case {
                name: "name_cert_verify",
                input: "mode=websocket;name-cert-verify=real.example.com",
                check: |r| matches!(r, Ok(c) if c.name_cert_verify.as_deref() == Some("real.example.com")),
            },
            Case {
                name: "unknown_key_ignored",
                input: "mode=websocket;foo=bar",
                check: |r| r.is_ok(),
            },
            Case {
                name: "ws_alias",
                input: "mode=ws",
                check: |r| r.is_ok(),
            },
            Case {
                name: "case_insensitive_keys",
                input: "MODE=websocket;MUX=false;HOST=Example.COM;PATH=/Up;TLS",
                check: |r| matches!(r, Ok(c) if c.tls && !c.mux
                    && c.host == "Example.COM" && c.path == "/Up"),
            },
            Case {
                name: "path_without_slash_normalized",
                input: "mode=websocket;mux=false;path=ws",
                check: |r| matches!(r, Ok(c) if c.path == "/ws"),
            },
            Case {
                name: "path_with_space_errors",
                input: "mode=websocket;mux=false;path=/a b",
                check: |r| r.is_err(),
            },
            Case {
                name: "bad_tls_bool_errors",
                input: "mode=websocket;tls=enbale",
                check: |r| r.is_err(),
            },
            Case {
                name: "bad_mux_bool_errors",
                input: "mode=websocket;mux=maybe",
                check: |r| r.is_err(),
            },
            Case {
                name: "bad_skip_cert_verify_errors",
                input: "mode=websocket;mux=false;skip-cert-verify=tru",
                check: |r| r.is_err(),
            },
            Case {
                name: "bad_ech_enable_bool_errors",
                input: "mode=websocket;mux=false;ech-opts.enable=yep;ech-opts.config=QUJD",
                check: |r| r.is_err(),
            },
        ];

        let mut failures = Vec::new();
        for case in &cases {
            let r = parse_opts(case.input);
            if !(case.check)(&r) {
                failures.push(format!("{}: {r:?}", case.name));
            }
        }
        assert!(failures.is_empty(), "parse_opts failures: {failures:?}");
    }

    #[test]
    fn invalid_path_error_never_echoes_the_value() {
        const PATH_TOKEN: &str = "q7X9vB2mK8pR4tZ6nL3w";
        let input = format!("mode=websocket;path=/ws?token={PATH_TOKEN}&label=bad value");
        let err = parse_opts(&input).unwrap_err().to_string();
        assert_eq!(
            err,
            "Config error: gost-plugin: 'path' contains an invalid character"
        );
        assert!(!err.contains(PATH_TOKEN), "{err}");
        for window in PATH_TOKEN.as_bytes().windows(4) {
            let fragment = std::str::from_utf8(window).unwrap();
            assert!(!err.contains(fragment), "{err}");
        }
    }

    #[test]
    fn parse_opts_empty_values() {
        assert!(parse_opts("mode=websocket;mux=false;host=").is_err());
        assert_eq!(
            parse_opts("mode=websocket;mux=false;path=").unwrap().path,
            "/"
        );
        assert!(parse_opts("mode=websocket;mux=false;name-cert-verify=")
            .unwrap()
            .name_cert_verify
            .is_none());
        assert!(parse_opts("mode=websocket;mux=false;fingerprint=")
            .unwrap()
            .cert_pin
            .is_none());
    }

    #[test]
    fn parse_opts_caps_header_count() {
        let mut opts = String::from("mode=websocket");
        for i in 0..meow_transport::MAX_EXTRA_HEADERS {
            use std::fmt::Write;
            write!(opts, ";header=H{i}:v").unwrap();
        }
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
    fn parse_opts_host_header_canonical() {
        let cfg =
            parse_opts("mode=websocket;mux=false;header=host:a.com;header=Host:b.com").unwrap();
        assert_eq!(cfg.headers.len(), 1);
        assert_eq!(cfg.headers.get("Host").map(String::as_str), Some("b.com"));
        assert!(!cfg.headers.contains_key("host"));
    }

    #[test]
    fn mux_defaults_to_true() {
        let cfg = parse_opts("mode=websocket").unwrap();
        assert!(cfg.mux);
        assert!(!parse_opts("mode=websocket;mux=false").unwrap().mux);
    }

    #[tokio::test]
    async fn dial_ws_smux_echo_round_trip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut ws = ws;
            use futures::{SinkExt, StreamExt};
            let mut buf = Vec::new();
            while let Some(msg) = ws.next().await {
                let Ok(msg) = msg else { return };
                if !msg.is_binary() {
                    continue;
                }
                buf.extend_from_slice(&msg.into_data());
                while buf.len() >= 8 {
                    let len = u16::from_le_bytes([buf[2], buf[3]]) as usize;
                    if buf.len() < 8 + len {
                        break;
                    }
                    let frame: Vec<u8> = buf.drain(..8 + len).collect();
                    if frame[1] == 2 {
                        let mut out = Vec::with_capacity(8 + len);
                        out.extend_from_slice(&frame[..8]);
                        out.extend_from_slice(&frame[8..]);
                        ws.send(tokio_tungstenite::tungstenite::Message::Binary(out.into()))
                            .await
                            .unwrap();
                    }
                }
            }
        });

        let cfg = parse_opts("mode=websocket;host=test.example;mux=true").unwrap();
        let ws = build_ws_layer(&cfg).unwrap();
        let dialer = crate::dialer::DirectDialer;
        let mut stream = dial(&cfg, None, &ws, "127.0.0.1", port, &dialer, false)
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.abort();
    }

    #[tokio::test]
    async fn dial_ws_echo_round_trip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut ws = ws;
            use futures::{SinkExt, StreamExt};
            while let Some(msg) = ws.next().await {
                let Ok(msg) = msg else { return };
                if msg.is_binary() {
                    ws.send(msg).await.unwrap();
                }
            }
        });

        let cfg = parse_opts("mode=websocket;host=test.example;mux=false").unwrap();
        let ws = build_ws_layer(&cfg).unwrap();
        let dialer = crate::dialer::DirectDialer;
        let mut stream = dial(&cfg, None, &ws, "127.0.0.1", port, &dialer, false)
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.abort();
    }

    async fn start_wss_echo(cn: &str) -> (u16, String, tokio::task::JoinHandle<()>) {
        use sha2::Digest;

        let ck = rcgen::generate_simple_self_signed(vec![cn.into()]).unwrap();
        let pin: String = sha2::Sha256::digest(ck.cert.der())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(
                    ck.cert.der().to_vec(),
                )],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
                ),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
            use futures::{SinkExt, StreamExt};
            while let Some(msg) = ws.next().await {
                let Ok(msg) = msg else { return };
                if msg.is_binary() {
                    ws.send(msg).await.unwrap();
                }
            }
        });
        (port, pin, server)
    }

    #[tokio::test]
    async fn dial_wss_cert_pin_round_trip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (port, pin, server) = start_wss_echo("test.example").await;
        let cfg = parse_opts(&format!(
            "mode=websocket;tls;mux=false;host=test.example;fingerprint={pin}"
        ))
        .unwrap();
        let tls = build_tls_layer(&cfg, None).unwrap();
        let ws = build_ws_layer(&cfg).unwrap();
        let dialer = crate::dialer::DirectDialer;
        let mut stream = dial(&cfg, tls.as_ref(), &ws, "127.0.0.1", port, &dialer, false)
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.abort();
    }

    #[tokio::test]
    async fn dial_wss_wrong_pin_rejected_despite_skip_cert_verify() {
        let (port, _pin, server) = start_wss_echo("test.example").await;
        let cfg = parse_opts(
            "mode=websocket;tls;mux=false;host=test.example;\
             skip-cert-verify=true;\
             fingerprint=0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        let tls = build_tls_layer(&cfg, None).unwrap();
        let ws = build_ws_layer(&cfg).unwrap();
        let dialer = crate::dialer::DirectDialer;
        match dial(&cfg, tls.as_ref(), &ws, "127.0.0.1", port, &dialer, false).await {
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("TLS") || msg.contains("tls") || msg.contains("certificate"),
                    "expected a TLS verification failure, got: {msg}"
                );
            }
            Ok(_) => panic!("a non-matching pin must reject the handshake"),
        }
        server.abort();
    }

    #[tokio::test]
    async fn dial_ws_host_header_overrides_host_opt() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn one_round(opts: &str) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel::<String>();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tx = Some(tx);
                let mut ws = tokio_tungstenite::accept_hdr_async(
                    tcp,
                    #[allow(
                        clippy::result_large_err,
                        reason = "tungstenite callback signature is fixed"
                    )]
                    move |req: &http::Request<()>,
                          resp: http::Response<()>|
                          -> std::result::Result<
                        http::Response<()>,
                        http::Response<Option<String>>,
                    > {
                        if let Some(tx) = tx.take() {
                            let host = req
                                .headers()
                                .get(http::header::HOST)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let _ = tx.send(host);
                        }
                        Ok(resp)
                    },
                )
                .await
                .unwrap();
                use futures::{SinkExt, StreamExt};
                while let Some(msg) = ws.next().await {
                    let Ok(msg) = msg else { return };
                    if msg.is_binary() {
                        ws.send(msg).await.unwrap();
                    }
                }
            });

            let cfg = parse_opts(opts).unwrap();
            let ws = build_ws_layer(&cfg).unwrap();
            let dialer = crate::dialer::DirectDialer;
            let mut stream = dial(&cfg, None, &ws, "127.0.0.1", port, &dialer, false)
                .await
                .unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            server.abort();
            rx.await.unwrap()
        }

        assert_eq!(
            one_round("mode=websocket;mux=false;host=test.example;header=Host:cdn.override").await,
            "cdn.override"
        );
        assert_eq!(
            one_round("mode=websocket;mux=false;host=test.example").await,
            "test.example"
        );
    }

    #[test]
    fn reloadable_tls_layer_reloads_changed_cert_files() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        let write_pair = |cn: &str, cert_pad: &str| {
            let ck = rcgen::generate_simple_self_signed(vec![cn.to_string()]).unwrap();
            std::fs::write(&cert_path, format!("{}{cert_pad}", ck.cert.pem())).unwrap();
            std::fs::write(&key_path, ck.key_pair.serialize_pem()).unwrap();
        };
        write_pair("one.example", "");

        let cfg = parse_opts(&format!(
            "mode=websocket;tls;mux=false;host=test.example;\
             certificate={};private-key={}",
            cert_path.display(),
            key_path.display()
        ))
        .unwrap();
        let src = cfg.client_cert_source.as_ref().unwrap();
        assert_eq!(src.cert_path.as_deref(), Some(cert_path.as_path()));
        assert_eq!(src.key_path.as_deref(), Some(key_path.as_path()));

        let holder = build_tls_layer(&cfg, None).unwrap().unwrap();
        let l1 = holder.current();
        assert!(
            Arc::ptr_eq(&l1, &holder.current()),
            "unchanged files must reuse the built layer"
        );

        // Trailing newline changes length for coarse-mtime filesystems.
        write_pair("two.example", "\n");
        let l2 = holder.current();
        assert!(
            !Arc::ptr_eq(&l1, &l2),
            "a changed cert/key file must rebuild the layer"
        );

        std::fs::write(&key_path, b"definitely not a pem, and longer").unwrap();
        let l3 = holder.current();
        assert!(
            Arc::ptr_eq(&l2, &l3),
            "an invalid reload must keep the last-good layer"
        );
        assert!(Arc::ptr_eq(&l3, &holder.current()));

        std::fs::remove_file(&cert_path).unwrap();
        let l4 = holder.current();
        assert!(
            Arc::ptr_eq(&l3, &l4),
            "a missing file keeps the last-good layer"
        );
        // Transient removal must not lock onto a missing stamp: restoring valid files must reload.
        write_pair("three.example", "\n\n");
        let l5 = holder.current();
        assert!(
            !Arc::ptr_eq(&l4, &l5),
            "restoring cert/key after a transient read failure must reload"
        );
    }

    #[test]
    fn reloadable_tls_layer_inline_pem_never_reloads() {
        let cfg = parse_opts(
            "mode=websocket;tls;mux=false;\
             certificate=-----BEGIN CERTIFICATE-----x;\
             private-key=-----BEGIN KEY-----k",
        )
        .unwrap();
        let src = cfg.client_cert_source.as_ref().unwrap();
        assert!(src.cert_path.is_none() && src.key_path.is_none());
        assert!(build_tls_layer(&cfg, None).is_err());
    }

    #[test]
    fn build_tls_layer_forwards_client_fingerprint() {
        let cfg = parse_opts("mode=websocket;tls=true;mux=false").unwrap();
        let holder = build_tls_layer(&cfg, Some("chrome")).unwrap().unwrap();
        assert_eq!(holder.fingerprint(), Some("chrome"));
    }
}
