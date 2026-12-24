use crate::dialer::UdpTarget;
#[cfg(feature = "ech-tls-tunnel")]
use crate::ech_tls_tunnel::{self, EchTlsTunnelConfig};
#[cfg(feature = "gost-plugin")]
use crate::gost_plugin;
#[cfg(feature = "jls")]
use crate::jls_plugin;
#[cfg(feature = "kcptun")]
use crate::kcptun_plugin;
#[cfg(feature = "restls")]
use crate::restls_plugin;
#[cfg(feature = "shadow-tls")]
use crate::shadow_tls_plugin;
#[cfg(feature = "ss-v2ray-plugin")]
use crate::v2ray_plugin::{self, V2rayPluginConfig};
use async_trait::async_trait;
use meow_common::atomic::{checked_increment, AtomicU};
use meow_common::{
    AdapterType, MeowError, Metadata, Network, PollPacketConn, ProxyAdapter, ProxyConn,
    ProxyHealth, ProxyPacketConn, Result,
};
#[cfg(feature = "ss-obfs")]
use meow_transport::simple_obfs::client::{HttpObfs, TlsObfs};
#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "shadow-tls",
    feature = "ech-tls-tunnel"
))]
use meow_transport::tls::TlsLayer;
use shadowsocks::config::{Mode, ReplayAttackPolicy, ServerAddr, ServerConfig, ServerType};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::plugin::{Plugin, PluginConfig, PluginMode};
use shadowsocks::relay::udprelay::crypto_io::{decrypt_server_payload, encrypt_client_payload};
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::relay::udprelay::proxy_socket::UdpSocketType;
use shadowsocks::relay::udprelay::{DatagramReceive, DatagramSend, DatagramSocket, ProxySocket};
use shadowsocks::relay::Address;
use shadowsocks::ProxyClientStream;
use smol_str::SmolStr;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use tracing::debug;
#[cfg(any(feature = "restls", feature = "jls"))]
use tracing::warn;

#[cfg(feature = "ss-obfs")]
#[derive(Debug, Clone)]
pub enum BuiltinObfs {
    Http { host: String },
    Tls { server: String },
}

#[allow(
    clippy::large_enum_variant,
    reason = "external-plugin boxing would add an indirection to the overwhelmingly-common no-plugin arm; the variant spread is bounded by in-tree plugins"
)]
enum PluginKind {
    None,
    /// Keeps the subprocess alive for the adapter's lifetime.
    External(#[allow(dead_code)] Plugin),
    #[cfg(feature = "ss-obfs")]
    Obfs(BuiltinObfs),
    #[cfg(feature = "ss-v2ray-plugin")]
    V2ray(
        V2rayPluginConfig,
        Option<TlsLayer>,
        meow_transport::ws::WsLayer,
    ),
    #[cfg(feature = "gost-plugin")]
    Gost(
        gost_plugin::GostPluginConfig,
        Option<gost_plugin::ReloadableTlsLayer>,
        meow_transport::ws::WsLayer,
    ),
    #[cfg(feature = "shadow-tls")]
    ShadowTls(shadow_tls_plugin::ShadowTlsConfig, TlsLayer),
    #[cfg(feature = "restls")]
    Restls(restls_plugin::RestlsPluginConfig),
    #[cfg(feature = "jls")]
    Jls(jls_plugin::JlsPluginConfig),
    #[cfg(feature = "kcptun")]
    Kcptun(Arc<kcptun_plugin::KcptunClient>),
    #[cfg(feature = "ech-tls-tunnel")]
    EchTlsTunnel(EchTlsTunnelConfig, TlsLayer, meow_transport::ws::WsLayer),
}

impl PluginKind {
    fn udp_block_reason(&self) -> Option<&'static str> {
        match self {
            #[cfg(feature = "ss-v2ray-plugin")]
            PluginKind::V2ray(..) => Some("v2ray-plugin does not support UDP relay"),
            #[cfg(feature = "gost-plugin")]
            PluginKind::Gost(..) => Some("gost-plugin does not support UDP relay"),
            #[cfg(feature = "shadow-tls")]
            PluginKind::ShadowTls(..) => Some("shadow-tls does not support UDP relay"),
            #[cfg(feature = "restls")]
            PluginKind::Restls(..) => Some("restls does not support UDP relay"),
            #[cfg(feature = "jls")]
            PluginKind::Jls(..) => Some("jls does not support UDP relay"),
            #[cfg(feature = "ech-tls-tunnel")]
            PluginKind::EchTlsTunnel(..) => Some("ech-tls-tunnel does not support UDP relay"),
            _ => None,
        }
    }
}

/// Shared with mux sessions so the SIP003 plugin handle outlives the adapter if needed.
struct SsCore {
    #[allow(dead_code, reason = "read only by feature-gated plugin arms")]
    server: SmolStr,
    #[allow(dead_code, reason = "read only by feature-gated plugin arms")]
    port: u16,
    server_config: ServerConfig,
    context: shadowsocks::context::SharedContext,
    plugin: PluginKind,
    dialer: Arc<dyn crate::dialer::TcpDialer>,
}

pub struct ShadowsocksAdapter {
    name: SmolStr,
    core: Arc<SsCore>,
    addr_str: SmolStr,
    support_udp: bool,
    health: ProxyHealth,
    #[cfg(feature = "mux")]
    mux: Option<Arc<crate::mux::MuxClient>>,
}

impl ShadowsocksAdapter {
    #[allow(
        clippy::too_many_arguments,
        reason = "SS node params are flat config fields; a builder adds indirection without fewer call-site args"
    )]
    pub fn new(
        name: &str,
        server: &str,
        port: u16,
        password: &str,
        cipher: &str,
        udp: bool,
        plugin_name: Option<&str>,
        plugin_opts: Option<&str>,
        client_fingerprint: Option<&str>,
        dialer: Arc<dyn crate::dialer::TcpDialer>,
    ) -> Result<Self> {
        Self::build(
            name,
            server,
            port,
            password,
            cipher,
            udp,
            plugin_name,
            plugin_opts,
            client_fingerprint,
            dialer,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "SS node params are flat config fields; a builder adds indirection without fewer call-site args"
    )]
    fn build(
        name: &str,
        server: &str,
        port: u16,
        password: &str,
        cipher: &str,
        udp: bool,
        plugin_name: Option<&str>,
        plugin_opts: Option<&str>,
        client_fingerprint: Option<&str>,
        dialer: Arc<dyn crate::dialer::TcpDialer>,
    ) -> Result<Self> {
        let _ = client_fingerprint;
        let normalized_cipher = normalize_ss_cipher(cipher);
        let cipher_kind = normalized_cipher
            .parse::<CipherKind>()
            .map_err(|_| MeowError::Config("unknown cipher".to_string()))?;
        let mut server_config =
            ServerConfig::new((server, port), password, cipher_kind).map_err(|e| {
                MeowError::Config(format!(
                    "invalid ss config: {}",
                    sanitize_server_config_error(&e)
                ))
            })?;
        let mut raw_context = Context::new(ServerType::Local);
        // Reject replayed/reflected salts in production (AEAD-v1 uses symmetric PSK in both directions).
        raw_context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        let context = SharedContext::new(raw_context);
        let addr_str = SmolStr::from(format!("{server}:{port}"));

        let normalized_plugin = plugin_name
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| (name, name.to_ascii_lowercase()));
        let plugin = match normalized_plugin
            .as_ref()
            .map(|(orig, lower)| (*orig, lower.as_str()))
        {
            #[cfg(feature = "ss-obfs")]
            Some((_, p)) if is_builtin_obfs_plugin(p) => {
                let cfg = parse_obfs_opts(plugin_opts, server)?;
                debug!("SS '{}' using built-in simple-obfs ({:?})", name, cfg);
                PluginKind::Obfs(cfg)
            }
            #[cfg(feature = "ss-v2ray-plugin")]
            Some((_, "v2ray-plugin")) => {
                let cfg = v2ray_plugin::parse_opts(plugin_opts.unwrap_or(""))?;
                debug!(
                    "SS '{}' using built-in v2ray-plugin: tls={} host={} mux={}",
                    name, cfg.tls, cfg.host, cfg.mux
                );
                let tls = v2ray_plugin::build_tls_layer(&cfg, server, client_fingerprint)?;
                let ws = v2ray_plugin::build_ws_layer(&cfg, server)?;
                PluginKind::V2ray(cfg, tls, ws)
            }
            #[cfg(feature = "gost-plugin")]
            Some((_, "gost-plugin")) => {
                let cfg = gost_plugin::parse_opts(plugin_opts.unwrap_or(""))?;
                debug!(
                    "SS '{}' using built-in gost-plugin: tls={} host={} mux={}",
                    name, cfg.tls, cfg.host, cfg.mux
                );
                let tls = gost_plugin::build_tls_layer(&cfg, client_fingerprint)?;
                let ws = gost_plugin::build_ws_layer(&cfg)?;
                PluginKind::Gost(cfg, tls, ws)
            }

            #[cfg(feature = "shadow-tls")]
            Some((_, "shadow-tls")) => {
                let cfg = shadow_tls_plugin::parse_opts(plugin_opts.unwrap_or(""))?;
                debug!(
                    "SS '{}' using built-in shadow-tls: host={} version={} alpn={:?}",
                    name, cfg.host, cfg.version, cfg.alpn
                );
                let tls = shadow_tls_plugin::build_tls_layer(&cfg, client_fingerprint)?;
                PluginKind::ShadowTls(cfg, tls)
            }

            #[cfg(feature = "restls")]
            Some((_, "restls")) => {
                let cfg = restls_plugin::parse_opts(plugin_opts.unwrap_or(""))?;
                debug!(
                    "SS '{}' using built-in restls: host={} version-hint={}",
                    name, cfg.host, cfg.version_hint
                );
                // Record-level client uses a fixed ClientHello shape.
                if client_fingerprint.is_some() {
                    warn!("SS '{name}': client-fingerprint has no effect on restls");
                }
                PluginKind::Restls(cfg)
            }

            #[cfg(feature = "jls")]
            Some((_, "jls")) => {
                let cfg = jls_plugin::parse_opts(plugin_opts.unwrap_or(""))?;
                debug!("SS '{}' using built-in jls: host={}", name, cfg.host);
                // Record-level client uses a fixed ClientHello shape.
                if client_fingerprint.is_some() {
                    warn!("SS '{name}': client-fingerprint has no effect on jls");
                }
                PluginKind::Jls(cfg)
            }

            #[cfg(feature = "kcptun")]
            Some((_, "kcptun")) => {
                let cfg = kcptun_plugin::parse_opts(plugin_opts.unwrap_or(""))?;
                debug!(
                    "SS '{}' using built-in kcptun: crypt={} mode={} conn={} nocomp={}",
                    name, cfg.crypt, cfg.mode, cfg.conn, cfg.no_comp
                );
                PluginKind::Kcptun(Arc::new(kcptun_plugin::KcptunClient::new(
                    cfg,
                    server,
                    port,
                    Arc::clone(&dialer),
                )))
            }

            #[cfg(feature = "ech-tls-tunnel")]
            Some((_, "ech-tls-tunnel")) => {
                let cfg = ech_tls_tunnel::parse_opts(plugin_opts.unwrap_or(""))?;
                debug!(
                    "SS '{}' using built-in ech-tls-tunnel: sni={} ech_config_len={}",
                    name,
                    cfg.sni,
                    cfg.ech_config.len()
                );
                let tls = ech_tls_tunnel::build_tls_layer(&cfg, client_fingerprint)?;
                let ws = ech_tls_tunnel::build_ws_layer(&cfg)?;
                PluginKind::EchTlsTunnel(cfg, tls, ws)
            }

            Some((pname, _)) => {
                if let Some(feature) = missing_plugin_feature(pname) {
                    return Err(MeowError::Config(format!(
                        "plugin '{pname}' is not compiled into this build; rebuild with `--features {feature}`"
                    )));
                }
                if dialer.is_proxy() {
                    return Err(MeowError::Config(format!(
                        "ss: `dialer-proxy` is not supported with external SIP003 plugin '{pname}'"
                    )));
                }
                // Strip SIP003u transport `mode=` so it selects PluginMode without leaking to the plugin process.
                let (plugin_mode, filtered_opts) = extract_sip003_plugin_mode(plugin_opts);
                let plugin_config = PluginConfig {
                    plugin: pname.to_string(),
                    plugin_opts: filtered_opts,
                    plugin_args: vec![],
                    plugin_mode,
                };
                let started =
                    Plugin::start(&plugin_config, server_config.addr(), PluginMode::Client)
                        .map_err(|e| {
                            MeowError::Config(format!("failed to start ss plugin '{pname}': {e}"))
                        })?;
                server_config.set_plugin_addr(ServerAddr::SocketAddr(started.local_addr()));
                server_config.set_plugin(plugin_config);
                debug!("SS plugin '{}' started on {}", pname, started.local_addr());
                PluginKind::External(started)
            }
            None => PluginKind::None,
        };

        let core = Arc::new(SsCore {
            server: SmolStr::from(server),
            port,
            server_config,
            context,
            plugin,
            dialer,
        });

        Ok(Self {
            name: SmolStr::from(name),
            core,
            addr_str,
            support_udp: udp,
            health: ProxyHealth::new(),
            #[cfg(feature = "mux")]
            mux: None,
        })
    }

    /// Requires a sing-box / mihomo SS inbound with multiplex enabled (Xray Mux.Cool is VLESS-only).
    #[cfg(feature = "mux")]
    pub fn with_mux(mut self, options: crate::mux::MuxOptions) -> Self {
        use crate::mux::{MuxClient, MUX_DESTINATION_FQDN, MUX_DESTINATION_PORT};
        use std::sync::Arc as StdArc;

        let core = Arc::clone(&self.core);
        let dial: crate::mux::DialFn = StdArc::new(move || {
            let core = Arc::clone(&core);
            Box::pin(async move {
                let addr = Address::DomainNameAddress(
                    MUX_DESTINATION_FQDN.to_string(),
                    MUX_DESTINATION_PORT,
                );
                core.dial_tcp_stream(addr, false).await
            })
        });
        self.mux = Some(MuxClient::new(dial, options));
        self
    }

    /// True when an external SIP003 plugin handles UDP via its local listener (must not be chain-routed).
    fn plugin_owns_udp(&self) -> bool {
        matches!(self.core.plugin, PluginKind::External(_))
            && self
                .core
                .server_config
                .plugin()
                .is_some_and(|p| p.plugin_mode.enable_udp())
    }

    fn udp_via_chain(&self) -> bool {
        self.core.dialer.is_proxy() && !self.plugin_owns_udp()
    }

    async fn dial_udp_via_front(
        &self,
        target: UdpTarget,
        internal: bool,
    ) -> Result<(Arc<dyn ProxyPacketConn>, UdpTarget)> {
        let target_for_resolve = target.clone();
        match crate::dialer::dial_udp_with_name_fallback(
            self.core.dialer.as_ref(),
            target,
            internal,
            false,
            "ss udp",
            || {
                let target = target_for_resolve.clone();
                async move {
                    let UdpTarget::Name { host, port } = target else {
                        unreachable!("resolve only runs for UdpTarget::Name");
                    };
                    meow_common::resolve_host_all(&host, port)
                        .await
                        .map_err(|e| MeowError::io_with(&format!("ss udp lookup {host}:{port}"), e))
                }
            },
        )
        .await
        {
            Ok((conn, bound, _)) => Ok((conn, bound)),
            Err(crate::dialer::UdpNameFallbackError::Resolve(e)) => Err(e),
            Err(crate::dialer::UdpNameFallbackError::NoCandidates) => Err(MeowError::Proxy(
                "ss udp via dialer-proxy: no candidates".into(),
            )),
            Err(crate::dialer::UdpNameFallbackError::Dial { target, error }) => {
                if error.kind() == std::io::ErrorKind::Unsupported {
                    Err(MeowError::NotSupported(format!(
                        "ss udp via dialer-proxy {target}: {error}"
                    )))
                } else {
                    Err(MeowError::io_with(
                        &format!("ss udp via dialer-proxy {target}"),
                        error,
                    ))
                }
            }
        }
    }
}

impl SsCore {
    // Erase transport type to `Box<dyn Stream>` so `SsConn`/`ProxyClientStream` monomorphizes once.
    fn ss_conn_with_write_bytes(
        &self,
        transport: Box<dyn meow_transport::Stream>,
        addr: Address,
        wb_view: Option<
            crate::shadowsocks_fast::InnerWriteBytesView<Box<dyn meow_transport::Stream>>,
        >,
    ) -> Box<dyn ProxyConn> {
        let method = self.server_config.method();
        if crate::shadowsocks_fast::is_aead_v1(method) {
            let mut salt = vec![0u8; method.salt_len()];
            // `unique: true` registers the salt in the replay filter, matching `CryptoStream::from_stream`.
            self.context.generate_nonce(method, &mut salt, true);
            let fast = crate::shadowsocks_fast::SsFastStream::new_with_write_bytes(
                transport,
                method,
                self.server_config.key(),
                &salt,
                Arc::clone(&self.context),
                &addr,
                wb_view,
            );
            return Box::new(SsConn::new(fast, method));
        }
        Box::new(SsConn::new(
            ProxyClientStream::from_stream(
                Arc::clone(&self.context),
                transport,
                &self.server_config,
                addr,
            ),
            method,
        ))
    }

    fn ss_conn(
        &self,
        transport: Box<dyn meow_transport::Stream>,
        addr: Address,
    ) -> Box<dyn ProxyConn> {
        self.ss_conn_with_write_bytes(transport, addr, None)
    }

    async fn dial_tcp_stream(&self, addr: Address, internal: bool) -> Result<Box<dyn ProxyConn>> {
        match &self.plugin {
            #[cfg(feature = "ss-obfs")]
            PluginKind::Obfs(obfs) => {
                let tcp = self
                    .dialer
                    .dial(&self.server, self.port, internal)
                    .await
                    .map_err(|e| MeowError::io_with("ss obfs tcp connect", e))?;

                match obfs.clone() {
                    BuiltinObfs::Http { host } => {
                        let wrapped = HttpObfs::new(tcp, host, self.port)
                            .map_err(|e| MeowError::Config(format!("ss obfs: {e}")))?;
                        let mut stream = self.ss_conn(Box::new(wrapped), addr);
                        use tokio::io::AsyncWriteExt;
                        // Flush the SS header as the fake HTTP body at dial time so `FirstFlight` records only the client's payload for redial.
                        let _ = stream.write(&[]).await?;
                        stream.flush().await?;
                        Ok(stream)
                    }
                    BuiltinObfs::Tls { server } => {
                        let wrapped = TlsObfs::new(tcp, server)
                            .map_err(|e| MeowError::Config(format!("ss obfs: {e}")))?;
                        Ok(self.ss_conn(Box::new(wrapped), addr))
                    }
                }
            }
            #[cfg(feature = "ss-v2ray-plugin")]
            PluginKind::V2ray(cfg, tls, ws) => {
                let transport = v2ray_plugin::dial(
                    cfg,
                    tls.as_ref(),
                    ws,
                    &self.server,
                    self.port,
                    &*self.dialer,
                    internal,
                )
                .await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "gost-plugin")]
            PluginKind::Gost(cfg, tls, ws) => {
                let transport = gost_plugin::dial(
                    cfg,
                    tls.as_ref(),
                    ws,
                    &self.server,
                    self.port,
                    &*self.dialer,
                    internal,
                )
                .await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "shadow-tls")]
            PluginKind::ShadowTls(cfg, tls) => {
                let transport = shadow_tls_plugin::dial(
                    cfg,
                    tls,
                    &self.server,
                    self.port,
                    &*self.dialer,
                    internal,
                )
                .await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "restls")]
            PluginKind::Restls(cfg) => {
                let transport =
                    restls_plugin::dial(cfg, &self.server, self.port, &*self.dialer, internal)
                        .await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "jls")]
            PluginKind::Jls(cfg) => {
                let transport =
                    jls_plugin::dial(cfg, &self.server, self.port, &*self.dialer, internal).await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "kcptun")]
            PluginKind::Kcptun(client) => {
                let transport = client.open_stream().await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "ech-tls-tunnel")]
            PluginKind::EchTlsTunnel(cfg, tls, ws) => {
                let transport = ech_tls_tunnel::dial(
                    cfg,
                    tls,
                    ws,
                    &self.server,
                    self.port,
                    &*self.dialer,
                    internal,
                )
                .await?;
                Ok(self.ss_conn(transport, addr))
            }
            PluginKind::None => {
                let tcp = match self.server_config.tcp_external_addr() {
                    ServerAddr::SocketAddr(sa) => self.dialer.dial_addr(*sa, internal).await,
                    ServerAddr::DomainName(host, port) => {
                        self.dialer.dial(host, *port, internal).await
                    }
                }
                .map_err(|e| MeowError::io_with("ss tcp connect", e))?;
                Ok(self.ss_conn_with_write_bytes(
                    tcp,
                    addr,
                    Some(|s: &mut Box<dyn meow_transport::Stream>| {
                        crate::dialer::stream_write_bytes(&mut **s)
                    }),
                ))
            }
            PluginKind::External(_) => {
                // External SIP003 plugin runs locally; dial directly without `dialer-proxy`.
                let tcp = match self.server_config.tcp_external_addr() {
                    ServerAddr::SocketAddr(sa) => meow_common::connect_tcp(*sa).await,
                    ServerAddr::DomainName(host, port) => {
                        meow_common::connect_tcp_host(host, *port).await
                    }
                }
                .map_err(|e| MeowError::io_with("ss plugin tcp connect", e))?;
                let _ = tcp.set_nodelay(true);
                Ok(self.ss_conn(Box::new(tcp), addr))
            }
        }
    }

    async fn tcp_stream_over(
        &self,
        stream: Box<dyn meow_transport::Stream>,
        addr: Address,
    ) -> Result<Box<dyn ProxyConn>> {
        match &self.plugin {
            PluginKind::None => Ok(self.ss_conn_with_write_bytes(
                stream,
                addr,
                Some(|s: &mut Box<dyn meow_transport::Stream>| {
                    crate::dialer::stream_write_bytes(&mut **s)
                }),
            )),
            #[cfg(feature = "ss-obfs")]
            PluginKind::Obfs(obfs) => match obfs.clone() {
                BuiltinObfs::Http { host } => {
                    let wrapped = HttpObfs::new(stream, host, self.port)
                        .map_err(|e| MeowError::Config(format!("ss obfs: {e}")))?;
                    Ok(self.ss_conn(Box::new(wrapped), addr))
                }
                BuiltinObfs::Tls { server } => {
                    let wrapped = TlsObfs::new(stream, server)
                        .map_err(|e| MeowError::Config(format!("ss obfs: {e}")))?;
                    Ok(self.ss_conn(Box::new(wrapped), addr))
                }
            },
            #[cfg(feature = "ss-v2ray-plugin")]
            PluginKind::V2ray(cfg, tls, ws) => {
                let transport = v2ray_plugin::handshake_over(
                    cfg,
                    tls.as_ref(),
                    ws,
                    &self.server,
                    self.port,
                    stream,
                )
                .await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "ech-tls-tunnel")]
            PluginKind::EchTlsTunnel(cfg, tls, ws) => {
                let transport =
                    ech_tls_tunnel::handshake_over(cfg, tls, ws, &self.server, self.port, stream)
                        .await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "gost-plugin")]
            PluginKind::Gost(cfg, tls, ws) => {
                let transport = gost_plugin::handshake_over(
                    cfg,
                    tls.as_ref(),
                    ws,
                    &self.server,
                    self.port,
                    stream,
                )
                .await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "shadow-tls")]
            PluginKind::ShadowTls(cfg, tls) => {
                let transport = shadow_tls_plugin::handshake_over(cfg, tls, stream).await?;
                Ok(self.ss_conn(transport, addr))
            }
            #[cfg(feature = "restls")]
            PluginKind::Restls(..) => Err(MeowError::NotSupported(
                "ss: restls transport does not yet support terminating \
                     on a relay-supplied stream"
                    .into(),
            )),
            #[cfg(feature = "jls")]
            PluginKind::Jls(..) => Err(MeowError::NotSupported(
                "ss: jls transport does not yet support terminating on \
                     a relay-supplied stream"
                    .into(),
            )),
            #[cfg(feature = "kcptun")]
            PluginKind::Kcptun(_) => Err(MeowError::NotSupported(
                "ss: kcptun is a UDP transport; it cannot terminate on \
                     a relay-supplied stream"
                    .into(),
            )),
            PluginKind::External(_) => Err(MeowError::NotSupported(
                "ss: external SIP003 plugin owns its outbound leg; \
                     it cannot terminate on a relay-supplied stream"
                    .into(),
            )),
        }
    }
}

/// Extracts SIP003u transport `mode=` while honoring `\;`/`\=`/`\\` escapes and leaving plugin-specific `mode=` intact.
fn extract_sip003_plugin_mode<'a>(opts: Option<&'a str>) -> (Mode, Option<String>) {
    let Some(opts) = opts else {
        return (Mode::TcpOnly, None);
    };
    let mut mode = Mode::TcpOnly;
    let mut kept: Vec<&'a str> = Vec::new();
    let mut start = 0usize;
    let bytes = opts.as_bytes();
    let mut i = 0usize;
    let mut process_tok = |tok: &'a str| {
        if tok.trim().is_empty() {
            return;
        }
        // Locate first unescaped `=`.
        let mut eq_pos = None;
        let tb = tok.as_bytes();
        let mut j = 0usize;
        while j < tb.len() {
            if tb[j] == b'\\' && j + 1 < tb.len() {
                j += 2;
                continue;
            }
            if tb[j] == b'=' {
                eq_pos = Some(j);
                break;
            }
            j += 1;
        }
        if let Some(pos) = eq_pos {
            let k = tok[..pos].trim();
            let v = tok[pos + 1..].trim();
            if k.eq_ignore_ascii_case("mode") {
                match v.to_ascii_lowercase().as_str() {
                    "tcp_and_udp" => {
                        mode = Mode::TcpAndUdp;
                        return;
                    }
                    "udp_only" => {
                        mode = Mode::UdpOnly;
                        return;
                    }
                    "tcp_only" => {
                        mode = Mode::TcpOnly;
                        return;
                    }
                    _ => {}
                }
            }
        }
        kept.push(tok);
    };
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b';' {
            process_tok(&opts[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    process_tok(&opts[start..]);
    let filtered = if kept.is_empty() {
        None
    } else {
        Some(kept.join(";"))
    };
    (mode, filtered)
}

/// Normalizes cipher name plus mihomo aliases (`dummy` -> `none`, `chacha20-poly1305` -> `chacha20-ietf-poly1305`).
pub fn normalize_ss_cipher(cipher: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = cipher.trim();
    let lower = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(trimmed)
    };
    match lower.as_ref() {
        "dummy" => std::borrow::Cow::Borrowed("none"),
        "chacha20-poly1305" => std::borrow::Cow::Borrowed("chacha20-ietf-poly1305"),
        _ => lower,
    }
}
pub fn is_builtin_obfs_plugin(name: &str) -> bool {
    let name = name.trim();
    name.eq_ignore_ascii_case("obfs") || name.eq_ignore_ascii_case("simple-obfs")
}

/// Reserved in-process plugin names (excluding `obfs-local`); must stay in sync with `ShadowsocksAdapter::build`.
pub fn is_builtin_sip003_plugin(name: &str) -> bool {
    let name = name.trim();
    is_builtin_obfs_plugin(name)
        || [
            "v2ray-plugin",
            "gost-plugin",
            "shadow-tls",
            "restls",
            "jls",
            "kcptun",
            "ech-tls-tunnel",
        ]
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p))
}

/// Maps feature-gated plugin names (plus `obfs-local`) to their Cargo feature so compiled-out plugins never fall back to external spawn.
const FEATURE_GATED_PLUGINS: &[(&str, &str, bool)] = &[
    ("obfs", "ss-obfs", cfg!(feature = "ss-obfs")),
    ("simple-obfs", "ss-obfs", cfg!(feature = "ss-obfs")),
    ("obfs-local", "ss-obfs", cfg!(feature = "ss-obfs")),
    (
        "v2ray-plugin",
        "ss-v2ray-plugin",
        cfg!(feature = "ss-v2ray-plugin"),
    ),
    ("gost-plugin", "gost-plugin", cfg!(feature = "gost-plugin")),
    ("shadow-tls", "shadow-tls", cfg!(feature = "shadow-tls")),
    ("restls", "restls", cfg!(feature = "restls")),
    ("jls", "jls", cfg!(feature = "jls")),
    ("kcptun", "kcptun", cfg!(feature = "kcptun")),
    (
        "ech-tls-tunnel",
        "ech-tls-tunnel",
        cfg!(feature = "ech-tls-tunnel"),
    ),
];

/// Strips `base64::DecodeError` byte/offset details from `ServerConfigError` to avoid leaking key/iPSK bytes in logs or `-t`.
pub fn sanitize_server_config_error(err: &shadowsocks::config::ServerConfigError) -> String {
    use shadowsocks::config::ServerConfigError as E;
    match err {
        E::InvalidKeyEncoding(method, _) => {
            format!("invalid base64 key encoding for {method}")
        }
        E::InvalidUserKeyEncoding(method, _) => {
            format!("invalid base64 iPSK encoding for {method}")
        }
        E::InvalidKeyLength(method, expected, found) => {
            format!(
                "invalid key length for {method}: expecting {expected} bytes, but found {found} bytes"
            )
        }
        E::InvalidUserKeyLength(method, expected, found) => {
            format!(
                "invalid iPSK length for {method}: expecting {expected} bytes, but found {found} bytes"
            )
        }
    }
}

pub fn missing_plugin_feature(name: &str) -> Option<&'static str> {
    let name = name.trim();
    FEATURE_GATED_PLUGINS
        .iter()
        .find(|(reserved, _, compiled)| reserved.eq_ignore_ascii_case(name) && !compiled)
        .map(|(_, feature, _)| *feature)
}

#[cfg(feature = "ss-obfs")]
pub(crate) fn parse_obfs_opts(plugin_opts: Option<&str>, server: &str) -> Result<BuiltinObfs> {
    let opts = plugin_opts.unwrap_or("").trim();
    let mut mode: Option<String> = None;
    let mut host: Option<String> = None;
    for (k, v) in crate::plugin_util::sip003_opts(opts) {
        match k.as_str() {
            "obfs" | "mode" => mode = Some(v.to_ascii_lowercase()),
            "obfs-host" | "host" => host = Some(v),
            _ => {}
        }
    }
    let mode = mode.ok_or_else(|| {
        MeowError::Config("simple-obfs plugin-opts must specify mode=http or mode=tls".to_string())
    })?;
    let host = host
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| server.to_string());
    // Validate against header/SNI injection since `host` is emitted verbatim.
    if !meow_transport::simple_obfs::client::is_valid_obfs_host(&host) {
        return Err(MeowError::Config(
            "simple-obfs plugin-opts host is empty, over 253 bytes, or contains whitespace/control bytes".to_string(),
        ));
    }
    match mode.as_str() {
        "http" => Ok(BuiltinObfs::Http { host }),
        "tls" => Ok(BuiltinObfs::Tls { server: host }),
        other => Err(MeowError::Config(format!(
            "simple-obfs unsupported mode '{other}': expected 'http' or 'tls'"
        ))),
    }
}

/// Wait before sending the SS header alone (matching mihomo's 200 ms peek) so server-first protocols don't deadlock.
const SS_HEADER_WINDOW: Duration = Duration::from_millis(200);

/// Caps the first coalesced write for `ProxyClientStream` (shadowsocks 1.24 seals at most one 0x3FFF chunk
/// on `header || payload` and silently drops any tail while reporting the full buffer written).
const FIRST_PAYLOAD_MAX: usize = 8 * 1024;
// Max header is 1 + 1 + 255 + 2 (ATYP + len + domain + port); AEAD-2022 chunks are 0xFFFF.
const _: () = assert!(FIRST_PAYLOAD_MAX + 1 + 1 + 255 + 2 <= 0x3FFF);

enum HeaderState {
    /// Waiting for first payload; timer is armed lazily on first `poll_read` and boxed to keep `SsConn: Unpin`.
    Deferred(Option<Pin<Box<Sleep>>>),
    /// First `len` payload bytes are buffered in the crate after `Pending`; retry must re-pass the same `len` bytes.
    Coalescing(usize),
    /// Header-only `poll_write(&[])` in flight inside the crate's `Connecting` buffer.
    Writing,
    Flushing,
    Done,
}

struct SsConn<S> {
    inner: S,
    header: HeaderState,
    /// Disabled for `none` cipher because the crate reports the entire `header || payload` written even on short transport writes.
    coalesce: bool,
    first_payload_max: usize,
    preferred_bulk_write: Option<usize>,
    /// Write waker parked in `poll_send_header`; read-side flushes fan out to avoid clobbering inner writable registration.
    parked_write_waker: Option<std::task::Waker>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + SsConnInnerSplit> SsConn<S> {
    fn new(inner: S, method: CipherKind) -> Self {
        let fast_v1 = crate::shadowsocks_fast::is_aead_v1(method);
        let first_payload_max = inner.first_payload_max();
        Self {
            inner,
            header: HeaderState::Deferred(None),
            coalesce: method != CipherKind::NONE,
            first_payload_max,
            preferred_bulk_write: fast_v1
                .then_some(crate::shadowsocks_fast::SS_PREFERRED_BULK_WRITE),
            parked_write_waker: None,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> SsConn<S> {
    fn poll_send_header(&mut self, cx: &mut std::task::Context<'_>) -> Poll<std::io::Result<()>> {
        loop {
            match self.header {
                HeaderState::Writing => {
                    // Empty first write triggers header-only emission (shadowsocks-rust#232).
                    ready!(Pin::new(&mut self.inner).poll_write(cx, &[]))?;
                    self.header = HeaderState::Flushing;
                }
                HeaderState::Flushing => {
                    ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
                    self.header = HeaderState::Done;
                }
                HeaderState::Deferred(_) | HeaderState::Coalescing(_) | HeaderState::Done => {
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }

    fn poll_send_header_write_side(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.poll_send_header(cx) {
            Poll::Ready(Ok(())) => {
                if let Some(w) = self.parked_write_waker.take() {
                    if !w.will_wake(cx.waker()) {
                        w.wake();
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                if let Some(w) = self.parked_write_waker.take() {
                    if !w.will_wake(cx.waker()) {
                        w.wake();
                    }
                }
                Poll::Ready(Err(e))
            }
            Poll::Pending => {
                self.parked_write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_send_header_read_side(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let res = if let Some(fanout) =
            crate::shadowsocks_fast::fanout_waker_for(self.parked_write_waker.as_ref(), cx)
        {
            let mut fanout_cx = std::task::Context::from_waker(&fanout);
            self.poll_send_header(&mut fanout_cx)
        } else {
            self.poll_send_header(cx)
        };
        if matches!(res, Poll::Ready(Ok(())) | Poll::Ready(Err(_))) {
            if let Some(w) = self.parked_write_waker.take() {
                w.wake();
            }
        }
        res
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsConn<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.header {
                HeaderState::Coalescing(_) | HeaderState::Done => break,
                HeaderState::Deferred(timer) => {
                    let timer =
                        timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(SS_HEADER_WINDOW)));
                    if timer.as_mut().poll(cx).is_pending() {
                        break;
                    }
                    debug!(
                        "ss: client silent for {}ms, sending request header alone",
                        SS_HEADER_WINDOW.as_millis()
                    );
                    this.header = HeaderState::Writing;
                }
                HeaderState::Writing | HeaderState::Flushing => {
                    if this.poll_send_header_read_side(cx)?.is_pending() {
                        break;
                    }
                }
            }
        }
        // Still poll inner read while header is pending so server close/reset surfaces.
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsConn<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if let HeaderState::Deferred(_) = this.header {
            this.header = if buf.is_empty() || !this.coalesce {
                HeaderState::Writing
            } else {
                // Transition before calling inner: `ProxyClientStream` commits the header even on `Pending`,
                // so a timer-driven empty write must not race it and cause duplicate payload.
                HeaderState::Coalescing(buf.len().min(this.first_payload_max))
            };
        }
        if let HeaderState::Coalescing(len) = this.header {
            let res = ready!(Pin::new(&mut this.inner).poll_write(cx, &buf[..len.min(buf.len())]));
            this.header = HeaderState::Done;
            return Poll::Ready(res);
        }
        // Flush in-flight header-only write first; otherwise the crate ignores `buf` and reports it written.
        ready!(this.poll_send_header_write_side(cx))?;
        if buf.is_empty() {
            // Avoid emitting an empty AEAD chunk after the header is already sent.
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_send_header_write_side(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if let HeaderState::Deferred(_) = this.header {
            // Drop pending timer on EOF without writes so later reads don't send a header post-shutdown.
            this.header = HeaderState::Done;
        }
        ready!(this.poll_send_header_write_side(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

trait SsConnInnerSplit {
    fn first_payload_max(&self) -> usize {
        FIRST_PAYLOAD_MAX
    }

    fn can_split_inner(&self) -> bool {
        false
    }

    fn into_split_inner(self) -> Option<meow_common::SplitConn>
    where
        Self: Sized,
    {
        None
    }
}

impl<S: 'static> SsConnInnerSplit for crate::shadowsocks_fast::SsFastStream<S> {
    fn first_payload_max(&self) -> usize {
        usize::MAX
    }

    fn can_split_inner(&self) -> bool {
        self.can_split()
    }

    fn into_split_inner(self) -> Option<meow_common::SplitConn> {
        self.into_split()
    }
}

impl<S> SsConnInnerSplit for ProxyClientStream<S> {}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + SsConnInnerSplit + 'static> ProxyConn
    for SsConn<S>
{
    fn preferred_bulk_write_size(&self) -> Option<usize> {
        self.preferred_bulk_write
    }

    fn can_split(&self) -> bool {
        matches!(self.header, HeaderState::Done) && self.inner.can_split_inner()
    }

    fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
        if !matches!(self.header, HeaderState::Done) {
            return None;
        }
        self.inner.into_split_inner()
    }
}

/// Per-association SIP022 session for AEAD-2022 UDP (§3.2.2): `ProxySocket::send`/`recv` use all-zero
/// session/packet IDs, which spec-conforming servers drop after the first datagram.
struct SsUdpSession {
    client_session_id: u64,
    next_packet_id: AtomicU,
    server: std::sync::Mutex<ServerReplyTracker>,
}

/// Tracks per-server-session replay windows (§3.2.4) across LB backends and server re-keys.
#[derive(Default)]
struct ServerReplyTracker {
    /// Bounded by `MAX_TRACKED_SERVER_SESSIONS` with LRU eviction (never `clear()`, which lets an attacker wipe all windows).
    windows: std::collections::HashMap<u64, TrackedWindow>,
    tick: u64,
}

struct TrackedWindow {
    window: meow_common::ReplayWindow,
    last_used: u64,
}

const MAX_TRACKED_SERVER_SESSIONS: usize = 4;

impl SsUdpSession {
    fn maybe_new(ctx: &SharedContext, method: CipherKind) -> Option<Self> {
        (method.category() == shadowsocks::crypto::CipherCategory::Aead2022)
            .then(|| Self::new(ctx, method))
    }

    /// `generate_nonce` guarantees a non-zero buffer.
    fn new(ctx: &SharedContext, method: CipherKind) -> Self {
        let mut buf = [0u8; 8];
        ctx.generate_nonce(method, &mut buf, false);
        Self {
            client_session_id: u64::from_be_bytes(buf),
            next_packet_id: AtomicU::new(0),
            server: std::sync::Mutex::new(ServerReplyTracker::default()),
        }
    }

    /// Pre-increments packet ID (first datagram = 1); returns `None` on exhaustion so caller re-dials rather than wrapping.
    fn send_control(&self) -> Option<UdpSocketControlData> {
        let mut control = UdpSocketControlData::default();
        control.client_session_id = self.client_session_id;
        control.packet_id = checked_increment(&self.next_packet_id)?;
        Some(control)
    }

    /// Validates echoed `client_session_id`, non-zero `server_session_id` (§3.2.3/§3.2.4), and per-session replay window.
    fn accept_reply(&self, control: &UdpSocketControlData) -> bool {
        if control.client_session_id != self.client_session_id || control.server_session_id == 0 {
            return false;
        }
        let mut tracker = self
            .server
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ServerReplyTracker { windows, tick } = &mut *tracker;
        if let Some(entry) = windows.get_mut(&control.server_session_id) {
            if !entry.window.check_and_set(control.packet_id) {
                return false;
            }
            *tick += 1;
            entry.last_used = *tick;
            return true;
        }
        let mut window = meow_common::ReplayWindow::new();
        if !window.check_and_set(control.packet_id) {
            return false;
        }
        if windows.len() >= MAX_TRACKED_SERVER_SESSIONS {
            if let Some(&oldest) = windows
                .iter()
                .min_by_key(|(_, w)| w.last_used)
                .map(|(id, _)| id)
            {
                windows.remove(&oldest);
            }
        }
        *tick += 1;
        windows.insert(
            control.server_session_id,
            TrackedWindow {
                window,
                last_used: *tick,
            },
        );
        true
    }
}

enum SsUdpIo {
    Raw {
        socket: ProxySocket<TokioUdpDatagram>,
        rx_scratch: parking_lot::Mutex<Vec<u8>>,
    },
    /// Front-proxied UDP association; `remote` is the SS server's UDP endpoint (inner targets stay encrypted in payload).
    Chained {
        conn: Arc<dyn ProxyPacketConn>,
        remote: UdpTarget,
        context: SharedContext,
        method: CipherKind,
        key: Box<[u8]>,
        identity_keys: Arc<Vec<bytes::Bytes>>,
    },
}

struct SsPacketConn {
    io: SsUdpIo,
    session: Option<SsUdpSession>,
    /// Overrides per-packet dst when acting as a front for a domain-target UDP association.
    write_target: Option<Address>,
}

fn map_ss_udp_err(
    op: &str,
    err: shadowsocks::relay::udprelay::proxy_socket::ProxySocketError,
) -> MeowError {
    match err {
        shadowsocks::relay::udprelay::proxy_socket::ProxySocketError::IoError(e) => {
            MeowError::Io(e)
        }
        other => MeowError::Proxy(format!("{op}: {other}")),
    }
}

impl SsPacketConn {
    fn chained(
        conn: Arc<dyn ProxyPacketConn>,
        remote: UdpTarget,
        core: &SsCore,
        session: Option<SsUdpSession>,
        write_target: Option<Address>,
    ) -> Self {
        Self {
            io: SsUdpIo::Chained {
                conn,
                remote,
                context: Arc::clone(&core.context),
                method: core.server_config.method(),
                key: core.server_config.key().into(),
                identity_keys: core.server_config.clone_identity_keys(),
            },
            session,
            write_target,
        }
    }

    fn next_send_control(&self) -> Result<UdpSocketControlData> {
        match &self.session {
            Some(s) => s
                .send_control()
                .ok_or_else(|| MeowError::Proxy("ss udp: client packet-ID space exhausted".into())),
            None => Ok(UdpSocketControlData::default()),
        }
    }

    fn accept_reply(&self, control: &UdpSocketControlData) -> bool {
        self.session
            .as_ref()
            .is_none_or(|s| s.accept_reply(control))
    }

    async fn write_packet_inner(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        let arg_target;
        let target = match &self.write_target {
            Some(t) => t,
            None => {
                arg_target = Address::SocketAddress(*addr);
                &arg_target
            }
        };
        let control = self.next_send_control()?;
        match &self.io {
            SsUdpIo::Raw { socket, .. } => {
                // `send_with_ctrl` returns encrypted wire size, whereas callers expect plaintext payload length.
                socket
                    .send_with_ctrl(target, &control, buf)
                    .await
                    .map_err(|e| map_ss_udp_err("ss udp send", e))?;
            }
            SsUdpIo::Chained {
                conn,
                remote,
                context,
                method,
                key,
                identity_keys,
            } => {
                let mut send_buf = bytes::BytesMut::with_capacity(buf.len() + 256);
                encrypt_client_payload(
                    context,
                    *method,
                    key,
                    target,
                    &control,
                    identity_keys,
                    buf,
                    &mut send_buf,
                );
                // Stream-framed fronts use u16 length prefixes; reject oversized ciphertext to prevent frame desync.
                if send_buf.len() > u16::MAX as usize {
                    return Err(MeowError::Proxy(format!(
                        "ss udp: chained datagram {}B exceeds u16 frame limit",
                        send_buf.len()
                    )));
                }
                let sent = conn.write_packet(&send_buf, &remote.write_dst()).await?;
                if sent != send_buf.len() {
                    return Err(MeowError::Proxy(format!(
                        "ss udp: front conn truncated datagram ({sent}/{} B)",
                        send_buf.len()
                    )));
                }
            }
        }
        Ok(buf.len())
    }
}

#[async_trait]
impl ProxyPacketConn for SsPacketConn {
    fn udp_target_is_delegated(&self) -> bool {
        self.write_target.is_some()
    }

    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        // Reserve headroom for AEAD header/tag/address + up to 900 B AEAD-2022 padding on small caller buffers.
        const SS_UDP_OVERHEAD_HEADROOM: usize = 1024;
        match &self.io {
            SsUdpIo::Raw { socket, .. } => {
                use shadowsocks::relay::udprelay::proxy_socket::ProxySocketError;
                let mut wire = if buf.len() < 65536 {
                    Some(vec![
                        0u8;
                        buf.len()
                            .saturating_add(SS_UDP_OVERHEAD_HEADROOM)
                            .min(65536)
                    ])
                } else {
                    None
                };
                loop {
                    let recv_target = wire.as_deref_mut().unwrap_or(buf);
                    let (n, addr, _raw_len, control) =
                        match socket.recv_with_ctrl(recv_target).await {
                            Ok(v) => v,
                            // Drop per-datagram decrypt/protocol errors instead of killing the association.
                            Err(
                                e @ (ProxySocketError::ProtocolError(_)
                                | ProxySocketError::ProtocolErrorWithPeer(..)),
                            ) => {
                                debug!("ss udp: dropped malformed reply datagram: {e}");
                                continue;
                            }
                            Err(e) => return Err(map_ss_udp_err("ss udp recv", e)),
                        };
                    if let Some(c) = &control {
                        if !self.accept_reply(c) {
                            continue;
                        }
                    }
                    let sock_addr = match addr {
                        Address::SocketAddress(sa) => sa,
                        Address::DomainNameAddress(..) => continue,
                    };
                    if let Some(scratch) = &wire {
                        let copy_len = n.min(buf.len());
                        buf[..copy_len].copy_from_slice(&scratch[..copy_len]);
                        return Ok((copy_len, sock_addr));
                    }
                    return Ok((n, sock_addr));
                }
            }
            SsUdpIo::Chained {
                conn,
                remote,
                context,
                method,
                key,
                ..
            } => {
                let mut wire = vec![
                    0u8;
                    buf.len()
                        .saturating_add(SS_UDP_OVERHEAD_HEADROOM)
                        .min(65536)
                ];
                loop {
                    let (rn, outer_src) = conn.read_packet(&mut wire).await?;
                    // Filter wire source on per-packet fronts (e.g. SOCKS5); canonical unspecified (incl. ::ffff:0.0.0.0) skips for bound fronts.
                    if !remote.src_matches(outer_src)
                        && !outer_src.ip().to_canonical().is_unspecified()
                    {
                        debug!(
                            "ss udp: dropped chained reply from {outer_src} (expected {remote})"
                        );
                        continue;
                    }
                    let Ok((n, addr, control)) =
                        decrypt_server_payload(context, *method, key, &mut wire[..rn])
                    else {
                        debug!("ss udp: dropped malformed reply datagram (chained)");
                        continue;
                    };
                    if let Some(c) = &control {
                        if !self.accept_reply(c) {
                            continue;
                        }
                    }
                    let Address::SocketAddress(sa) = addr else {
                        continue;
                    };
                    let copy_len = n.min(buf.len());
                    buf[..copy_len].copy_from_slice(&wire[..copy_len]);
                    return Ok((copy_len, sa));
                }
            }
        }
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        self.write_packet_inner(buf, addr).await
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        match &self.io {
            SsUdpIo::Raw { socket, .. } => socket.local_addr().map_err(MeowError::Io),
            SsUdpIo::Chained { conn, .. } => conn.local_addr(),
        }
    }

    fn close(&self) -> Result<()> {
        match &self.io {
            SsUdpIo::Raw { .. } => Ok(()),
            SsUdpIo::Chained { conn, .. } => conn.close(),
        }
    }

    /// Only raw `ProxySocket` is poll-capable; chained fronts are async-only.
    fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn PollPacketConn>> {
        if matches!(&self.io, SsUdpIo::Raw { .. }) {
            Some(self)
        } else {
            None
        }
    }
}

impl PollPacketConn for SsPacketConn {
    fn poll_read_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<(usize, SocketAddr)>> {
        use shadowsocks::relay::udprelay::proxy_socket::ProxySocketError;
        const SS_UDP_OVERHEAD_HEADROOM: usize = 1024;
        let SsUdpIo::Raw { socket, rx_scratch } = &self.io else {
            return Poll::Ready(Err(MeowError::Proxy(
                "ss udp: poll read on a chained association".into(),
            )));
        };
        let mut scratch_guard = if buf.len() < 65536 {
            let need = buf
                .len()
                .saturating_add(SS_UDP_OVERHEAD_HEADROOM)
                .min(65536);
            let mut g = rx_scratch.lock();
            if g.len() < need {
                g.resize(need, 0);
            }
            Some((g, need))
        } else {
            None
        };
        loop {
            let mut rb = match &mut scratch_guard {
                Some((g, need)) => ReadBuf::new(&mut g[..*need]),
                None => ReadBuf::new(buf),
            };
            let (n, addr, _raw_len, control) = match socket.poll_recv_with_ctrl(cx, &mut rb) {
                Poll::Ready(Ok(v)) => v,
                Poll::Ready(Err(
                    e @ (ProxySocketError::ProtocolError(_)
                    | ProxySocketError::ProtocolErrorWithPeer(..)),
                )) => {
                    debug!("ss udp: dropped malformed reply datagram: {e}");
                    continue;
                }
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(map_ss_udp_err("ss udp recv", e)));
                }
                Poll::Pending => return Poll::Pending,
            };
            if let Some(c) = &control {
                if !self.accept_reply(c) {
                    continue;
                }
            }
            let Address::SocketAddress(sa) = addr else {
                continue;
            };
            if let Some((g, _)) = &scratch_guard {
                let copy_len = n.min(buf.len());
                buf[..copy_len].copy_from_slice(&g[..copy_len]);
                return Poll::Ready(Ok((copy_len, sa)));
            }
            return Poll::Ready(Ok((n, sa)));
        }
    }

    /// Note: a `Pending` return burns one packet ID, which the replay window tolerates as a gap.
    fn poll_write_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
        addr: &SocketAddr,
    ) -> Poll<Result<usize>> {
        let SsUdpIo::Raw { socket, .. } = &self.io else {
            return Poll::Ready(Err(MeowError::Proxy(
                "ss udp: poll write on a chained association".into(),
            )));
        };
        let arg_target;
        let target = match &self.write_target {
            Some(t) => t,
            None => {
                arg_target = Address::SocketAddress(*addr);
                &arg_target
            }
        };
        let control = match self.next_send_control() {
            Ok(c) => c,
            Err(e) => return Poll::Ready(Err(e)),
        };
        match socket.poll_send_with_ctrl(target, &control, buf, cx) {
            Poll::Ready(res) => Poll::Ready(res.map_err(|e| map_ss_udp_err("ss udp send", e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Refuses >255-byte domains with `NotSupported` because the crate asserts `domain.len() <= u8::MAX`.
fn parse_address(metadata: &Metadata) -> Result<Address> {
    if !metadata.host.is_empty() || metadata.dst_ip.is_none() {
        if metadata.host.len() > u8::MAX as usize {
            return Err(MeowError::NotSupported(format!(
                "ss: domain target exceeds 255 bytes ({}B)",
                metadata.host.len()
            )));
        }
        return Ok(Address::DomainNameAddress(
            metadata.host.to_string(),
            metadata.dst_port,
        ));
    }
    Ok(Address::SocketAddress(SocketAddr::new(
        metadata.dst_ip.expect("checked above"),
        metadata.dst_port,
    )))
}

#[async_trait]
impl ProxyAdapter for ShadowsocksAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Shadowsocks
    }

    fn addr(&self) -> &str {
        &self.addr_str
    }

    /// Point-in-time capability hint for routing probes/`LoadBalance`; `dial_udp` enforces fail-closed at dial time.
    fn support_udp(&self) -> bool {
        #[cfg(feature = "kcptun")]
        let is_kcptun = matches!(self.core.plugin, PluginKind::Kcptun(_));
        #[cfg(not(feature = "kcptun"))]
        let is_kcptun = false;
        let plain_udp_ok = self.support_udp
            && !is_kcptun
            && self.core.plugin.udp_block_reason().is_none()
            && (!self.udp_via_chain() || self.core.dialer.supports_udp());
        // kcptun uses UoT over KCP/UDP datagrams, so it still requires the front to carry UDP.
        #[cfg(feature = "kcptun")]
        let kcptun_udp_ok = self.support_udp
            && matches!(self.core.plugin, PluginKind::Kcptun(_))
            && self.core.dialer.supports_udp();
        #[cfg(not(feature = "kcptun"))]
        let kcptun_udp_ok = false;
        plain_udp_ok || kcptun_udp_ok || {
            #[cfg(feature = "mux")]
            {
                self.mux.as_ref().is_some_and(|mux| mux.supports_udp())
            }
            #[cfg(not(feature = "mux"))]
            {
                false
            }
        }
    }

    /// kcptun carries all flows over UDP; mux carries UDP over TCP.
    fn dialer_hop_network(&self, flow: Network) -> Network {
        #[cfg(feature = "kcptun")]
        if matches!(self.core.plugin, PluginKind::Kcptun(_)) {
            return Network::Udp;
        }
        #[cfg(feature = "mux")]
        if self.mux.as_ref().is_some_and(|mux| mux.supports_udp()) {
            return Network::Tcp;
        }
        flow
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let addr = parse_address(metadata)?;
        debug!("SS connecting to {} via {}", addr, self.addr_str);

        #[cfg(feature = "mux")]
        if let Some(mux) = &self.mux {
            let conn = mux.open_stream_for(metadata, "ss").await?;
            return Ok(Box::new(conn));
        }

        let internal = metadata.is_internal();
        let conn = self.core.dial_tcp_stream(addr.clone(), internal).await?;
        #[cfg(feature = "ss-obfs")]
        if matches!(self.core.plugin, PluginKind::Obfs(BuiltinObfs::Http { .. })) {
            let core = Arc::clone(&self.core);
            // Capture `dialer_opts` now because `FirstFlight`'s redial runs on the relay task after scope unwind.
            let dialer_opts = meow_common::dialer_opts();
            let redial: crate::first_flight::Redial = Arc::new(move || {
                let core = Arc::clone(&core);
                let addr = addr.clone();
                let dialer_opts = dialer_opts.clone();
                Box::pin(async move {
                    meow_common::dialer_opts_scope(dialer_opts, async move {
                        core.dial_tcp_stream(addr, internal)
                            .await
                            .map_err(|e| e.into_io_error("ss obfs redial"))
                    })
                    .await
                })
            });
            return Ok(Box::new(crate::first_flight::FirstFlight::new(
                conn, redial,
            )));
        }
        Ok(conn)
    }

    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        metadata: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        let addr = parse_address(metadata)?;
        debug!("SS connecting to {} via relay stream", addr);

        #[cfg(feature = "mux")]
        if self.mux.is_some() {
            debug!("SS mux bypassed on relay-supplied stream (single-use)");
        }

        self.core.tcp_stream_over(Box::new(stream), addr).await
    }

    #[cfg_attr(not(feature = "mux"), allow(unused_variables))]
    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        #[cfg(feature = "mux")]
        if let Some(mux) = &self.mux {
            if mux.supports_udp() {
                debug!(
                    "SS mux UDP connecting to {} via {}",
                    metadata.remote_address(),
                    self.addr_str
                );
            }
            if let Some(conn) = mux.open_packet_stream_for(metadata, "ss").await? {
                return Ok(conn);
            }
        }

        if !self.support_udp {
            return Err(MeowError::UdpNotSupported);
        }

        // kcptun tunnels UDP via UoT over a pooled smux stream to the magic UoT target.
        #[cfg(feature = "kcptun")]
        if let PluginKind::Kcptun(client) = &self.core.plugin {
            if let Some((host, _)) = metadata.domain_udp_target() {
                return Err(MeowError::NotSupported(format!(
                    "ss kcptun: cannot carry domain UDP target {host}"
                )));
            }
            debug!(
                "SS UDP over kcptun UoT connecting to {} via {}",
                metadata.remote_address(),
                self.addr_str
            );
            let stream = client.open_stream().await?;
            let target = Address::DomainNameAddress(
                kcptun_plugin::UOT_MAGIC_HOST.to_string(),
                kcptun_plugin::UOT_MAGIC_PORT,
            );
            let ss_stream = self.core.ss_conn(stream, target);
            return Ok(Box::new(kcptun_plugin::UotPacketConn::new(Box::new(
                ss_stream,
            ))));
        }

        if let Some(reason) = self.core.plugin.udp_block_reason() {
            return Err(MeowError::NotSupported(reason.into()));
        }

        let write_target = match metadata.domain_udp_target() {
            Some((host, port)) if host.len() <= u8::MAX as usize => {
                Some(Address::DomainNameAddress(host.to_string(), port))
            }
            Some((host, _)) => {
                return Err(MeowError::NotSupported(format!(
                    "ss: domain UDP target exceeds 255 bytes ({}B)",
                    host.len()
                )));
            }
            None => None,
        };

        // Pre-flight capability refusal (`NotSupported`) before DNS lookup avoids dead-marking the node on DNS failure.
        if self.udp_via_chain() && !self.core.dialer.supports_udp() {
            return Err(MeowError::NotSupported(
                "ss: `dialer-proxy` front reports no UDP support; \
                 refusing rather than leaking the real source path"
                    .into(),
            ));
        }

        // Chained UDP rides the front's `dial_udp` (fail-closed; never falls through to raw socket below).
        if self.udp_via_chain() {
            let target = match self.core.server_config.udp_external_addr() {
                ServerAddr::SocketAddr(sa) => UdpTarget::Addr(*sa),
                ServerAddr::DomainName(host, port) => UdpTarget::named(host, *port),
            };
            let (conn, bound) = self
                .dial_udp_via_front(target, metadata.is_internal())
                .await?;
            debug!("SS UDP chained to {bound} via {}", self.addr_str);
            let session =
                SsUdpSession::maybe_new(&self.core.context, self.core.server_config.method());
            return Ok(Box::new(SsPacketConn::chained(
                conn,
                bound,
                &self.core,
                session,
                write_target,
            )));
        }

        let candidates = match self.core.server_config.udp_external_addr() {
            ServerAddr::SocketAddr(sa) => vec![*sa],
            ServerAddr::DomainName(host, port) => meow_common::resolve_host_all(host, *port)
                .await
                .map_err(|e| MeowError::io_with(&format!("ss udp lookup {host}:{port}"), e))?,
        };

        // Bind manually via `bind_udp_for_peer` so `SocketProtector` sees the fd before connect,
        // and try all resolved candidates since UDP `connect` fails immediately on unreachable address families.
        let mut connected = None;
        let mut last_err: Option<MeowError> = None;
        for remote in candidates {
            let remote = meow_common::canonical_socket_addr(remote);
            let udp = match meow_common::bind_udp_for_peer(remote.ip()).await {
                Ok(udp) => udp,
                Err(e) => {
                    last_err = MeowError::prefer_errno(
                        last_err,
                        MeowError::io_with(&format!("ss udp bind for {remote}"), e),
                    );
                    continue;
                }
            };
            match udp.connect(remote).await {
                Ok(()) => {
                    connected = Some((udp, remote));
                    break;
                }
                Err(e) => {
                    last_err = MeowError::prefer_errno(
                        last_err,
                        MeowError::io_with(&format!("ss udp connect {remote}"), e),
                    );
                }
            }
        }
        let Some((udp, remote)) = connected else {
            return Err(last_err
                .unwrap_or_else(|| MeowError::Proxy("ss udp connect: no candidates".into())));
        };
        // Enlarge kernel recv buffer in case a chained QUIC transport rides this association.
        meow_common::enlarge_udp_recv_buffer(&udp);
        let socket = ProxySocket::<TokioUdpDatagram>::from_socket(
            UdpSocketType::Client,
            Arc::clone(&self.core.context),
            &self.core.server_config,
            TokioUdpDatagram(udp),
        );
        let session = SsUdpSession::maybe_new(&self.core.context, self.core.server_config.method());
        debug!("SS UDP connected via {}", remote);
        Ok(Box::new(SsPacketConn {
            io: SsUdpIo::Raw {
                socket,
                rx_scratch: parking_lot::Mutex::new(Vec::new()),
            },
            session,
            write_target,
        }))
    }

    fn reset_sessions(&self) {
        #[cfg(feature = "mux")]
        if let Some(mux) = &self.mux {
            mux.reset();
        }
        #[cfg(feature = "kcptun")]
        if let PluginKind::Kcptun(client) = &self.core.plugin {
            client.reset();
        }
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    fn client_fingerprint(&self) -> Option<&str> {
        match &self.core.plugin {
            #[cfg(feature = "shadow-tls")]
            PluginKind::ShadowTls(_, tls) => tls.fingerprint(),
            #[cfg(feature = "ss-v2ray-plugin")]
            PluginKind::V2ray(_, Some(tls), _) => tls.fingerprint(),
            #[cfg(feature = "gost-plugin")]
            PluginKind::Gost(_, Some(tls), _) => tls.fingerprint(),
            #[cfg(feature = "ech-tls-tunnel")]
            PluginKind::EchTlsTunnel(_, tls, _) => tls.fingerprint(),
            _ => None,
        }
    }
}

/// Bridges `tokio::net::UdpSocket` to `ProxySocket::from_socket` so `bind_udp_for_peer`'s protect hook runs.
struct TokioUdpDatagram(tokio::net::UdpSocket);

impl DatagramSocket for TokioUdpDatagram {
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

impl DatagramReceive for TokioUdpDatagram {
    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.0.poll_recv(cx, buf)
    }
    fn poll_recv_from(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<SocketAddr>> {
        self.0.poll_recv_from(cx, buf)
    }
    fn poll_recv_ready(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.0.poll_recv_ready(cx)
    }
}

impl DatagramSend for TokioUdpDatagram {
    fn poll_send(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.0.poll_send(cx, buf)
    }
    fn poll_send_to(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.0.poll_send_to(cx, buf, target)
    }
    fn poll_send_ready(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::atomic::Uint;
    use std::sync::Mutex;

    #[test]
    fn builtin_plugin_names_never_reach_the_external_spawn_path() {
        for (name, opts) in [
            ("obfs", "mode=http"),
            ("simple-obfs", "mode=http"),
            ("v2ray-plugin", "mode=websocket"),
            (
                "gost-plugin",
                "mode=websocket;host=cdn.example.com;mux=false",
            ),
            ("shadow-tls", "host=cover.example.com;version=3"),
            (
                "restls",
                "host=cover.example.com;password=pw;version-hint=tls13",
            ),
            ("jls", "host=cover.example.com;username=u;password=pw"),
            ("kcptun", "key=k"),
            (
                "ech-tls-tunnel",
                // Valid draft-13 ECHConfigList; a placeholder like `AAAA` fails parsing before dispatch.
                "mode=client;sni=cover.example.com;path=/ws;ech_config=AEH+DQA9AQAgACAREREREREREREREREREREREREREREREREREREREREREQAEAAEAASAOcHVibGljLmV4YW1wbGUAAA==",
            ),
        ] {
            assert!(
                is_builtin_sip003_plugin(name),
                "is_builtin_sip003_plugin must list {name}"
            );
            let disabled_feature = missing_plugin_feature(name);
            match ShadowsocksAdapter::new(
                "inv",
                "127.0.0.1",
                1,
                "p",
                "aes-128-gcm",
                false,
                Some(name),
                Some(opts),
                None,
                std::sync::Arc::new(crate::dialer::DirectDialer),
            ) {
                Ok(_) => assert!(
                    disabled_feature.is_none(),
                    "disabled {name} unexpectedly constructed"
                ),
                Err(MeowError::Config(message)) if disabled_feature.is_some() => {
                    assert_eq!(
                        message,
                        format!(
                            "plugin '{name}' is not compiled into this build; rebuild with `--features {}`",
                            disabled_feature.unwrap()
                        )
                    );
                }
                Err(other) => panic!("{name}: unexpected error: {other}"),
            }
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[tokio::test]
    async fn obfs_local_keeps_external_spawn_when_obfs_compiled_in() {
        assert_eq!(missing_plugin_feature("obfs-local"), None);
        assert!(!is_builtin_sip003_plugin("obfs-local"));
        match ShadowsocksAdapter::new(
            "s",
            "127.0.0.1",
            8388,
            "p",
            "aes-128-gcm",
            false,
            Some("obfs-local"),
            Some("obfs=http"),
            None,
            std::sync::Arc::new(crate::dialer::DirectDialer),
        ) {
            Ok(_) => {}
            Err(e) => {
                assert!(
                    !e.to_string().contains("not compiled into this build"),
                    "compiled-in build must not report the feature error: {e}"
                );
            }
        }
    }

    #[cfg(all(not(feature = "ss-obfs"), not(feature = "ss-v2ray-plugin")))]
    #[test]
    fn disabled_obfs_and_v2ray_plugin_error_naming_the_feature() {
        for (name, feature) in [
            ("obfs", "ss-obfs"),
            ("simple-obfs", "ss-obfs"),
            ("obfs-local", "ss-obfs"),
            ("v2ray-plugin", "ss-v2ray-plugin"),
        ] {
            match ShadowsocksAdapter::new(
                "s",
                "127.0.0.1",
                8388,
                "p",
                "aes-128-gcm",
                false,
                Some(name),
                Some("mode=http"),
                None,
                std::sync::Arc::new(crate::dialer::DirectDialer),
            ) {
                Err(MeowError::Config(message)) => {
                    assert_eq!(
                        message,
                        format!(
                            "plugin '{name}' is not compiled into this build; rebuild with `--features {feature}`"
                        )
                    );
                }
                Ok(_) => panic!("{name} must not construct without {feature}"),
                Err(other) => panic!("{name}: wrong error class: {other}"),
            }
        }
        ShadowsocksAdapter::new(
            "s",
            "127.0.0.1",
            8388,
            "p",
            "aes-128-gcm",
            false,
            None,
            None,
            None,
            std::sync::Arc::new(crate::dialer::DirectDialer),
        )
        .expect("plugin-less ss node must build under plain `ss`");
    }

    #[test]
    fn sip003u_mode_extraction() {
        let sem = |m: Mode| (m.enable_tcp(), m.enable_udp());

        let (m, o) = extract_sip003_plugin_mode(None);
        assert_eq!(sem(m), (true, false));
        assert_eq!(o, None);

        let (m, o) = extract_sip003_plugin_mode(Some("host=a.com;path=/x"));
        assert_eq!(sem(m), (true, false));
        assert_eq!(o.as_deref(), Some("host=a.com;path=/x"));

        let (m, o) = extract_sip003_plugin_mode(Some("mode=tcp_and_udp;host=a.com"));
        assert_eq!(sem(m), (true, true));
        assert_eq!(o.as_deref(), Some("host=a.com"));

        let (m, o) = extract_sip003_plugin_mode(Some("mode=udp_only"));
        assert_eq!(sem(m), (false, true));
        assert_eq!(o, None, "a lone transport-mode token leaves empty opts");

        let (m, o) = extract_sip003_plugin_mode(Some("mode=quic;host=a.com"));
        assert_eq!(
            sem(m),
            (true, false),
            "non-transport mode must not change Mode"
        );
        assert_eq!(o.as_deref(), Some("mode=quic;host=a.com"));

        // Escaped semicolon inside a value must not split out a fake transport mode token.
        let (m, o) = extract_sip003_plugin_mode(Some(r"password=a\;mode=udp_only;host=a.com"));
        assert_eq!(sem(m), (true, false));
        assert_eq!(o.as_deref(), Some(r"password=a\;mode=udp_only;host=a.com"));
    }

    #[test]
    fn external_plugin_refuses_proxy_dialer_fail_closed() {
        let err = ShadowsocksAdapter::new(
            "ext",
            "127.0.0.1",
            8388,
            "pw",
            "aes-128-gcm",
            false,
            Some("nonexistent-external-sip003-bin"),
            None,
            None,
            std::sync::Arc::new(FakeProxyDialer),
        )
        .err()
        .expect("external plugin with proxy dialer must fail closed");
        assert!(err.to_string().contains("dialer-proxy"), "{err}");
    }

    #[test]
    fn client_context_rejects_replayed_aead_v1_salt() {
        let adapter = ShadowsocksAdapter::new(
            "cli",
            "127.0.0.1",
            8388,
            "pw",
            "aes-128-gcm",
            false,
            None,
            None,
            None,
            std::sync::Arc::new(crate::dialer::DirectDialer),
        )
        .unwrap();
        let salt = [0x42u8; 16];
        adapter
            .core
            .context
            .check_nonce_replay(CipherKind::AES_128_GCM, &salt)
            .expect("first salt accepted");
        assert!(
            adapter
                .core
                .context
                .check_nonce_replay(CipherKind::AES_128_GCM, &salt)
                .is_err(),
            "replayed/reflected AEAD-v1 salt must be rejected on client context"
        );
    }

    struct FakeProxyDialer;

    #[async_trait]
    impl crate::dialer::TcpDialer for FakeProxyDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
            Err(std::io::Error::other("test dialer never connects"))
        }

        fn is_proxy(&self) -> bool {
            true
        }
    }

    struct FakeSsUdpServer {
        bound: SocketAddr,
        context: SharedContext,
        method: CipherKind,
        key: Vec<u8>,
        server_session_id: u64,
        reply_packet_id: Mutex<u64>,
        outer: Mutex<Vec<SocketAddr>>,
        inner: Mutex<Vec<(Address, Vec<u8>)>>,
        reply_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        reply_rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    }

    impl FakeSsUdpServer {
        fn new(bound: SocketAddr, core: &SsCore) -> Self {
            let (reply_tx, reply_rx) = tokio::sync::mpsc::unbounded_channel();
            Self {
                bound,
                context: Arc::clone(&core.context),
                method: core.server_config.method(),
                key: core.server_config.key().to_vec(),
                server_session_id: 0x5345_5256_4552_5349,
                reply_packet_id: Mutex::new(0),
                outer: Mutex::new(Vec::new()),
                inner: Mutex::new(Vec::new()),
                reply_tx,
                reply_rx: tokio::sync::Mutex::new(reply_rx),
            }
        }
    }

    #[async_trait]
    impl ProxyPacketConn for FakeSsUdpServer {
        async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            let pkt = self
                .reply_rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| MeowError::Proxy("fake ss server closed".into()))?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.bound))
        }

        async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
            use shadowsocks::relay::udprelay::crypto_io::{
                decrypt_client_payload, encrypt_server_payload,
            };
            self.outer.lock().unwrap().push(*addr);
            let mut pkt = buf.to_vec();
            let (n, target, control) =
                decrypt_client_payload(&self.context, self.method, &self.key, &mut pkt, None)
                    .map_err(|e| MeowError::Proxy(format!("fake server decrypt: {e}")))?;
            self.inner
                .lock()
                .unwrap()
                .push((target.clone(), pkt[..n].to_vec()));
            let mut ctrl = control.unwrap_or_default();
            ctrl.server_session_id = self.server_session_id;
            ctrl.packet_id = {
                let mut n = self.reply_packet_id.lock().unwrap();
                *n += 1;
                *n
            };
            let mut reply = bytes::BytesMut::new();
            encrypt_server_payload(
                &self.context,
                self.method,
                &self.key,
                &target,
                &ctrl,
                &pkt[..n],
                &mut reply,
            );
            let _ = self.reply_tx.send(reply.to_vec());
            Ok(buf.len())
        }

        fn local_addr(&self) -> Result<SocketAddr> {
            Ok(self.bound)
        }

        fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    struct ScriptedFront {
        remote: SocketAddr,
        script: Mutex<std::collections::VecDeque<(Vec<u8>, SocketAddr)>>,
        written: Mutex<Vec<Vec<u8>>>,
        short_write: std::sync::atomic::AtomicBool,
    }

    impl ScriptedFront {
        fn new(remote: SocketAddr) -> Self {
            Self {
                remote,
                script: Mutex::new(std::collections::VecDeque::new()),
                written: Mutex::new(Vec::new()),
                short_write: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    #[async_trait]
    impl ProxyPacketConn for ScriptedFront {
        async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            let Some((pkt, src)) = self.script.lock().unwrap().pop_front() else {
                return std::future::pending().await;
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, src))
        }

        async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
            assert_eq!(
                *addr, self.remote,
                "chained writes must go to the SS server endpoint"
            );
            self.written.lock().unwrap().push(buf.to_vec());
            if self.short_write.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(buf.len() / 2);
            }
            Ok(buf.len())
        }

        fn local_addr(&self) -> Result<SocketAddr> {
            Ok(self.remote)
        }

        fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    struct ScriptedFrontDialer {
        front: Mutex<Option<Arc<ScriptedFront>>>,
    }

    #[async_trait]
    impl crate::dialer::TcpDialer for ScriptedFrontDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
            Err(std::io::Error::other("test dialer never connects"))
        }

        fn is_proxy(&self) -> bool {
            true
        }

        fn supports_udp(&self) -> bool {
            true
        }

        async fn dial_udp_conn(
            &self,
            _remote: UdpTarget,
            _internal: bool,
        ) -> std::io::Result<Arc<dyn ProxyPacketConn>> {
            self.front
                .lock()
                .unwrap()
                .clone()
                .map(|f| f as Arc<dyn ProxyPacketConn>)
                .ok_or_else(|| std::io::Error::other("no scripted front"))
        }
    }

    #[derive(Default)]
    struct FakeChainedDialer {
        server: Mutex<Option<Arc<FakeSsUdpServer>>>,
        dialed: Mutex<Vec<UdpTarget>>,
        refuse_name: bool,
    }

    #[async_trait]
    impl crate::dialer::TcpDialer for FakeChainedDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
            Err(std::io::Error::other("test dialer never connects"))
        }

        fn is_proxy(&self) -> bool {
            true
        }

        fn supports_udp(&self) -> bool {
            true
        }

        async fn dial_udp_conn(
            &self,
            remote: UdpTarget,
            _internal: bool,
        ) -> std::io::Result<Arc<dyn ProxyPacketConn>> {
            if self.refuse_name && matches!(remote, UdpTarget::Name { .. }) {
                self.dialed.lock().unwrap().push(remote);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "front cannot carry domain targets",
                ));
            }
            self.dialed.lock().unwrap().push(remote);
            self.server
                .lock()
                .unwrap()
                .clone()
                .map(|s| s as Arc<dyn ProxyPacketConn>)
                .ok_or_else(|| std::io::Error::other("fake front has no server"))
        }
    }

    fn ss_adapter(udp: bool, dialer: Arc<dyn crate::dialer::TcpDialer>) -> ShadowsocksAdapter {
        ss_adapter_with(udp, "password", "aes-256-gcm", dialer)
    }

    fn ss_adapter_with(
        udp: bool,
        password: &str,
        cipher: &str,
        dialer: Arc<dyn crate::dialer::TcpDialer>,
    ) -> ShadowsocksAdapter {
        ShadowsocksAdapter::new(
            "ss-test",
            "127.0.0.1",
            8388,
            password,
            cipher,
            udp,
            None,
            None,
            None,
            dialer,
        )
        .expect("adapter builds")
    }

    fn ss_adapter_named(
        udp: bool,
        server: &str,
        dialer: Arc<dyn crate::dialer::TcpDialer>,
    ) -> ShadowsocksAdapter {
        ShadowsocksAdapter::new(
            "ss-test",
            server,
            8388,
            "password",
            "aes-256-gcm",
            udp,
            None,
            None,
            None,
            dialer,
        )
        .expect("adapter builds")
    }

    #[tokio::test]
    async fn chained_udp_fails_closed_when_front_cannot_carry() {
        let adapter = ss_adapter(true, Arc::new(FakeProxyDialer));

        // Assert `NotSupported` specifically so the group dead-marking exemption holds.
        match adapter.dial_udp(&Metadata::default()).await {
            Err(MeowError::NotSupported(msg)) => assert!(
                msg.contains("dialer-proxy"),
                "refusal should name dialer-proxy, got: {msg}"
            ),
            Err(e) => panic!("expected NotSupported refusal, got: {e:?}"),
            Ok(_) => panic!("chained UDP must fail when the front cannot carry it"),
        }

        assert!(
            !adapter.support_udp(),
            "advertised capability must agree: no UDP through a UDP-less front"
        );
    }

    #[tokio::test]
    async fn chained_udp_round_trips_ss_crypto_over_front_conn() {
        for (password, cipher) in [
            ("password", "aes-256-gcm"),
            (
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
                "2022-blake3-aes-256-gcm",
            ),
        ] {
            let dialer = Arc::new(FakeChainedDialer::default());
            let adapter = ss_adapter_with(true, password, cipher, Arc::clone(&dialer) as _);
            assert!(
                adapter.support_udp(),
                "a UDP-capable front makes chained UDP advertised ({cipher})"
            );
            let server = Arc::new(FakeSsUdpServer::new(
                "127.0.0.1:8388".parse().unwrap(),
                &adapter.core,
            ));
            *dialer.server.lock().unwrap() = Some(Arc::clone(&server));

            let conn = adapter
                .dial_udp(&Metadata::default())
                .await
                .expect("chained dial_udp");

            assert_eq!(
                dialer.dialed.lock().unwrap().as_slice(),
                &[UdpTarget::Addr("127.0.0.1:8388".parse().unwrap())],
            );

            let target: SocketAddr = "8.8.8.8:53".parse().unwrap();
            for payload in [b"hello chained udp".as_slice(), b"second".as_slice()] {
                conn.write_packet(payload, &target).await.expect("write");
                let mut buf = [0u8; 2048];
                let (n, src) = conn.read_packet(&mut buf).await.expect("read");
                assert_eq!(&buf[..n], payload, "{cipher}");
                assert_eq!(src, target, "reply source is the inner SS target");
            }

            assert_eq!(
                server.outer.lock().unwrap().as_slice(),
                &[
                    "127.0.0.1:8388".parse().unwrap(),
                    "127.0.0.1:8388".parse().unwrap()
                ],
            );
            let inner = server.inner.lock().unwrap();
            assert_eq!(inner.len(), 2);
            assert_eq!(inner[0].0, Address::SocketAddress(target));
            assert_eq!(inner[0].1, b"hello chained udp");
        }
    }

    #[tokio::test]
    async fn chained_udp_drops_junk_and_foreign_sources() {
        let remote: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let front = Arc::new(ScriptedFront::new(remote));
        let adapter = ss_adapter(
            true,
            Arc::new(ScriptedFrontDialer {
                front: Mutex::new(Some(Arc::clone(&front))),
            }),
        );
        let conn = adapter
            .dial_udp(&Metadata::default())
            .await
            .expect("chained dial_udp");

        let server = FakeSsUdpServer::new(remote, &adapter.core);
        let target: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut reply = bytes::BytesMut::new();
        shadowsocks::relay::udprelay::crypto_io::encrypt_server_payload(
            &server.context,
            server.method,
            &server.key,
            &Address::SocketAddress(target),
            &Default::default(),
            b"real-reply",
            &mut reply,
        );

        let foreign: SocketAddr = "9.9.9.9:1234".parse().unwrap();
        {
            let mut q = front.script.lock().unwrap();
            q.push_back((vec![0xde, 0xad, 0xbe, 0xef], remote));
            q.push_back((reply.to_vec(), foreign));
            q.push_back((reply.to_vec(), remote));
        }

        let mut buf = [0u8; 2048];
        let (n, src) = conn.read_packet(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"real-reply");
        assert_eq!(src, target);
    }

    #[tokio::test]
    async fn chained_udp_rejects_oversized_and_short_writes() {
        let remote: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let front = Arc::new(ScriptedFront::new(remote));
        let adapter = ss_adapter(
            true,
            Arc::new(ScriptedFrontDialer {
                front: Mutex::new(Some(Arc::clone(&front))),
            }),
        );
        let conn = adapter
            .dial_udp(&Metadata::default())
            .await
            .expect("chained dial_udp");

        let target: SocketAddr = "8.8.8.8:53".parse().unwrap();

        let big = vec![0u8; u16::MAX as usize];
        let writes_before = front.written.lock().unwrap().len();
        match conn.write_packet(&big, &target).await {
            Err(e) if front.written.lock().unwrap().len() == writes_before => {
                assert!(
                    format!("{e:?}").contains("u16"),
                    "expected u16 refusal: {e:?}"
                );
            }
            Err(e) => panic!("oversized datagram touched the front conn: {e:?}"),
            Ok(n) => panic!("oversized datagram reported success ({n})"),
        }

        front
            .short_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
        match conn.write_packet(b"payload", &target).await {
            Err(e) => {
                assert!(
                    format!("{e:?}").contains("truncat"),
                    "expected short-write error: {e:?}"
                );
            }
            Ok(n) => panic!("short write reported success ({n})"),
        }
    }

    #[tokio::test]
    async fn chained_udp_domain_server_dials_name_target() {
        let dialer = Arc::new(FakeChainedDialer::default());
        let adapter = ss_adapter_named(true, "localhost", Arc::clone(&dialer) as _);
        let server = Arc::new(FakeSsUdpServer::new(
            "127.0.0.1:8388".parse().unwrap(),
            &adapter.core,
        ));
        *dialer.server.lock().unwrap() = Some(server);

        let conn = adapter
            .dial_udp(&Metadata::default())
            .await
            .expect("chained dial_udp");

        assert_eq!(
            dialer.dialed.lock().unwrap().as_slice(),
            &[UdpTarget::Name {
                host: "localhost".into(),
                port: 8388
            }],
            "domain server must reach the front as a name, not a local resolution"
        );

        let target: SocketAddr = "8.8.8.8:53".parse().unwrap();
        conn.write_packet(b"ping", &target).await.expect("write");
        let mut buf = [0u8; 2048];
        let (n, src) = conn.read_packet(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(src, target);
    }

    #[tokio::test]
    async fn chained_udp_name_unsupported_falls_back_to_literal() {
        let dialer = Arc::new(FakeChainedDialer {
            refuse_name: true,
            ..Default::default()
        });
        let adapter = ss_adapter_named(true, "localhost", Arc::clone(&dialer) as _);
        let server = Arc::new(FakeSsUdpServer::new(
            "127.0.0.1:8388".parse().unwrap(),
            &adapter.core,
        ));
        *dialer.server.lock().unwrap() = Some(server);

        let _conn = adapter
            .dial_udp(&Metadata::default())
            .await
            .expect("name refusal falls back to a local literal dial");

        let dialed = dialer.dialed.lock().unwrap().clone();
        assert_eq!(dialed.len(), 2, "name attempt, then literal retry");
        assert_eq!(
            dialed[0],
            UdpTarget::Name {
                host: "localhost".into(),
                port: 8388
            }
        );
        let UdpTarget::Addr(addr) = dialed[1] else {
            panic!("fallback must dial a literal, got {:?}", dialed[1]);
        };
        assert!(addr.ip().is_loopback(), "localhost resolves loopback");
        assert_eq!(addr.port(), 8388);
    }

    #[tokio::test]
    async fn front_udp_domain_target_encrypts_domain_inner() {
        let remote: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let front = Arc::new(ScriptedFront::new(remote));
        let adapter = ss_adapter(
            true,
            Arc::new(ScriptedFrontDialer {
                front: Mutex::new(Some(Arc::clone(&front))),
            }),
        );
        let meta = Metadata {
            network: meow_common::Network::Udp,
            host: "back.internal".into(),
            dst_port: 8388,
            ..Default::default()
        };
        let conn = adapter.dial_udp(&meta).await.expect("front dial_udp");
        conn.write_packet(b"payload", &"0.0.0.0:8388".parse().unwrap())
            .await
            .expect("write");

        let written = front.written.lock().unwrap().clone();
        assert_eq!(written.len(), 1);
        use shadowsocks::relay::udprelay::crypto_io::decrypt_client_payload;
        let mut pkt = written[0].clone();
        let (n, target, _ctrl) = decrypt_client_payload(
            &adapter.core.context,
            adapter.core.server_config.method(),
            adapter.core.server_config.key(),
            &mut pkt,
            None,
        )
        .expect("frame decrypts");
        assert_eq!(&pkt[..n], b"payload");
        assert_eq!(
            target,
            Address::DomainNameAddress("back.internal".to_string(), 8388),
            "inner SS target must carry the domain, not the advisory arg"
        );
    }

    #[tokio::test]
    async fn builtin_tcp_plugins_refuse_udp() {
        let cases: &[(&str, &str, &str)] = &[
            #[cfg(feature = "ss-v2ray-plugin")]
            ("v2ray-plugin", "host=cdn.example.com", "v2ray-plugin"),
            #[cfg(feature = "gost-plugin")]
            (
                "gost-plugin",
                // `mux=false` keeps the fixture valid when built without the `mux` feature.
                "mode=websocket;mux=false;host=cdn.example.com",
                "gost-plugin",
            ),
            #[cfg(feature = "shadow-tls")]
            (
                "shadow-tls",
                "host=cover.example.com;password=p;version=2",
                "shadow-tls",
            ),
            #[cfg(feature = "restls")]
            (
                "restls",
                "host=cover.example.com;password=p;version-hint=tls13",
                "restls",
            ),
            #[cfg(feature = "jls")]
            ("jls", "host=cover.example.com;username=u;password=p", "jls"),
        ];
        for (plugin, opts, tag) in cases {
            let adapter = ShadowsocksAdapter::new(
                "ss-test",
                "127.0.0.1",
                8388,
                "password",
                "aes-256-gcm",
                true,
                Some(plugin),
                Some(opts),
                None,
                Arc::new(crate::dialer::DirectDialer),
            )
            .unwrap_or_else(|e| panic!("{plugin} adapter builds: {e}"));
            assert!(
                !adapter.support_udp(),
                "{plugin} must not advertise UDP it will refuse"
            );
            match adapter.dial_udp(&Metadata::default()).await {
                Err(MeowError::NotSupported(m)) => assert!(
                    m.contains(tag),
                    "{plugin} refusal should name itself, got: {m}"
                ),
                Err(e) => panic!("{plugin} must refuse UDP with NotSupported, got: {e}"),
                Ok(_) => panic!("{plugin} must refuse UDP, got Ok"),
            }
        }
    }

    #[cfg(feature = "shadow-tls")]
    #[tokio::test]
    async fn shadow_tls_runs_handshake_over_relay_supplied_stream() {
        let adapter = ShadowsocksAdapter::new(
            "ss-test",
            "127.0.0.1",
            8388,
            "password",
            "aes-256-gcm",
            true,
            Some("shadow-tls"),
            Some("host=cover.example.com;password=p;version=2"),
            None,
            Arc::new(crate::dialer::DirectDialer),
        )
        .expect("shadow-tls adapter builds");
        // Drop the peer immediately so the TLS cover handshake fails with EOF
        // instead of returning NotSupported — proving `connect_over` entered
        // `shadow_tls_plugin::handshake_over`.
        let (stream, peer) = tokio::io::duplex(4096);
        drop(peer);
        let stream = crate::stream_conn::StreamConn(Box::new(stream));
        match adapter
            .connect_over(Box::new(stream), &Metadata::default())
            .await
        {
            Err(MeowError::NotSupported(m)) => {
                panic!("shadow-tls must support relay-supplied streams, got NotSupported: {m}");
            }
            Err(_) => {}
            Ok(_) => panic!("closed peer must fail the cover handshake"),
        }
    }

    #[test]
    fn ss_udp_session_allocates_ids_and_filters_replies() {
        let ctx = Context::new_shared(ServerType::Local);
        let session = SsUdpSession::new(&ctx, "2022-blake3-aes-256-gcm".parse().unwrap());
        assert_ne!(session.client_session_id, 0);

        let c0 = session.send_control().unwrap();
        let c1 = session.send_control().unwrap();
        assert_eq!(c0.client_session_id, session.client_session_id);
        assert_eq!(
            c0.packet_id, 1,
            "packet IDs are pre-incremented, sslocal-style"
        );
        assert_eq!(c1.packet_id, 2, "client packet IDs count up per session");

        let mut reply = UdpSocketControlData::default();
        reply.client_session_id = session.client_session_id;
        reply.server_session_id = 77;
        reply.packet_id = 0;
        assert!(session.accept_reply(&reply));
        assert!(
            !session.accept_reply(&reply),
            "replayed server packet dropped"
        );

        let mut foreign = reply.clone();
        foreign.client_session_id = 0xdead_beef;
        foreign.packet_id = 9;
        assert!(
            !session.accept_reply(&foreign),
            "an echo for a different client session is not ours"
        );
        reply.packet_id = 9;
        assert!(session.accept_reply(&reply));

        reply.server_session_id = 88;
        reply.packet_id = 0;
        assert!(session.accept_reply(&reply));

        reply.server_session_id = 77;
        reply.packet_id = 0;
        assert!(
            !session.accept_reply(&reply),
            "session 77's window survives the flap"
        );
        reply.packet_id = 10;
        assert!(session.accept_reply(&reply));

        reply.server_session_id = 0;
        reply.packet_id = 42;
        assert!(
            !session.accept_reply(&reply),
            "the 0 sentinel is rejected outright"
        );
    }

    #[test]
    fn send_control_none_on_exhaustion() {
        let ctx = Context::new_shared(ServerType::Local);
        let session = SsUdpSession::new(&ctx, "2022-blake3-aes-256-gcm".parse().unwrap());
        session
            .next_packet_id
            .store(Uint::MAX - 1, std::sync::atomic::Ordering::Relaxed);
        assert!(
            session.send_control().is_none(),
            "an exhausted packet-ID space errors the association"
        );
        assert_eq!(
            session
                .next_packet_id
                .load(std::sync::atomic::Ordering::Relaxed),
            Uint::MAX - 1,
            "the counter stays terminal rather than wrapping to 0"
        );
    }

    #[test]
    fn server_reply_tracker_evicts_lru_not_all() {
        let ctx = Context::new_shared(ServerType::Local);
        let session = SsUdpSession::new(&ctx, "2022-blake3-aes-256-gcm".parse().unwrap());
        let reply = |ssid: u64, pid: u64| {
            let mut c = UdpSocketControlData::default();
            c.client_session_id = session.client_session_id;
            c.server_session_id = ssid;
            c.packet_id = pid;
            c
        };

        for s in 1..=MAX_TRACKED_SERVER_SESSIONS as u64 {
            assert!(session.accept_reply(&reply(s, 5)));
        }

        assert!(session.accept_reply(&reply(5, 5)));
        for s in 2..=4u64 {
            assert!(
                !session.accept_reply(&reply(s, 5)),
                "session {s}'s window must survive the LRU eviction"
            );
        }

        assert!(
            session.accept_reply(&reply(1, 5)),
            "only the evicted LRU window forgets its IDs"
        );
    }

    #[test]
    fn plain_udp_still_advertised_under_direct_dialer() {
        assert!(ss_adapter(true, Arc::new(crate::dialer::DirectDialer)).support_udp());
        assert!(!ss_adapter(false, Arc::new(crate::dialer::DirectDialer)).support_udp());
    }

    #[test]
    fn test_is_builtin_obfs_plugin_accepts_aliases() {
        assert!(is_builtin_obfs_plugin("obfs"));
        assert!(is_builtin_obfs_plugin("simple-obfs"));
        assert!(is_builtin_obfs_plugin("OBFS"));
        assert!(is_builtin_obfs_plugin("  Simple-Obfs  "));
        assert!(!is_builtin_obfs_plugin("v2ray-plugin"));
        assert!(!is_builtin_obfs_plugin("gost-plugin"));
        assert!(!is_builtin_obfs_plugin(""));
        assert!(!is_builtin_obfs_plugin("   "));
    }

    #[test]
    fn normalize_ss_cipher_maps_aliases_and_lowercases() {
        assert_eq!(normalize_ss_cipher("  AES-256-GCM "), "aes-256-gcm");
        assert_eq!(normalize_ss_cipher("dummy"), "none");
        assert_eq!(normalize_ss_cipher("DUMMY"), "none");
        assert_eq!(
            normalize_ss_cipher("ChaCha20-Poly1305"),
            "chacha20-ietf-poly1305"
        );
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_http_yaml_keys() {
        let got = parse_obfs_opts(Some("mode=http;host=bing.com"), "1.2.3.4").unwrap();
        match got {
            BuiltinObfs::Http { host } => assert_eq!(host, "bing.com"),
            _ => panic!("expected Http"),
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_tls_yaml_keys() {
        let got = parse_obfs_opts(Some("mode=tls;host=gateway.icloud.com"), "1.2.3.4").unwrap();
        match got {
            BuiltinObfs::Tls { server } => assert_eq!(server, "gateway.icloud.com"),
            _ => panic!("expected Tls"),
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_sip003_alias_keys() {
        let got = parse_obfs_opts(Some("obfs=http;obfs-host=cloudflare.com"), "1.2.3.4").unwrap();
        match got {
            BuiltinObfs::Http { host } => assert_eq!(host, "cloudflare.com"),
            _ => panic!("expected Http"),
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_rejects_ctl_host() {
        for opts in [
            "mode=http;host=a\rb\nc",
            "mode=tls;obfs-host=a\0b",
            "mode=http;host=a\tb",
        ] {
            assert!(
                parse_obfs_opts(Some(opts), "1.2.3.4").is_err(),
                "{opts:?} must be rejected"
            );
        }
        let overlong = format!("mode=http;host={}", "a".repeat(254));
        assert!(parse_obfs_opts(Some(&overlong), "1.2.3.4").is_err());
        let at_limit = format!("mode=http;host={}", "a".repeat(253));
        assert!(parse_obfs_opts(Some(&at_limit), "1.2.3.4").is_ok());
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_mode_is_case_insensitive() {
        let http = parse_obfs_opts(Some("mode=HTTP;host=foo"), "1.2.3.4").unwrap();
        assert!(matches!(http, BuiltinObfs::Http { .. }));
        let tls = parse_obfs_opts(Some("mode=TLS;host=foo"), "1.2.3.4").unwrap();
        assert!(matches!(tls, BuiltinObfs::Tls { .. }));
        let mixed = parse_obfs_opts(Some("mode=TlS;host=foo"), "1.2.3.4").unwrap();
        assert!(matches!(mixed, BuiltinObfs::Tls { .. }));
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_extra_whitespace() {
        let got = parse_obfs_opts(Some("  mode = http ;  host = bing.com  "), "1.2.3.4").unwrap();
        match got {
            BuiltinObfs::Http { host } => assert_eq!(host, "bing.com"),
            _ => panic!("expected Http"),
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_unknown_keys_ignored() {
        let got = parse_obfs_opts(
            Some("mode=http;host=foo;fastopen=1;something=else"),
            "1.2.3.4",
        )
        .unwrap();
        match got {
            BuiltinObfs::Http { host } => assert_eq!(host, "foo"),
            _ => panic!("expected Http"),
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_missing_host_falls_back_to_server() {
        let got = parse_obfs_opts(Some("mode=http"), "ss.example.org").unwrap();
        match got {
            BuiltinObfs::Http { host } => assert_eq!(host, "ss.example.org"),
            _ => panic!("expected Http"),
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_empty_host_falls_back_to_server() {
        let got = parse_obfs_opts(Some("mode=tls;host="), "ss.example.org").unwrap();
        match got {
            BuiltinObfs::Tls { server } => assert_eq!(server, "ss.example.org"),
            _ => panic!("expected Tls"),
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_missing_mode_errors() {
        let err = parse_obfs_opts(Some("host=bing.com"), "1.2.3.4").unwrap_err();
        match err {
            MeowError::Config(msg) => assert!(
                msg.contains("mode=http") || msg.contains("mode=tls"),
                "error message should mention valid modes: {msg}"
            ),
            _ => panic!("expected Config error"),
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_empty_opts_errors() {
        assert!(parse_obfs_opts(None, "1.2.3.4").is_err());
        assert!(parse_obfs_opts(Some(""), "1.2.3.4").is_err());
        assert!(parse_obfs_opts(Some("   "), "1.2.3.4").is_err());
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_invalid_mode_errors() {
        let err = parse_obfs_opts(Some("mode=quic;host=foo"), "1.2.3.4").unwrap_err();
        match err {
            MeowError::Config(msg) => {
                assert!(msg.contains("quic"), "error should mention bad mode: {msg}");
                assert!(
                    msg.contains("http") && msg.contains("tls"),
                    "error should hint valid modes: {msg}"
                );
            }
            _ => panic!("expected Config error"),
        }
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn test_parse_obfs_opts_yaml_overrides_sip003_when_both_present() {
        let got = parse_obfs_opts(Some("mode=http;obfs=tls;host=foo"), "1.2.3.4").unwrap();
        assert!(matches!(got, BuiltinObfs::Tls { .. }));
        let got = parse_obfs_opts(Some("obfs=tls;mode=http;host=foo"), "1.2.3.4").unwrap();
        assert!(matches!(got, BuiltinObfs::Http { .. }));
    }

    #[test]
    fn parse_address_rejects_oversized_domain() {
        let meta = Metadata {
            host: "a".repeat(256).into(),
            dst_port: 443,
            ..Default::default()
        };
        let Err(e) = parse_address(&meta) else {
            panic!("256-byte domain must error");
        };
        assert!(matches!(e, MeowError::NotSupported(_)), "{e:?}");

        let meta = Metadata {
            host: "a".repeat(255).into(),
            dst_port: 443,
            ..Default::default()
        };
        assert!(matches!(
            parse_address(&meta),
            Ok(Address::DomainNameAddress(..))
        ));
    }

    #[tokio::test]
    async fn front_udp_refuses_oversized_domain_target() {
        let adapter = ss_adapter_named(true, "127.0.0.1", Arc::new(FakeProxyDialer));
        let meta = Metadata {
            network: meow_common::Network::Udp,
            host: "a".repeat(256).into(),
            dst_port: 8388,
            ..Default::default()
        };
        let Err(e) = adapter.dial_udp(&meta).await else {
            panic!("oversized domain target must error");
        };
        assert!(matches!(e, MeowError::NotSupported(_)), "{e:?}");
    }
}

/// `start_paused = true` advances virtual time directly to `SS_HEADER_WINDOW` and `DEADLINE`.
#[cfg(test)]
mod ss_conn_tests {
    use super::*;
    use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
    use std::io;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::time::{timeout, Instant};

    type Cipher = (&'static str, &'static str);
    const AEAD: Cipher = ("aes-128-gcm", "server-first-test");
    const AEAD_2022: Cipher = ("2022-blake3-aes-128-gcm", "MTIzNDU2Nzg5MDEyMzQ1Ng==");
    const NONE: Cipher = ("none", "unused");
    const BANNER: &[u8] = b"220 smtp.test ESMTP ready\r\n";
    const DEADLINE: Duration = Duration::from_secs(5);

    fn target() -> Address {
        Address::DomainNameAddress("smtp.test".into(), 25)
    }

    fn server_config((method, key): Cipher) -> ServerConfig {
        ServerConfig::new(("127.0.0.1", 8388), key, method.parse().unwrap()).unwrap()
    }

    fn server_stream(cipher: Cipher, io: DuplexStream) -> ProxyServerStream<DuplexStream> {
        let cfg = server_config(cipher);
        ProxyServerStream::from_stream(
            Context::new_shared(ServerType::Server),
            io,
            cfg.method(),
            cfg.key(),
        )
    }

    struct Recorder {
        inner: DuplexStream,
        writes: Arc<Mutex<Vec<usize>>>,
    }

    impl AsyncRead for Recorder {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Recorder {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = res {
                self.writes.lock().unwrap().push(n);
            }
            res
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct Pair {
        client: SsConn<ProxyClientStream<Recorder>>,
        writes: Arc<Mutex<Vec<usize>>>,
        server: ProxyServerStream<DuplexStream>,
    }

    fn pair(cipher: Cipher, capacity: usize) -> Pair {
        let (c, s) = tokio::io::duplex(capacity);
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Recorder {
            inner: c,
            writes: Arc::clone(&writes),
        };
        let cfg = server_config(cipher);
        let client = SsConn::new(
            ProxyClientStream::from_stream(
                Context::new_shared(ServerType::Local),
                transport,
                &cfg,
                target(),
            ),
            cfg.method(),
        );
        Pair {
            client,
            writes,
            server: server_stream(cipher, s),
        }
    }

    fn recorded(writes: &Mutex<Vec<usize>>) -> Vec<usize> {
        writes.lock().unwrap().clone()
    }

    async fn poll_read_once<R: AsyncRead + Unpin>(conn: &mut R) -> Poll<io::Result<usize>> {
        let mut storage = [0u8; 64];
        std::future::poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut storage);
            Poll::Ready(
                Pin::new(&mut *conn)
                    .poll_read(cx, &mut rb)
                    .map_ok(|()| rb.filled().len()),
            )
        })
        .await
    }

    async fn smtp_server(mut server: ProxyServerStream<DuplexStream>) -> io::Result<()> {
        let addr = server.handshake().await?;
        assert_eq!(addr, target());
        server.write_all(BANNER).await?;
        server.flush().await?;
        let mut line = [0u8; 6];
        server.read_exact(&mut line).await?;
        assert_eq!(&line, b"QUIT\r\n");
        server.write_all(b"221 bye\r\n").await?;
        server.flush().await
    }

    /// shadowsocks 1.24 randomly draws 0-byte AEAD-2022 padding (1/901) that its own server rejects.
    fn is_zero_padding_reject(e: &io::Error) -> bool {
        e.to_string().contains("padding is 0")
    }

    async fn banner_exchange<C: AsyncRead + AsyncWrite + Unpin>(
        conn: &mut C,
        server: tokio::task::JoinHandle<io::Result<()>>,
        writes: Option<&Mutex<Vec<usize>>>,
    ) -> Option<()> {
        let start = Instant::now();
        let mut banner = vec![0u8; BANNER.len()];
        let read = timeout(DEADLINE, conn.read_exact(&mut banner))
            .await
            .expect("banner never arrived: the SS request header was never sent");
        let elapsed = start.elapsed();
        if read.is_err() {
            match server.await.unwrap() {
                Err(e) if is_zero_padding_reject(&e) => return None,
                other => panic!("banner read failed: {read:?}; server: {other:?}"),
            }
        }
        assert_eq!(banner, BANNER);
        assert!(
            elapsed >= SS_HEADER_WINDOW,
            "header must wait out the window for a first payload: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(2), "banner took {elapsed:?}");
        if let Some(w) = writes {
            assert_eq!(recorded(w).len(), 1, "the header goes out as one write");
            assert_eq!(conn.write(&[]).await.unwrap(), 0);
            assert_eq!(
                recorded(w).len(),
                1,
                "an empty write after the header must not emit an empty AEAD chunk"
            );
        }
        conn.write_all(b"QUIT\r\n").await.unwrap();
        conn.flush().await.unwrap();
        let mut bye = [0u8; 9];
        conn.read_exact(&mut bye).await.unwrap();
        assert_eq!(&bye, b"221 bye\r\n");
        if let Some(w) = writes {
            assert_eq!(recorded(w).len(), 2, "QUIT is a chunk of its own");
        }
        server.await.unwrap().unwrap();
        Some(())
    }

    async fn server_first(cipher: Cipher) {
        for _ in 0..3 {
            let Pair {
                mut client,
                writes,
                server,
            } = pair(cipher, 64 * 1024);
            let server = tokio::spawn(smtp_server(server));
            if banner_exchange(&mut client, server, Some(&writes))
                .await
                .is_some()
            {
                return;
            }
        }
        panic!("three zero-padding rejects in a row");
    }

    #[tokio::test(start_paused = true)]
    async fn server_first_banner_arrives_after_window_aead() {
        server_first(AEAD).await;
    }

    #[tokio::test(start_paused = true)]
    async fn server_first_banner_arrives_after_window_aead_2022() {
        server_first(AEAD_2022).await;
    }

    async fn client_first(cipher: Cipher) {
        let Pair {
            mut client,
            writes,
            mut server,
        } = pair(cipher, 64 * 1024);
        const HELLO: &[u8] = b"EHLO client-first\r\n";
        let echo = tokio::spawn(async move {
            assert_eq!(server.handshake().await?, target());
            let mut buf = [0u8; 64];
            let n = server.read(&mut buf).await?;
            server.write_all(&buf[..n]).await?;
            server.flush().await?;
            server.read(&mut buf).await
        });

        assert!(poll_read_once(&mut client).await.is_pending());
        tokio::time::advance(SS_HEADER_WINDOW / 2).await;
        client.write_all(HELLO).await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(
            recorded(&writes).len(),
            1,
            "header and first payload must leave in one write"
        );
        let mut back = [0u8; HELLO.len()];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(back, HELLO);

        tokio::time::advance(SS_HEADER_WINDOW * 5).await;
        assert!(poll_read_once(&mut client).await.is_pending());
        assert_eq!(client.write(&[]).await.unwrap(), 0);
        assert_eq!(
            recorded(&writes).len(),
            1,
            "no header-only or empty chunk after the coalesced first write"
        );
        client.shutdown().await.unwrap();
        assert_eq!(echo.await.unwrap().unwrap(), 0, "server saw extra bytes");
    }

    #[tokio::test(start_paused = true)]
    async fn client_first_payload_coalesces_header_aead() {
        client_first(AEAD).await;
    }

    #[tokio::test(start_paused = true)]
    async fn client_first_payload_coalesces_header_aead_2022() {
        client_first(AEAD_2022).await;
    }

    #[tokio::test(start_paused = true)]
    async fn explicit_empty_write_sends_header_once() {
        let Pair {
            mut client,
            writes,
            mut server,
        } = pair(AEAD, 64 * 1024);
        assert_eq!(client.write(&[]).await.unwrap(), 0);
        client.flush().await.unwrap();
        assert_eq!(
            recorded(&writes).len(),
            1,
            "empty first write sends the header"
        );
        assert_eq!(client.write(&[]).await.unwrap(), 0);
        client.flush().await.unwrap();
        assert_eq!(
            recorded(&writes).len(),
            1,
            "a second empty write must not emit an empty AEAD chunk"
        );
        assert_eq!(server.handshake().await.unwrap(), target());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_header_write_keeps_first_payload() {
        // 16 bytes cannot hold even the AEAD salt plus the length chunk.
        let Pair {
            mut client,
            writes,
            mut server,
        } = pair(AEAD, 16);
        assert!(poll_read_once(&mut client).await.is_pending());
        tokio::time::advance(SS_HEADER_WINDOW).await;
        assert!(poll_read_once(&mut client).await.is_pending());
        assert_eq!(
            recorded(&writes),
            [16],
            "the expired window starts the header-only write"
        );

        let srv = tokio::spawn(async move {
            let addr = server.handshake().await?;
            let mut buf = [0u8; 7];
            server.read_exact(&mut buf).await?;
            io::Result::Ok((addr, buf))
        });
        client.write_all(b"payload").await.unwrap();
        client.flush().await.unwrap();
        let (addr, got) = timeout(DEADLINE, srv)
            .await
            .expect("first payload was swallowed by the stalled header write")
            .unwrap()
            .unwrap();
        assert_eq!(addr, target());
        assert_eq!(&got, b"payload");
    }

    async fn large_first_write(cipher: Cipher) -> Vec<usize> {
        let Pair {
            mut client,
            writes,
            mut server,
        } = pair(cipher, 4 * 1024);
        let data: Vec<u8> = (0..96 * 1024).map(|i| (i % 251) as u8).collect();
        let len = data.len();
        let srv = tokio::spawn(async move {
            assert_eq!(server.handshake().await?, target());
            let mut got = vec![0u8; len];
            server.read_exact(&mut got).await?;
            io::Result::Ok(got)
        });
        client.write_all(&data).await.unwrap();
        client.flush().await.unwrap();
        let got = timeout(DEADLINE, srv)
            .await
            .expect("part of the first write never arrived")
            .unwrap()
            .unwrap();
        assert!(got == data, "the first write arrived corrupted");
        recorded(&writes)
    }

    #[tokio::test(start_paused = true)]
    async fn large_first_write_arrives_whole_aead() {
        large_first_write(AEAD).await;
    }

    #[tokio::test(start_paused = true)]
    async fn large_first_write_arrives_whole_aead_2022() {
        large_first_write(AEAD_2022).await;
    }

    #[tokio::test(start_paused = true)]
    async fn large_first_write_arrives_whole_none() {
        let writes = large_first_write(NONE).await;
        // ATYP + len + "smtp.test" + port.
        assert_eq!(writes[0], 1 + 1 + 9 + 2, "the header must leave alone");
    }

    #[tokio::test(start_paused = true)]
    async fn pending_first_write_retried_longer_reports_committed_bytes() {
        // 16 bytes cannot hold even the AEAD salt plus the length chunk.
        let Pair {
            mut client,
            mut server,
            ..
        } = pair(AEAD, 16);
        let data: Vec<u8> = (0..200u8).collect();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut client)
            .poll_write(&mut cx, &data[..100])
            .is_pending());

        let srv = tokio::spawn(async move {
            assert_eq!(server.handshake().await?, target());
            let mut got = vec![0u8; 200];
            server.read_exact(&mut got).await?;
            io::Result::Ok(got)
        });
        assert_eq!(client.write(&data).await.unwrap(), 100);
        client.write_all(&data[100..]).await.unwrap();
        client.flush().await.unwrap();
        let got = timeout(DEADLINE, srv)
            .await
            .expect("part of the first write never arrived")
            .unwrap()
            .unwrap();
        assert_eq!(got, data);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_before_first_write_sends_nothing() {
        let Pair {
            mut client,
            writes,
            mut server,
        } = pair(AEAD, 64 * 1024);
        assert!(poll_read_once(&mut client).await.is_pending());
        client.shutdown().await.unwrap();
        tokio::time::advance(SS_HEADER_WINDOW * 2).await;
        assert!(poll_read_once(&mut client).await.is_pending());
        assert!(recorded(&writes).is_empty());
        assert!(server.handshake().await.is_err(), "EOF before any header");
    }

    #[tokio::test(start_paused = true)]
    async fn connect_over_sends_header_for_server_first() {
        let adapter = ShadowsocksAdapter::new(
            "ss-test",
            "127.0.0.1",
            8388,
            AEAD.1,
            AEAD.0,
            false,
            None,
            None,
            None,
            Arc::new(crate::dialer::DirectDialer),
        )
        .unwrap();
        let meta = Metadata {
            host: "smtp.test".into(),
            dst_port: 25,
            ..Default::default()
        };
        let (c, s) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(smtp_server(server_stream(AEAD, s)));
        let mut conn = adapter
            .connect_over(Box::new(crate::stream_conn::StreamConn(Box::new(c))), &meta)
            .await
            .unwrap();
        assert!(banner_exchange(&mut conn, server, None).await.is_some());
    }

    #[tokio::test]
    async fn dial_udp_refuses_when_udp_disabled_and_maps_raw_io_errno() {
        let adapter = ShadowsocksAdapter::new(
            "ss-no-udp",
            "127.0.0.1",
            8388,
            AEAD.1,
            AEAD.0,
            false,
            None,
            None,
            None,
            Arc::new(crate::dialer::DirectDialer),
        )
        .unwrap();
        let meta = Metadata {
            host: "1.1.1.1".into(),
            dst_port: 53,
            ..Default::default()
        };
        assert!(matches!(
            adapter.dial_udp(&meta).await,
            Err(MeowError::UdpNotSupported)
        ));

        const RAW_OS_ERR: i32 = 40;
        let err = map_ss_udp_err(
            "ss udp send",
            shadowsocks::relay::udprelay::proxy_socket::ProxySocketError::IoError(
                std::io::Error::from_raw_os_error(RAW_OS_ERR),
            ),
        );
        match err {
            MeowError::Io(e) => assert_eq!(e.raw_os_error(), Some(RAW_OS_ERR)),
            other => panic!("expected MeowError::Io, got {other:?}"),
        }
    }

    #[test]
    fn accept_reply_replay_does_not_poison_lru_or_evict_active_session() {
        let ctx = Context::new_shared(ServerType::Local);
        let method: CipherKind = "2022-blake3-aes-256-gcm".parse().unwrap();
        let session = SsUdpSession::new(&ctx, method);
        let mk = |sid: u64, pid: u64| {
            let mut c = UdpSocketControlData::default();
            c.client_session_id = session.client_session_id;
            c.server_session_id = sid;
            c.packet_id = pid;
            c
        };
        for sid in 1..=MAX_TRACKED_SERVER_SESSIONS as u64 {
            assert!(session.accept_reply(&mk(sid, 10)));
        }
        assert!(!session.accept_reply(&mk(1, 10)));
        assert!(!session.accept_reply(&mk(99, u64::MAX)));
        assert!(!session.accept_reply(&mk(1, 10)));
        assert!(session.accept_reply(&mk(5, 1)));
        assert!(
            !session.accept_reply(&mk(2, 10)),
            "active session 2 must remain tracked (replay still rejected)"
        );
    }

    #[tokio::test]
    async fn chained_ss_udp_read_packet_survives_small_caller_buffer() {
        struct CannedFront(bytes::Bytes, SocketAddr);

        #[async_trait]
        impl ProxyPacketConn for CannedFront {
            async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
                let n = self.0.len().min(buf.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                Ok((n, self.1))
            }
            async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
                Ok(buf.len())
            }
            fn local_addr(&self) -> Result<SocketAddr> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
            }
            fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        let ctx = Context::new_shared(ServerType::Local);
        let method: CipherKind = "2022-blake3-aes-256-gcm".parse().unwrap();
        let psk = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode([0x33u8; 32])
        };
        let svr = ServerConfig::new(("127.0.0.1", 8388), psk, method).unwrap();
        let session = SsUdpSession::new(&ctx, method);
        let mut ctrl = UdpSocketControlData::default();
        ctrl.client_session_id = session.client_session_id;
        ctrl.server_session_id = 42;
        ctrl.packet_id = 1;
        let responder: SocketAddr = "1.2.3.4:123".parse().unwrap();
        let plain = vec![0xABu8; 480];
        let mut wire = bytes::BytesMut::new();
        shadowsocks::relay::udprelay::crypto_io::encrypt_server_payload(
            &ctx,
            method,
            svr.key(),
            &Address::SocketAddress(responder),
            &ctrl,
            &plain,
            &mut wire,
        );
        assert!(wire.len() > 512, "wire len was {}", wire.len());

        let remote_sa: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let front = Arc::new(CannedFront(wire.freeze(), remote_sa));
        let conn = SsPacketConn {
            io: SsUdpIo::Chained {
                conn: front,
                remote: UdpTarget::Addr(remote_sa),
                context: ctx,
                method,
                key: svr.key().into(),
                identity_keys: svr.clone_identity_keys(),
            },
            session: Some(session),
            write_target: None,
        };
        let mut small_buf = [0u8; 512];
        let (n, src) = conn.read_packet(&mut small_buf).await.unwrap();
        assert_eq!(n, plain.len());
        assert_eq!(src, responder);
        assert_eq!(&small_buf[..n], &plain[..]);
    }

    #[tokio::test]
    async fn raw_ss_udp_read_and_poll_read_survive_small_caller_buffer() {
        let ctx = Context::new_shared(ServerType::Local);
        let method: CipherKind = "2022-blake3-aes-256-gcm".parse().unwrap();
        let psk = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode([0x44u8; 32])
        };
        let server_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        client_sock.connect(server_addr).await.unwrap();

        let svr = ServerConfig::new(server_addr, psk, method).unwrap();
        let session = SsUdpSession::new(&ctx, method);
        let responder: SocketAddr = "1.2.3.4:123".parse().unwrap();
        let plain = vec![0xCDu8; 480];

        let socket = ProxySocket::<TokioUdpDatagram>::from_socket(
            UdpSocketType::Client,
            Arc::clone(&ctx),
            &svr,
            TokioUdpDatagram(client_sock),
        );
        let conn = Arc::new(SsPacketConn {
            io: SsUdpIo::Raw {
                socket,
                rx_scratch: parking_lot::Mutex::new(Vec::new()),
            },
            session: Some(session),
            write_target: None,
        });

        let send_reply = |pid: u64| {
            let mut ctrl = UdpSocketControlData::default();
            ctrl.client_session_id = conn.session.as_ref().unwrap().client_session_id;
            ctrl.server_session_id = 77;
            ctrl.packet_id = pid;
            let mut wire = bytes::BytesMut::new();
            shadowsocks::relay::udprelay::crypto_io::encrypt_server_payload(
                &ctx,
                method,
                svr.key(),
                &Address::SocketAddress(responder),
                &ctrl,
                &plain,
                &mut wire,
            );
            assert!(wire.len() > 512, "wire len was {}", wire.len());
            wire
        };

        // 1) Async read_packet into a 512 B buffer.
        server_sock
            .send_to(&send_reply(1), client_addr)
            .await
            .unwrap();
        let mut small_buf = [0u8; 512];
        let (n, src) = conn.read_packet(&mut small_buf).await.unwrap();
        assert_eq!(n, plain.len());
        assert_eq!(src, responder);
        assert_eq!(&small_buf[..n], &plain[..]);

        // 2) Synchronous poll_read_packet into a 512 B buffer.
        server_sock
            .send_to(&send_reply(2), client_addr)
            .await
            .unwrap();
        let mut small_buf2 = [0u8; 512];
        let (n2, src2) = std::future::poll_fn(|cx| conn.poll_read_packet(cx, &mut small_buf2))
            .await
            .unwrap();
        assert_eq!(n2, plain.len());
        assert_eq!(src2, responder);
        assert_eq!(&small_buf2[..n2], &plain[..]);
    }

    #[cfg(feature = "ss-obfs")]
    #[test]
    fn parse_obfs_opts_is_case_insensitive() {
        let parsed = parse_obfs_opts(Some("Mode=TLS;Host=cdn.example.com"), "1.2.3.4").unwrap();
        match parsed {
            BuiltinObfs::Tls { server } => assert_eq!(server, "cdn.example.com"),
            other => panic!("expected Tls, got {other:?}"),
        }
    }
}
