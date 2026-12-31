// Writes dh_out.json on exit when --features dhat-heap is enabled.
#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

// Avoids musl churn-ratchet and glibc arena fragmentation under Tokio; mirrors Cargo.toml target gates.
#[cfg(all(
    not(feature = "dhat-heap"),
    feature = "alloc-mimalloc",
    any(target_os = "linux", target_os = "android")
))]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(
    not(feature = "dhat-heap"),
    feature = "alloc-mimalloc",
    any(target_os = "linux", target_os = "android")
))]
fn reclaim_mimalloc_worker() {
    extern "C" {
        fn mi_collect(force: bool);
    }
    // SAFETY: `mi_collect` is exported by the linked `libmimalloc-sys` static
    // library and operates strictly on the calling thread's mimalloc heap.
    unsafe { mi_collect(true) };
}

#[cfg(all(not(feature = "dhat-heap"), target_os = "linux", target_env = "gnu"))]
fn reclaim_glibc_c_heap() {
    extern "C" {
        fn malloc_trim(pad: libc::size_t) -> libc::c_int;
    }
    // SAFETY: `malloc_trim(0)` is a standard glibc call returning interior
    // free pages in C arenas (BoringSSL, SQLite) to the OS.
    unsafe {
        let _ = malloc_trim(0);
    }
}

#[cfg(all(
    not(feature = "dhat-heap"),
    not(feature = "alloc-mimalloc"),
    target_os = "linux",
    target_env = "gnu"
))]
fn reclaim_noop_worker() {}

#[allow(
    clippy::unnecessary_wraps,
    reason = "returns None on platforms/configs without an allocator reclaim pass"
)]
fn build_memory_reclaimer() -> Option<meow_app::memory_reclaim::MemoryReclaimer> {
    #[cfg(all(
        not(feature = "dhat-heap"),
        feature = "alloc-mimalloc",
        any(target_os = "linux", target_os = "android")
    ))]
    {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let after_workers: Option<fn()> = Some(reclaim_glibc_c_heap);
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let after_workers: Option<fn()> = None;
        Some(meow_app::memory_reclaim::MemoryReclaimer::new(
            reclaim_mimalloc_worker,
            after_workers,
        ))
    }
    #[cfg(all(
        not(feature = "dhat-heap"),
        not(feature = "alloc-mimalloc"),
        target_os = "linux",
        target_env = "gnu"
    ))]
    {
        Some(meow_app::memory_reclaim::MemoryReclaimer::new(
            reclaim_noop_worker,
            Some(reclaim_glibc_c_heap),
        ))
    }
    #[cfg(not(any(
        all(
            not(feature = "dhat-heap"),
            feature = "alloc-mimalloc",
            any(target_os = "linux", target_os = "android")
        ),
        all(
            not(feature = "dhat-heap"),
            not(feature = "alloc-mimalloc"),
            target_os = "linux",
            target_env = "gnu"
        )
    )))]
    {
        None
    }
}

/// Disable Linux THP by default (mimalloc no_thp only skips MADV_HUGEPAGE; prctl also blocks khugepaged).
fn disable_linux_thp_default() {
    #[cfg(all(target_os = "linux", not(feature = "dhat-heap")))]
    {
        if std::env::var_os("MIMALLOC_ALLOW_THP").as_deref() != Some(std::ffi::OsStr::new("1")) {
            // SAFETY: `PR_SET_THP_DISABLE` takes a boolean flag and trailing zeroes.
            unsafe {
                let _ = libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
            }
        }
    }
}

use anyhow::Context as _;
use anyhow::Result;
use clap::{Parser, Subcommand};
use dashmap::DashMap;
#[cfg(feature = "listener-tun")]
use meow_api::tun_config_to_listener_config;
use meow_api::ApiServer;
use meow_config::load_config;
use meow_config::proxy_provider::ProxyProvider;
use meow_dns::DnsServer;
#[cfg(feature = "listener-mixed")]
use meow_listener::MixedListener;
#[cfg(feature = "listener-shadowsocks")]
use meow_listener::ShadowsocksListener;
use meow_listener::SnifferRuntime;
#[cfg(feature = "listener-tproxy")]
use meow_listener::TProxyListener;
#[cfg(feature = "listener-tun")]
use meow_listener::TunListener;
#[cfg(feature = "listener-wireguard")]
use meow_listener::WireGuardListener;
use meow_tunnel::Tunnel;
use parking_lot::RwLock;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{error, info, warn};

mod ntp;
#[cfg(target_os = "windows")]
mod windows_service;

#[cfg(target_os = "linux")]
const SERVICE_NAME: &str = "meow";

#[derive(Parser)]
#[command(name = "meow", version = env!("MEOW_VERSION"), about = "A rule-based tunnel in Rust")]
struct Args {
    /// Path to configuration file
    #[arg(short = 'f', long = "config", default_value = "config.yaml")]
    config: String,

    /// Home directory
    #[arg(short = 'd', long = "directory")]
    directory: Option<String>,

    /// Test configuration and exit
    #[arg(short = 't', long = "test")]
    test: bool,

    /// Set geodata mode
    #[arg(short = 'm', long = "geodata-mode")]
    geodata_mode: bool,

    /// Treat encrypted DNS fragments matching a proxy or group as mihomo routing tags
    #[arg(long)]
    mihomo_dns_proxy_tags: bool,

    /// Specify base64-encoded configuration string
    #[arg(long = "config-string")]
    config_string: Option<String>,

    /// Override external UI directory
    #[arg(long = "ext-ui")]
    ext_ui: Option<String>,

    /// Override external controller address
    #[arg(long = "ext-ctl")]
    ext_ctl: Option<String>,

    /// Override external controller TLS address
    #[arg(long = "ext-ctl-tls")]
    ext_ctl_tls: Option<String>,

    /// Override external controller unix address
    #[arg(long = "ext-ctl-unix")]
    ext_ctl_unix: Option<String>,

    /// Use mihomo group responses and socket-owner authentication on an explicit Unix controller
    #[cfg(unix)]
    #[arg(long, visible_alias = "compatibility")]
    mihomo_compat: bool,

    /// Override external controller pipe address
    #[arg(long = "ext-ctl-pipe")]
    ext_ctl_pipe: Option<String>,

    /// Override external controller routing mark
    #[arg(long = "ext-ctl-routing-mark")]
    ext_ctl_routing_mark: Option<u32>,

    /// Keep the configured Linux routing mark fixed until the process exits
    #[cfg(target_os = "linux")]
    #[arg(long)]
    pin_routing_mark: bool,

    /// Override secret for RESTful API
    #[arg(long = "secret")]
    secret: Option<String>,

    /// Read the REST API secret from a single-line file
    #[arg(long = "secret-file", conflicts_with = "secret")]
    secret_file: Option<PathBuf>,

    /// Set post-up script
    #[arg(long = "post-up")]
    post_up: Option<String>,

    /// Set post-down script
    #[arg(long = "post-down")]
    post_down: Option<String>,

    /// Specify age secret key to decrypt configuration
    #[arg(long = "age-secret-key")]
    age_secret_key: Option<String>,

    /// Disable executable SIP003 plugins (built-in plugins remain available)
    #[arg(long)]
    no_external_plugins: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

impl Args {
    #[cfg(unix)]
    fn parse_launcher() -> Result<Self> {
        // A service may provide a fixed argument list. Only packagers opting
        // in can enable this by executable name. Never trust argv[0].
        let bundled = cfg!(feature = "mihomo-bundle")
            && std::env::current_exe().is_ok_and(|path| {
                matches!(
                    path.file_name().and_then(|n| n.to_str()),
                    Some("mihomo" | "verge-mihomo" | "verge-mihomo-alpha")
                )
            });
        let mut argv: Vec<_> = std::env::args_os().collect();
        let opt_in = bundled
            || argv
                .iter()
                .skip(1)
                .take_while(|a| *a != "--")
                .any(|a| a == "--mihomo-compat" || a == "--compatibility");
        // Go accepts both -ext-ctl-unix PATH and -ext-ctl-unix=PATH.
        if opt_in {
            for arg in argv.iter_mut().skip(1).take_while(|a| *a != "--") {
                if arg == "-ext-ctl-unix" || arg.as_encoded_bytes().starts_with(b"-ext-ctl-unix=") {
                    let mut normalized = std::ffi::OsString::from("-");
                    normalized.push(&*arg);
                    *arg = normalized;
                }
            }
        }
        let mut args = Self::parse_from(argv);
        args.mihomo_compat |= bundled;
        if args.mihomo_compat {
            if let Some(path) = &args.ext_ctl_unix {
                anyhow::ensure!(
                    Path::new(path).is_absolute(),
                    "mihomo permits relative Unix socket paths, but owner authentication requires an absolute --ext-ctl-unix path"
                );
            }
        }
        Ok(args)
    }

    fn config_path(&self) -> String {
        let Some(dir) = &self.directory else {
            return self.config.clone();
        };
        meow_common::set_home_dir(PathBuf::from(dir));
        PathBuf::from(dir)
            .join(&self.config)
            .to_string_lossy()
            .into_owned()
    }
}

#[derive(Subcommand)]
enum Command {
    /// Read the public signing CA from a local profile for meow-cli
    #[cfg(feature = "surge-module-core")]
    MitmCa {
        /// Generate a missing signing identity in the profile
        #[arg(long)]
        generate: bool,
    },
    /// Evaluate a trusted local HTTP hook against a JSON fixture
    #[cfg(all(
        feature = "surge-module",
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "ios")
    ))]
    ScriptTest {
        script: PathBuf,
        #[arg(long)]
        input: PathBuf,
    },
    /// Send one unicast ARP reply to a selected LAN client (Linux only)
    #[cfg(target_os = "linux")]
    ArpReply {
        interface: String,
        sender: std::net::Ipv4Addr,
        target_mac: String,
        target_ip: std::net::Ipv4Addr,
    },
    /// Install as a system service
    Install {
        /// Config file path for the service
        #[arg(short = 'f', long = "config")]
        config: Option<String>,
    },
    /// Convert a rule-set file, as mihomo's `convert-ruleset`: an upstream
    /// `.mrs` (`domain` or `ipcidr`) to text, one entry per line — e.g. for
    /// inspecting the `.mrs` rule-providers OpenWrt frontends ship.
    ConvertRuleset {
        /// `domain` or `ipcidr`
        behavior: String,
        /// Source format; only `mrs` is read
        format: String,
        source: std::path::PathBuf,
        /// Output file (default: the source path with `.txt`)
        target: Option<std::path::PathBuf>,
    },
    /// Uninstall the system service
    Uninstall,
    /// Show service status
    Status,
    /// Internal entry point used by the Windows Service Control Manager
    #[cfg(target_os = "windows")]
    #[command(hide = true)]
    RunService,
}

enum LogTarget {
    Console,
    #[cfg(target_os = "windows")]
    WindowsService(std::path::PathBuf),
}

enum ShutdownSignal {
    Console,
    #[cfg(target_os = "windows")]
    WindowsService(tokio::sync::oneshot::Receiver<()>),
}

impl ShutdownSignal {
    async fn wait(self) -> Result<&'static str> {
        match self {
            Self::Console => {
                #[cfg(unix)]
                {
                    let mut sigterm =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => Ok("SIGINT"),
                        _ = sigterm.recv() => Ok("SIGTERM"),
                    }
                }
                #[cfg(not(unix))]
                {
                    tokio::signal::ctrl_c().await?;
                    Ok("Ctrl-C")
                }
            }
            #[cfg(target_os = "windows")]
            Self::WindowsService(receiver) => receiver
                .await
                .map(|()| "service stop")
                .map_err(|_| anyhow::anyhow!("Windows service shutdown channel closed")),
        }
    }
}

struct Logging {
    tx: tokio::sync::broadcast::Sender<meow_api::log_stream::LogMessage>,
    #[cfg(target_os = "windows")]
    _file_guard: Option<tracing_appender::non_blocking::WorkerGuard>,
}

type ReadyCallback = Box<dyn FnOnce() -> Result<()> + Send>;

/// Install sanitizing log bridge before tracing subscriber so dependency frame dumps are filtered and no records race past.
fn install_subscriber_and_log_bridge<S>(subscriber: S) -> Result<()>
where
    S: tracing::Subscriber + Send + Sync + 'static,
{
    log::set_boxed_logger(Box::new(meow_app::log_sanitizer::SanitizingLogTracer::new()))
        .map_err(|e| anyhow::anyhow!("failed to install the sanitizing log bridge: {e}"))?;
    tracing::subscriber::set_global_default(subscriber)
        .map_err(|e| anyhow::anyhow!("failed to install the tracing subscriber: {e}"))?;
    Ok(())
}

fn main() -> Result<()> {
    // Must stay the first local in main() to profile the entire run.
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();

    disable_linux_thp_default();

    if std::env::args_os().any(|a| a == "-v") {
        println!("Meow Meta {}", env!("MEOW_VERSION"));
        return Ok(());
    }

    #[cfg(unix)]
    let args = Args::parse_launcher()?;
    #[cfg(not(unix))]
    let args = Args::parse();
    meow_config::set_external_plugins_allowed(!args.no_external_plugins);
    if args.mihomo_dns_proxy_tags {
        meow_config::dns_parser::enable_mihomo_proxy_tags();
    }

    if args.post_up.is_some() {
        anyhow::bail!("--post-up is not yet supported");
    }
    if args.post_down.is_some() {
        anyhow::bail!("--post-down is not yet supported");
    }
    if args.age_secret_key.is_some() {
        anyhow::bail!("--age-secret-key is not yet supported");
    }

    // Accepted for mihomo CLI compat; tracing is not initialized yet.
    if args.geodata_mode {
        eprintln!("warning: --geodata-mode is not supported and will be ignored");
    }
    if args.ext_ctl_routing_mark.is_some() {
        eprintln!("warning: --ext-ctl-routing-mark is not supported and will be ignored");
    }

    if let Some(cmd) = &args.command {
        return handle_subcommand(cmd, &args);
    }

    run_application(args, &LogTarget::Console, ShutdownSignal::Console, None)
}

#[allow(clippy::unnecessary_wraps)] // WindowsService arm uses `?`
fn init_logging(target: &LogTarget) -> Result<Logging> {
    // LogBroadcastLayer uses TRACE so GET /logs?level=debug works regardless of console EnvFilter.
    use meow_api::log_stream::LogBroadcastLayer;
    use tokio::sync::broadcast;
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::prelude::*;

    // mihomo uses "warning"/"silent" whereas EnvFilter expects "warn"/"off".
    let normalize_level = |level: &str| -> String {
        match level.to_ascii_lowercase().as_str() {
            "warning" => "warn".to_string(),
            "silent" => "off".to_string(),
            other => other.to_string(),
        }
    };

    let env_filter = || {
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
    };

    match target {
        LogTarget::Console => {
            let (tx, _) = broadcast::channel(128);
            let log_layer = LogBroadcastLayer { tx: tx.clone() }.with_filter(LevelFilter::TRACE);
            let filter = env_filter();
            let log_level = log_max_level(&filter);
            let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(filter);
            let subscriber = tracing_subscriber::registry()
                .with(tracing_subscriber::fmt::layer().with_filter(filter_layer))
                .with(log_layer);
            install_subscriber_and_log_bridge(subscriber)?;
            log::set_max_level(log_level);
            meow_api::log_stream::install_log_reloader(move |level| {
                let filter = tracing_subscriber::EnvFilter::new(normalize_level(level));
                let log_level = log_max_level(&filter);
                reload_handle.reload(filter).map_err(|e| e.to_string())?;
                log::set_max_level(log_level);
                Ok(())
            });
            Ok(Logging {
                tx,
                #[cfg(target_os = "windows")]
                _file_guard: None,
            })
        }
        #[cfg(target_os = "windows")]
        LogTarget::WindowsService(log_dir) => {
            std::fs::create_dir_all(log_dir).map_err(|e| {
                anyhow::anyhow!(
                    "failed to create Windows service log directory {}: {e}",
                    log_dir.display()
                )
            })?;
            let appender = tracing_appender::rolling::RollingFileAppender::builder()
                .rotation(tracing_appender::rolling::Rotation::DAILY)
                .filename_prefix("meow")
                .filename_suffix("log")
                .max_log_files(7)
                .build(log_dir)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "failed to initialize Windows service log in {}: {e}",
                        log_dir.display()
                    )
                })?;
            let (writer, guard) = tracing_appender::non_blocking(appender);
            let (tx, _) = broadcast::channel(128);
            let log_layer = LogBroadcastLayer { tx: tx.clone() }.with_filter(LevelFilter::TRACE);
            let filter = env_filter();
            let log_level = log_max_level(&filter);
            let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(filter);
            let subscriber = tracing_subscriber::registry()
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_writer(writer)
                        .with_ansi(false)
                        .with_filter(filter_layer),
                )
                .with(log_layer);
            install_subscriber_and_log_bridge(subscriber)?;
            log::set_max_level(log_level);
            meow_api::log_stream::install_log_reloader(move |level| {
                let filter = tracing_subscriber::EnvFilter::new(normalize_level(level));
                let log_level = log_max_level(&filter);
                reload_handle.reload(filter).map_err(|e| e.to_string())?;
                log::set_max_level(log_level);
                Ok(())
            });
            Ok(Logging {
                tx,
                _file_guard: Some(guard),
            })
        }
    }
}

/// Floors `log` facade at DEBUG (unless TRACE is requested) so per-packet quiche logs don't cross into tracing only to be dropped.
fn log_max_level(filter: &tracing_subscriber::EnvFilter) -> log::LevelFilter {
    use tracing_subscriber::filter::LevelFilter;
    if filter
        .max_level_hint()
        .is_none_or(|level| level == LevelFilter::TRACE)
    {
        log::LevelFilter::Trace
    } else {
        log::LevelFilter::Debug
    }
}

fn run_application(
    args: Args,
    log_target: &LogTarget,
    shutdown: ShutdownSignal,
    on_ready: Option<ReadyCallback>,
) -> Result<()> {
    let logging = init_logging(log_target)?;
    let log_tx = logging.tx.clone();
    let result = run_application_inner(args, log_tx, shutdown, on_ready);

    // Drop logging after recording errors so the non-blocking Windows file guard flushes before SCM Stopped.
    if let Err(error) = &result {
        error!(error = %format_args!("{error:#}"), "meow-rs stopped with an error");
        meow_common::logbook::engine_stopped(meow_common::logbook::Stop::Failed(&format!(
            "{error:#}"
        )));
        meow_common::traffic_ledger::uninstall();
    }
    drop(logging);
    result
}

#[cfg(unix)]
const NOFILE_REMEDY: &str =
    "raise via ulimit -n / launchd SoftResourceLimits / systemd LimitNOFILE";

#[cfg(unix)]
fn raise_nofile_limit() {
    // 64K covers ~32K proxied conns without excessive fd-leak runway.
    #[inline(never)]
    fn warn_nofile(args: std::fmt::Arguments<'_>) {
        warn!("{args}; {NOFILE_REMEDY}");
    }
    const TARGET: libc::rlim_t = 65_536;
    const COMFORTABLE: libc::rlim_t = 4096;
    unsafe {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            warn_nofile(format_args!(
                "getrlimit(RLIMIT_NOFILE) failed ({}) — conn-heavy traffic may hit the inherited cap",
                std::io::Error::last_os_error()
            ));
            return;
        }
        let target = lim.rlim_max.min(TARGET);
        if lim.rlim_cur >= target {
            if lim.rlim_cur < COMFORTABLE {
                warn_nofile(format_args!(
                    "RLIMIT_NOFILE capped at {} by the hard limit — conn-heavy traffic may hit the cap",
                    lim.rlim_cur
                ));
            } else {
                tracing::debug!(
                    soft = lim.rlim_cur,
                    "RLIMIT_NOFILE soft limit already sufficient"
                );
            }
            return;
        }
        let previous = lim.rlim_cur;
        lim.rlim_cur = target;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
            warn_nofile(format_args!(
                "setrlimit(RLIMIT_NOFILE, {target}) failed ({}) — conn-heavy traffic may hit the low cap",
                std::io::Error::last_os_error()
            ));
            return;
        }
        // Re-read after setrlimit because macOS XNU can silently clamp to kern.maxfilesperproc.
        let mut after = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut after) != 0 {
            tracing::debug!(
                "getrlimit(RLIMIT_NOFILE) re-check failed ({})",
                std::io::Error::last_os_error()
            );
        } else if after.rlim_cur < COMFORTABLE {
            warn_nofile(format_args!(
                "RLIMIT_NOFILE only reached {} (wanted {target}, hard {}) — conn-heavy traffic may hit the low cap",
                after.rlim_cur, lim.rlim_max
            ));
        } else if after.rlim_cur < target {
            info!(
                "RLIMIT_NOFILE clamped to {} by the OS ceiling (wanted {target}) — still comfortably above the default 256",
                after.rlim_cur
            );
        } else {
            info!(
                "raised RLIMIT_NOFILE soft limit {previous} → {}",
                after.rlim_cur
            );
        }
    }
}

fn run_application_inner(
    args: Args,
    log_tx: tokio::sync::broadcast::Sender<meow_api::log_stream::LogMessage>,
    shutdown: ShutdownSignal,
    on_ready: Option<ReadyCallback>,
) -> Result<()> {
    info!("meow-rs starting...");

    let file_secret = args
        .secret_file
        .as_deref()
        .map(read_api_secret)
        .transpose()?;

    // Raise before listeners start; macOS/launchd's 256 default EMFILEs at ~120 proxied conns.
    #[cfg(unix)]
    raise_nofile_limit();

    let config_path = args.config_path();

    if args.test {
        // Offline mode avoids blocking `meow -t` on unreachable subscription fetches.
        meow_config::set_offline_validate(true);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let config = if let Some(ref cs) = args.config_string {
                let raw = parse_config_string(cs)?;
                meow_config::build_config(raw, None)
                    .await
                    .map_err(|e| anyhow::anyhow!("--config-string: {e}"))?
            } else {
                load_config(&config_path).await?
            };
            ensure_inbounds_supported(&config)?;
            #[cfg(any(
                feature = "listener-shadowsocks",
                feature = "listener-anytls",
                feature = "listener-vless"
            ))]
            ensure_listener_construction_valid(&config)?;
            if args.config_string.is_some() {
                info!("Configuration test passed (--config-string)");
            } else {
                info!("Configuration test passed");
            }
            Ok::<(), anyhow::Error>(())
        })?;
        return Ok(());
    }

    let cli_ext_ctl = parse_cli_ext_ctl(args.ext_ctl.as_deref())?;

    let reclaimer = build_memory_reclaimer();
    let mut runtime_builder = tokio::runtime::Builder::new_multi_thread();
    runtime_builder.enable_all();
    if let Some(ref reclaimer) = reclaimer {
        runtime_builder.on_thread_park(reclaimer.park_hook());
    }
    let runtime = runtime_builder.build()?;

    let mutation_guard = runtime.block_on(async move {
        let early_binding: EarlyOutboundBinding;
        // Parse before build so global-route outbound binding covers startup ECH/provider/geodata dials.
        let (raw, startup_disk_sha256) = if let Some(ref cs) = args.config_string {
            (parse_config_string(cs)?, None)
        } else {
            let (raw, sha256) = meow_config::load_raw_config_with_hash(&config_path).await?;
            (raw, Some(sha256))
        };

        // Apply config log-level before build_config unless RUST_LOG overrides; validate so invalid strings don't become EnvFilter directives.
        if std::env::var_os("RUST_LOG").is_none() {
            let level = raw.log_level.as_deref().unwrap_or("info");
            if meow_api::log_stream::is_valid_log_level(level) {
                if let Err(e) = meow_api::log_stream::reload_log_level(level) {
                    warn!("failed to apply log-level '{level}': {e}");
                }
            } else {
                warn!(
                    "unknown log-level '{level}' — keeping current filter \
                     (expected one of: debug, info, warning, warn, error, silent)"
                );
            }
        }

        // Open persistence before build_config to capture startup provider events; gate on controller presence when omitted.
        let controller_servable = raw_controller_servable(
            &raw,
            cli_ext_ctl.is_some(),
            args.ext_ctl_tls.as_deref(),
            args.ext_ctl_unix.as_deref(),
            args.ext_ctl_pipe.as_deref(),
        );
        meow_common::logbook::apply(effective_cli_persistence(
            raw.logbook.as_ref().and_then(|l| l.enable),
            controller_servable,
        ));
        meow_common::traffic_ledger::apply(
            effective_cli_persistence(
                raw.traffic_ledger.as_ref().and_then(|l| l.enable),
                controller_servable,
            ),
            meow_config::raw::RawTrafficLedger::options(raw.traffic_ledger.as_ref()),
        );

        // Install dial/HTTP globals before build_config so initial provider and geodata fetches honor them.
        meow_common::set_routing_mark(raw.routing_mark);
        // Keep routing mark pinned across build, reload, and shutdown for external firewall exemptions.
        #[cfg(target_os = "linux")]
        let _routing_mark_pin = args.pin_routing_mark.then(meow_common::pin_routing_mark);
        meow_common::set_global_interface_name(raw.interface_name.as_deref());
        meow_common::set_global_ua(meow_config::validate_global_ua(raw.global_ua.as_deref())?);
        meow_common::dial::set_tcp_concurrent(meow_config::effective_tcp_concurrent(
            raw.tcp_concurrent,
        ));
        meow_common::set_outbound_tcp_keepalive(meow_config::resolve_outbound_tcp_keepalive(&raw)?);

        let mut config = if args.config_string.is_some() {
            early_binding = preinstall_global_route_binding(&raw);
            let config = meow_config::build_config(raw, None)
                .await
                .map_err(|e| anyhow::anyhow!("--config-string: {e}"))?;
            info!("Config loaded from --config-string");
            config
        } else {
            early_binding = preinstall_global_route_binding(&raw);
            let cache_dir = meow_config::resource_cache_dir_for_config_path(&config_path);
            let config = meow_config::build_config(raw, Some(cache_dir.as_path())).await?;
            info!("Config loaded from {}", config_path);
            config
        };

        meow_proxy::health::set_unified_delay(config.raw.unified_delay.unwrap_or(false));

        if let Some(secret) = file_secret {
            config.api.secret = Some(secret);
            info!("API secret overridden by --secret-file");
        } else if let Some(secret) = args.secret {
            config.api.secret = Some(secret);
            info!("API secret overridden by --secret");
        }
        if let Some(addr) = cli_ext_ctl {
            config.api.external_controller = Some(addr);
            info!("External controller overridden by --ext-ctl: {addr}");
        }
        apply_ext_controller_overrides(
            args.ext_ctl_tls.as_deref(),
            args.ext_ctl_unix.as_deref(),
            args.ext_ctl_pipe.as_deref(),
            &mut config.api,
        );
        debug_assert_eq!(controller_servable, api_endpoint_servable(&config.api));
        if let Some(ref ui) = args.ext_ui {
            let path = std::path::Path::new(ui);
            config.api.external_ui = Some(match &args.directory {
                Some(dir) if !path.is_absolute() => std::path::Path::new(dir).join(path),
                _ => path.to_path_buf(),
            });
            info!("External UI overridden by --ext-ui");
        }

        ensure_inbounds_supported(&config)?;
        meow_api::set_listener_gate(listener_feature_gate);
        #[cfg(any(
            feature = "listener-shadowsocks",
            feature = "listener-anytls",
            feature = "listener-vless"
        ))]
        meow_api::set_listener_validator(ensure_listener_construction_valid_named);

        let disk_baseline = Arc::new(match startup_disk_sha256 {
            Some(sha256) => {
                meow_config::DiskConfigBaseline::from_loaded(config.raw.clone(), sha256)
            }
            None => meow_config::DiskConfigBaseline::new(),
        });

        #[cfg(unix)]
        let mihomo_unix = args.mihomo_compat && args.ext_ctl_unix.is_some();
        run(
            config,
            // Omit config_path for --config-string so mutations never invent a backing file.
            args.config_string.is_none().then_some(config_path),
            disk_baseline,
            log_tx,
            shutdown,
            on_ready,
            early_binding,
            reclaimer,
            #[cfg(unix)]
            mihomo_unix,
        )
        .await
    })?;
    // Keep the config-mutation lane held while the Tokio runtime tears down:
    // a reload/save request queued during the DNS drain must be cancelled with
    // the runtime, not resume after the final fake-IP persist.
    drop(runtime);
    drop(mutation_guard);
    Ok(())
}

fn read_api_secret(path: &Path) -> Result<String> {
    let mut secret = std::fs::read_to_string(path)
        .with_context(|| format!("--secret-file: could not read {}", path.display()))?;
    let line = secret
        .strip_suffix("\r\n")
        .or_else(|| secret.strip_suffix('\n'))
        .unwrap_or(&secret);
    if line.is_empty() || line.ends_with(' ') || !line.bytes().all(|b| matches!(b, b' '..=b'~')) {
        anyhow::bail!(
            "--secret-file: expected a nonempty line of printable ASCII without trailing spaces"
        );
    }
    secret.truncate(line.len());
    Ok(secret)
}

/// Empty overrides are ignored (upstream compat) so `--ext-ctl-tls ''` doesn't erase YAML config.
fn apply_ext_controller_overrides(
    ext_ctl_tls: Option<&str>,
    ext_ctl_unix: Option<&str>,
    ext_ctl_pipe: Option<&str>,
    api: &mut meow_config::ApiConfig,
) {
    if let Some(ctl) = ext_ctl_tls.filter(|s| !s.is_empty()) {
        api.external_controller_tls = Some(ctl.to_owned());
        info!("External controller TLS overridden by --ext-ctl-tls: {ctl}");
    }
    if let Some(ctl) = ext_ctl_unix.filter(|s| !s.is_empty()) {
        api.external_controller_unix = Some(ctl.to_owned());
        info!("External controller unix socket overridden by --ext-ctl-unix: {ctl}");
    }
    if let Some(ctl) = ext_ctl_pipe.filter(|s| !s.is_empty()) {
        api.external_controller_pipe = Some(ctl.to_owned());
        info!("External controller pipe overridden by --ext-ctl-pipe: {ctl}");
    }
}

fn parse_cli_ext_ctl(ext_ctl: Option<&str>) -> Result<Option<SocketAddr>> {
    ext_ctl
        .map(|ctl| {
            ctl.parse()
                .map_err(|e| anyhow::anyhow!("--ext-ctl: invalid address '{ctl}': {e}"))
        })
        .transpose()
}

fn raw_controller_servable(
    raw: &meow_config::raw::RawConfig,
    cli_ext_ctl: bool,
    ext_ctl_tls: Option<&str>,
    ext_ctl_unix: Option<&str>,
    ext_ctl_pipe: Option<&str>,
) -> bool {
    let present = |cli: Option<&str>, yaml: Option<&str>| {
        cli.is_some_and(|s| !s.is_empty()) || yaml.is_some_and(|s| !s.is_empty())
    };
    cli_ext_ctl
        || raw
            .external_controller
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        || (cfg!(feature = "api-tls")
            && present(ext_ctl_tls, raw.external_controller_tls.as_deref()))
        || (cfg!(unix) && present(ext_ctl_unix, raw.external_controller_unix.as_deref()))
        || (cfg!(windows) && present(ext_ctl_pipe, raw.external_controller_pipe.as_deref()))
}

fn effective_cli_persistence(explicit: Option<bool>, controller_servable: bool) -> bool {
    explicit.unwrap_or(controller_servable)
}

/// True when at least one configured controller endpoint is compiled and supported on this target.
fn api_endpoint_servable(api: &meow_config::ApiConfig) -> bool {
    api.external_controller.is_some()
        || (cfg!(feature = "api-tls") && api.external_controller_tls.is_some())
        || (cfg!(unix) && api.external_controller_unix.is_some())
        || (cfg!(windows) && api.external_controller_pipe.is_some())
}

fn external_ui_needs_download(dir: &std::path::Path) -> bool {
    if !dir.exists() {
        return true;
    }
    if !dir.is_dir() {
        return false;
    }
    std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none())
}

#[cfg(feature = "listener-tun")]
type EarlyOutboundBinding = Option<meow_listener::OutboundBinding>;
#[cfg(not(feature = "listener-tun"))]
type EarlyOutboundBinding = Option<std::convert::Infallible>;

#[cfg(feature = "listener-tun")]
fn preinstall_global_route_binding(raw: &meow_config::raw::RawConfig) -> EarlyOutboundBinding {
    meow_api::preinstall_global_route_binding(raw, meow_api::PreinstallScope::Startup)
        .into_binding()
}

#[cfg(not(feature = "listener-tun"))]
fn preinstall_global_route_binding(_raw: &meow_config::raw::RawConfig) -> EarlyOutboundBinding {
    None
}

/// Maps a ListenerSpec to its required cargo feature (`mixed`/`http`/`socks5` share `listener-mixed`).
fn listener_feature_gate(spec: &meow_config::ListenerSpec) -> Option<&'static str> {
    use meow_config::ListenerSpec as S;
    // Exhaustive match (no `_`) so new ListenerSpec variants fail to compile until gated.
    match spec {
        S::Mixed | S::Http | S::Socks5 => {
            (!cfg!(feature = "listener-mixed")).then_some("listener-mixed")
        }
        S::TProxy { .. } => (!cfg!(feature = "listener-tproxy")).then_some("listener-tproxy"),
        S::Shadowsocks(_) => {
            (!cfg!(feature = "listener-shadowsocks")).then_some("listener-shadowsocks")
        }
        S::WireGuard(_) => (!cfg!(feature = "listener-wireguard")).then_some("listener-wireguard"),
        S::Tun(_) => (!cfg!(feature = "listener-tun")).then_some("listener-tun"),
        S::Anytls(_) => (!cfg!(feature = "listener-anytls")).then_some("listener-anytls"),
        S::Vless(_) => (!cfg!(feature = "listener-vless")).then_some("listener-vless"),
        S::Tailscale(_) => (!cfg!(feature = "listener-tailscale")).then_some("listener-tailscale"),
    }
}

fn ensure_inbounds_supported(config: &meow_config::Config) -> anyhow::Result<()> {
    meow_api::ensure_listeners_supported(&config.listeners.named, listener_feature_gate)?;
    if let Some(feature) = tun_feature_gate(config.tun.enable) {
        anyhow::bail!(
            "tun.enable is set but this build lacks the '{feature}' feature — \
             rebuild with it or set tun.enable: false"
        );
    }
    #[cfg(all(feature = "tailscale", not(feature = "listener-tailscale")))]
    if config
        .tailscale_nodes
        .iter_nodes()
        .any(|n| n.inline_inbound_config().is_some())
    {
        anyhow::bail!(
            "tailscale proxy sets `inbound: true` but this build lacks the \
             'listener-tailscale' feature — rebuild with it or set `inbound: false`"
        );
    }
    Ok(())
}

#[cfg(feature = "listener-anytls")]
fn anytls_listener_spec(
    cfg: &meow_config::AnytlsListenerConfig,
) -> meow_listener::AnytlsListenerSpec {
    meow_listener::AnytlsListenerSpec {
        users: cfg
            .users
            .iter()
            .map(|u| (u.name.clone(), u.password_sha256))
            .collect(),
        certificate: cfg.certificate.clone(),
        private_key: cfg.private_key.clone(),
        allow_insecure: cfg.allow_insecure,
        padding_scheme: cfg.padding_scheme.clone(),
    }
}

#[cfg(feature = "listener-vless")]
fn vless_security_spec(security: &meow_config::VlessSecurity) -> meow_listener::VlessSecuritySpec {
    match security {
        meow_config::VlessSecurity::StandardTls {
            certificate,
            private_key,
            alpn,
        } => meow_listener::VlessSecuritySpec::StandardTls {
            certificate: certificate.clone(),
            private_key: private_key.clone(),
            alpn: alpn.clone(),
        },
        meow_config::VlessSecurity::Reality(reality) => {
            meow_listener::VlessSecuritySpec::Reality(meow_listener::VlessRealitySpec {
                dest_host: reality.dest_host.clone(),
                dest_port: reality.dest_port,
                private_key: reality.private_key,
                short_ids: reality.short_ids.clone(),
                server_names: reality.server_names.clone(),
                max_time_difference_us: reality.max_time_difference_us,
                limit_fallback_upload: meow_listener::VlessFallbackLimit {
                    after_bytes: reality.limit_fallback_upload.after_bytes,
                    bytes_per_sec: reality.limit_fallback_upload.bytes_per_sec,
                    burst_bytes_per_sec: reality.limit_fallback_upload.burst_bytes_per_sec,
                },
                limit_fallback_download: meow_listener::VlessFallbackLimit {
                    after_bytes: reality.limit_fallback_download.after_bytes,
                    bytes_per_sec: reality.limit_fallback_download.bytes_per_sec,
                    burst_bytes_per_sec: reality.limit_fallback_download.burst_bytes_per_sec,
                },
                mimic: reality.mimic,
                require_x25519_mlkem768: reality.require_x25519_mlkem768,
            })
        }
    }
}

#[cfg(any(
    feature = "listener-shadowsocks",
    feature = "listener-anytls",
    feature = "listener-vless"
))]
fn ensure_listener_construction_valid_named(
    named: &[meow_config::NamedListener],
) -> anyhow::Result<()> {
    use meow_config::ListenerSpec as S;
    for nl in named {
        match &nl.spec {
            S::Shadowsocks(cfg) => {
                #[cfg(feature = "listener-shadowsocks")]
                meow_listener::validate_listener_material(&cfg.cipher, &cfg.password).map_err(
                    |e| anyhow::anyhow!("listener '{}': invalid shadowsocks config: {e}", nl.name),
                )?;
                #[cfg(not(feature = "listener-shadowsocks"))]
                let _ = cfg;
            }
            S::Anytls(cfg) => {
                #[cfg(feature = "listener-anytls")]
                meow_listener::validate_listener_spec(&anytls_listener_spec(cfg)).map_err(|e| {
                    anyhow::anyhow!("listener '{}': invalid anytls config: {e}", nl.name)
                })?;
                #[cfg(not(feature = "listener-anytls"))]
                let _ = cfg;
            }
            S::Vless(cfg) => {
                #[cfg(feature = "listener-vless")]
                meow_listener::validate_vless_security_spec(vless_security_spec(&cfg.security))
                    .map_err(|e| {
                        anyhow::anyhow!("listener '{}': invalid vless security: {e}", nl.name)
                    })?;
                #[cfg(not(feature = "listener-vless"))]
                let _ = cfg;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(any(
    feature = "listener-shadowsocks",
    feature = "listener-anytls",
    feature = "listener-vless"
))]
fn ensure_listener_construction_valid(config: &meow_config::Config) -> anyhow::Result<()> {
    ensure_listener_construction_valid_named(&config.listeners.named)
}

fn parse_config_string(cs: &str) -> anyhow::Result<meow_config::raw::RawConfig> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(cs)
        .map_err(|e| anyhow::anyhow!("--config-string: invalid base64: {e}"))?;
    let yaml = String::from_utf8(bytes)
        .map_err(|e| anyhow::anyhow!("--config-string: invalid UTF-8: {e}"))?;
    let yaml = yaml.strip_prefix('\u{feff}').unwrap_or(&yaml);
    meow_config::parse_raw_yaml(yaml).map_err(|e| anyhow::anyhow!("--config-string: {e}"))
}

fn tun_feature_gate(enable: bool) -> Option<&'static str> {
    (enable && !cfg!(feature = "listener-tun")).then_some("listener-tun")
}

mod subcommands;
#[cfg(test)]
use subcommands::convert_ruleset;
use subcommands::handle_subcommand;

/// Compose SocketAddr via IpAddr::parse rather than string formatting so IPv6 literals like `::` don't break.
fn bind_socket_addr(listen: &str, port: u16) -> Result<SocketAddr> {
    let ip: IpAddr = listen
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address '{listen}': {e}"))?;
    Ok(SocketAddr::new(ip, port))
}

/// Binds all listener addresses and applies routing-mark atomically (drops all on any failure).
#[cfg(any(feature = "listener-anytls", feature = "listener-vless"))]
async fn bind_multi_tcp_sockets(
    name: &str,
    addrs: &[meow_config::ListenerBind],
    routing_mark: Option<u32>,
) -> Result<Vec<tokio::net::TcpListener>> {
    let mut sockets = Vec::with_capacity(addrs.len());
    for a in addrs {
        let addr = bind_socket_addr(&a.listen, a.port).map_err(|e| {
            listener_failed(name, &format!("invalid listen address '{}': {e}", a.listen));
            anyhow::anyhow!(
                "listener '{name}': invalid listen address '{}': {e}",
                a.listen
            )
        })?;
        match tokio::net::TcpListener::bind(addr).await {
            Ok(s) => sockets.push(s),
            Err(e) => {
                listener_failed(name, &format!("bind {addr} failed: {e}"));
                return Err(anyhow::anyhow!(
                    "listener '{name}': bind {addr} failed: {e}"
                ));
            }
        }
    }
    for s in &sockets {
        if !apply_listener_mark(name, s, routing_mark) {
            return Err(anyhow::anyhow!(
                "listener '{name}': routing-mark setup failed"
            ));
        }
    }
    Ok(sockets)
}

#[allow(clippy::too_many_arguments, reason = "startup wiring handoff")]
async fn run(
    config: meow_config::Config,
    config_path: Option<String>,
    disk_baseline: Arc<meow_config::DiskConfigBaseline>,
    log_tx: tokio::sync::broadcast::Sender<meow_api::log_stream::LogMessage>,
    shutdown: ShutdownSignal,
    on_ready: Option<ReadyCallback>,
    early_binding: EarlyOutboundBinding,
    reclaimer: Option<meow_app::memory_reclaim::MemoryReclaimer>,
    #[cfg(unix)] mihomo_unix: bool,
) -> Result<Option<tokio::sync::MutexGuard<'static, ()>>> {
    let raw_config = Arc::new(RwLock::new(config.raw.clone()));
    // Startup is the first live generation: claim persistent fake-IP paths
    // (candidate builds stay unclaimed until install/publish).
    config.dns.resolver.activate_fake_ip_persistence();

    let proxy_providers: Arc<DashMap<String, Arc<ProxyProvider>>> = {
        let map = DashMap::new();
        for (name, provider) in config.proxy_providers {
            map.insert(name, provider);
        }
        Arc::new(map)
    };

    let rule_providers = Arc::new(RwLock::new(config.rule_providers));

    // Install host-resolver hook for proxy server lookups; mandatory on Android/iOS even with dns.enable=false so lookups use protected sockets instead of libc getaddrinfo.
    const VPN_PLATFORM: bool = cfg!(any(target_os = "android", target_os = "ios"));
    if config.dns.enabled || VPN_PLATFORM {
        meow_common::set_host_resolver(Arc::new(
            meow_dns::ResolverHostHook::new_with_proxy_resolver(
                Arc::clone(&config.dns.resolver),
                config.dns.proxy_resolver.clone(),
            ),
        ));
    } else {
        meow_common::clear_host_resolver();
    }

    let tunnel = Tunnel::new_with_policy(
        Arc::clone(&config.dns.resolver_slot),
        config.direct_policy.clone(),
    );
    tunnel.set_selection_backing(Arc::clone(&config.selection));
    tunnel.set_tailscale_registry(Arc::clone(meow_common::global_tailscale_registry()));
    // Holds Weak<Tunnel> to avoid shutdown drop cycles; started after TUN settles.
    let ntp_supervisor = Arc::new(ntp::NtpSupervisor::new(&tunnel));
    meow_tunnel::nftset::install(
        &tunnel,
        config
            .raw
            .dns
            .as_ref()
            .and_then(|d| d.nftset.as_ref())
            .and_then(|n| n.parse().ok().flatten()),
    );
    if !api_endpoint_servable(&config.api) {
        tunnel.statistics().set_headless();
    }
    tunnel.set_dialer_registry(config.provider_dialer_registry.clone());
    tunnel.set_dns_outbound_cell(Arc::clone(&config.provider_dns_cell));
    tunnel.set_mode(config.general.mode);
    tunnel.set_connection_notes(config.general.connection_notes);
    tunnel.set_tcp_idle_timeout(config.general.tcp_idle_timeout);
    tunnel.set_process_lookup_mode(config.general.find_process_mode);
    tunnel.update_routing_with_https(
        config.proxies,
        config.rules,
        config.sub_rules,
        config.dialer_registry,
        config.https,
    );
    tunnel.spawn_background_tasks();
    let _reclaim_guard = reclaimer.as_ref().map(|r| {
        r.spawn_scavenger(
            Arc::downgrade(tunnel.statistics()),
            meow_app::memory_reclaim::ScavengerPolicy::default(),
        )
    });

    if let Some(cell) = &config.dns.respect_rules_cell {
        meow_tunnel::rules_dialer::publish(
            cell,
            &tunnel,
            config.dns.respect_rules_bootstrap.clone(),
        );
    }

    tunnel.reconcile_health_checks(&meow_config::extract_health_check_specs_with_default(
        config.raw.proxy_groups.as_deref().unwrap_or(&[]),
        config.general.health_check_lazy,
    ));

    let dns_server_handle = Arc::new(parking_lot::RwLock::new(None));
    if let Some(listen_addr) = config.dns.listen_addr {
        let dns_server = DnsServer::new(Arc::clone(&config.dns.resolver), listen_addr);
        let slot = dns_server.resolver_slot();
        let bound = dns_server
            .bind()
            .await
            .map_err(|e| anyhow::anyhow!("dns.listen {listen_addr}: {e}"))?;
        let shutdown = bound.shutdown_handle();
        let socket = bound.socket_weak();
        let task = tokio::spawn(async move {
            if let Err(e) = bound.run().await {
                error!("DNS server error: {}", e);
            }
        });
        *dns_server_handle.write() = Some(meow_api::routes::DnsServerHandle {
            listen: listen_addr,
            task,
            resolver_slot: slot,
            socket: Some(socket),
            shutdown: Some(shutdown),
        });
    }

    let rule_provider_refresh =
        Arc::new(meow_config::rule_provider_refresh::RefreshSupervisor::default());
    rule_provider_refresh.reconcile(&rule_providers);
    // Record once here rather than during build_config, which runs multiple times.
    config.dropped_providers.record();

    let proxy_provider_refresh =
        Arc::new(meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default());
    proxy_provider_refresh.reconcile(&proxy_providers, config.raw.proxy_providers.as_ref());

    // Detached so slow/failing proxied provider fetches never block listener/API startup.
    meow_config::proxy_provider::spawn_deferred_initial_fetches(&proxy_providers);

    {
        let raw_config = Arc::clone(&raw_config);
        let tunnel = tunnel.clone();
        let config_path = config_path.clone();
        let disk_baseline = Arc::clone(&disk_baseline);
        let dns_server = Arc::clone(&dns_server_handle);
        let rule_providers = Arc::clone(&rule_providers);
        let proxy_providers = Arc::clone(&proxy_providers);
        let rule_provider_refresh = Arc::clone(&rule_provider_refresh);
        let proxy_provider_refresh = Arc::clone(&proxy_provider_refresh);
        let provider_dialer_registry = config.provider_dialer_registry.clone();
        let running_listeners = config.listeners.named.clone();
        tokio::spawn(async move {
            meow_app::subscription_refresh::run_loop(
                raw_config,
                tunnel,
                config_path,
                disk_baseline,
                dns_server,
                rule_providers,
                proxy_providers,
                provider_dialer_registry,
                rule_provider_refresh,
                proxy_provider_refresh,
                running_listeners,
            )
            .await;
        });
    }

    let geodata_cache_dir = config_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(meow_config::resource_cache_dir_for_config_path);

    #[cfg(feature = "surge-module-core")]
    tokio::spawn(meow_app::module_refresh::run_loop(
        Arc::clone(&raw_config),
        tunnel.clone(),
        geodata_cache_dir.clone(),
        Arc::clone(&proxy_providers),
        Arc::clone(&rule_providers),
    ));

    if config.geo_needs.geosite && !meow_config::geosite_db_present(&config.geodata) {
        let geodata = config.geodata.clone();
        let tunnel = tunnel.clone();
        let raw_config = Arc::clone(&raw_config);
        let rule_providers = Arc::clone(&rule_providers);
        let proxy_providers = Arc::clone(&proxy_providers);
        let dns_server = Arc::clone(&dns_server_handle);
        let cache_dir = geodata_cache_dir.clone();
        let running_listeners = config.listeners.named.clone();
        tokio::spawn(async move {
            meow_app::geodata_fetch::missing_geosite_retry_loop(
                geodata,
                tunnel,
                raw_config,
                rule_providers,
                proxy_providers,
                running_listeners,
                dns_server,
                cache_dir,
            )
            .await;
        });
    }

    if config.geodata.auto_update {
        let geodata = config.geodata.clone();
        let geo_needs = config.geo_needs;
        let tunnel = tunnel.clone();
        let raw_config = Arc::clone(&raw_config);
        let rule_providers = Arc::clone(&rule_providers);
        let proxy_providers = Arc::clone(&proxy_providers);
        let dns_server = Arc::clone(&dns_server_handle);
        let cache_dir = geodata_cache_dir;
        let running_listeners = config.listeners.named.clone();
        tokio::spawn(async move {
            meow_app::geodata_fetch::auto_update_loop(
                geodata,
                geo_needs,
                tunnel,
                raw_config,
                rule_providers,
                proxy_providers,
                running_listeners,
                dns_server,
                cache_dir,
            )
            .await;
        });
    }

    let sniffer_runtime = Arc::new(SnifferRuntime::new(config.sniffer));
    let auth = config.auth;
    let _ = (&sniffer_runtime, &auth);
    #[cfg(feature = "listener-tun")]
    let mut early_binding = early_binding;

    // Bind eagerly so port: 0 resolves before GET /listeners snapshots named_listeners.
    use meow_config::ListenerSpec;

    #[cfg(not(all(
        feature = "listener-tun",
        feature = "listener-mixed",
        feature = "listener-tproxy",
        feature = "listener-shadowsocks",
        feature = "listener-wireguard"
    )))]
    #[inline(never)]
    fn warn_listener_feature(name: &str, kind: &str, feature: &str) {
        tracing::warn!("listener '{name}': {kind} requires feature '{feature}'");
    }

    #[cfg(not(all(feature = "listener-anytls", feature = "listener-vless")))]
    #[inline(never)]
    fn fail_listener_feature(name: &str, kind: &str, feature: &str) -> anyhow::Error {
        let msg = format!("{kind} requires feature '{feature}'");
        listener_failed(name, &msg);
        anyhow::anyhow!("listener '{name}': {msg}")
    }

    let mut named_listeners = Vec::with_capacity(config.listeners.named.len());
    for nl in config.listeners.named.clone() {
        #[allow(unused_mut)]
        let mut nl = nl;
        // Named TUN owns no socket; startup failure is fatal (no PUT rollback exists).
        if let ListenerSpec::Tun(cfg) = &nl.spec {
            #[cfg(feature = "listener-tun")]
            {
                if let Err(msg) = spawn_named_tun(
                    &tunnel,
                    cfg,
                    &nl.name,
                    nl.route_override.clone(),
                    Arc::clone(&sniffer_runtime),
                    early_binding.take(),
                )
                .await
                {
                    listener_failed(&nl.name, &format!("TUN failed to start: {msg}"));
                    return Err(anyhow::anyhow!(
                        "listener '{}': TUN failed to start: {msg}",
                        nl.name
                    ));
                }
            }
            #[cfg(not(feature = "listener-tun"))]
            {
                let _ = cfg;
                warn_listener_feature(&nl.name, "type tun", "listener-tun");
                continue;
            }
            #[cfg(feature = "listener-tun")]
            {
                named_listeners.push(nl);
                continue;
            }
        }
        let addr = bind_socket_addr(&nl.listen, nl.port)
            .map_err(|e| anyhow::anyhow!("listener '{}': {e}", nl.name))?;
        let _ = addr;
        match &nl.spec {
            ListenerSpec::Mixed | ListenerSpec::Http | ListenerSpec::Socks5 => {
                #[cfg(feature = "listener-mixed")]
                {
                    let socket = match tokio::net::TcpListener::bind(addr).await {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("bind {addr} failed: {e}"));
                            continue;
                        }
                    };
                    if !apply_listener_mark(&nl.name, &socket, nl.routing_mark) {
                        continue;
                    }
                    let bound = socket.local_addr().unwrap_or(addr);
                    nl.port = bound.port();
                    let listener = MixedListener::new(tunnel.clone(), bound, nl.name.clone())
                        .with_sniffer(Arc::clone(&sniffer_runtime))
                        .with_auth(Arc::clone(&auth))
                        .with_lan_acl_slot(Arc::clone(&config.listeners.lan_acl_slot))
                        .with_client_acl(nl.client_acl.clone())
                        .with_max_connections(nl.max_connections)
                        .with_tcp_keepalive(config.listeners.tcp_keepalive)
                        .with_route_override(nl.route_override.clone())
                        // UDP-associate sockets bind per association and don't inherit listen socket mark.
                        .with_routing_mark(nl.routing_mark);
                    tokio::spawn(async move {
                        if let Err(e) = listener.run_on(socket).await {
                            error!("Listener error: {}", e);
                        }
                    });
                }
                #[cfg(not(feature = "listener-mixed"))]
                {
                    warn_listener_feature(&nl.name, "mixed/http/socks", "listener-mixed");
                    continue;
                }
            }
            ListenerSpec::TProxy {
                sni,
                firewall,
                udp,
                udp_timeout,
                transparent,
            } => {
                #[cfg(feature = "listener-tproxy")]
                {
                    let socket = match meow_listener::tproxy::bind_tcp(addr, *transparent) {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("bind {addr} failed: {e}"));
                            continue;
                        }
                    };
                    // Never mark TPROXY listen socket so reply packets still follow policy routing.
                    let bound = socket.local_addr().unwrap_or(addr);
                    nl.port = bound.port();
                    let mut listener = TProxyListener::new(
                        tunnel.clone(),
                        bound,
                        *sni,
                        config.listeners.routing_mark,
                        nl.name.clone(),
                    );
                    if !*sni || sniffer_runtime.is_enabled() {
                        listener = listener.with_sniffer(Arc::clone(&sniffer_runtime));
                    }
                    let listener = listener
                        .with_max_connections(nl.max_connections)
                        .with_firewall(*firewall)
                        .with_udp(*udp, std::time::Duration::from_secs(*udp_timeout))
                        .with_tcp_keepalive(config.listeners.tcp_keepalive)
                        .with_transparent(*transparent)
                        .with_route_override(nl.route_override.clone())
                        .with_client_acl(nl.client_acl.clone());
                    // Eagerly set up firewall rules / UDP TPROXY before spawning.
                    let listener = match listener.prepare(bound).await {
                        Ok(l) => l,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("setup failed: {e}"));
                            continue;
                        }
                    };
                    tokio::spawn(async move {
                        if let Err(e) = listener.run_on(socket).await {
                            error!("TProxy listener error: {}", e);
                        }
                    });
                }
                #[cfg(not(feature = "listener-tproxy"))]
                {
                    let _ = (sni, firewall, udp, udp_timeout, transparent);
                    warn_listener_feature(&nl.name, "TProxy", "listener-tproxy");
                    continue;
                }
            }
            ListenerSpec::Shadowsocks(cfg) => {
                #[cfg(feature = "listener-shadowsocks")]
                {
                    use meow_config::ObfsMode as CfgObfsMode;
                    use meow_listener::SsObfsMode;

                    let socket = match tokio::net::TcpListener::bind(addr).await {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("bind {addr} failed: {e}"));
                            continue;
                        }
                    };
                    if !apply_listener_mark(&nl.name, &socket, nl.routing_mark) {
                        continue;
                    }
                    let bound = socket.local_addr().unwrap_or(addr);
                    nl.port = bound.port();
                    let obfs = cfg.simple_obfs.as_ref().map(|o| match o.mode {
                        CfgObfsMode::Http => SsObfsMode::Http,
                        CfgObfsMode::Tls => SsObfsMode::Tls,
                    });
                    let listener = match ShadowsocksListener::new(
                        tunnel.clone(),
                        bound,
                        nl.name.clone(),
                        &cfg.cipher,
                        &cfg.password,
                        cfg.udp,
                        obfs,
                    ) {
                        Ok(l) => l
                            .with_max_connections(nl.max_connections)
                            .with_tcp_keepalive(config.listeners.tcp_keepalive)
                            .with_route_override(nl.route_override.clone())
                            .with_client_acl(nl.client_acl.clone())
                            // UDP relay socket binds separately and doesn't inherit TCP listen mark.
                            .with_routing_mark(nl.routing_mark),
                        Err(e) => {
                            listener_failed(&nl.name, &format!("invalid shadowsocks config: {e}"));
                            continue;
                        }
                    };
                    let udp_sock = match listener.bind_udp(bound).await {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &e.to_string());
                            continue;
                        }
                    };
                    tokio::spawn(async move {
                        if let Err(e) = listener.run_on_udp(socket, udp_sock).await {
                            error!("Shadowsocks listener error: {}", e);
                        }
                    });
                }
                #[cfg(not(feature = "listener-shadowsocks"))]
                {
                    let _ = cfg;
                    warn_listener_feature(&nl.name, "shadowsocks", "listener-shadowsocks");
                    continue;
                }
            }
            ListenerSpec::WireGuard(cfg) => {
                #[cfg(feature = "listener-wireguard")]
                {
                    let socket = match WireGuardListener::bind(addr) {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("bind {addr} failed: {e}"));
                            continue;
                        }
                    };
                    // Never mark WireGuard responder socket so handshake replies follow policy routing.
                    let bound = socket.local_addr().unwrap_or(addr);
                    nl.port = bound.port();
                    let spec = meow_listener::WgListenerSpec {
                        private_key: cfg.private_key,
                        peers: cfg
                            .peers
                            .iter()
                            .map(|p| meow_listener::WgPeerSpec {
                                public_key: p.public_key,
                                preshared_key: p.preshared_key,
                                allowed_ips: p.allowed_ips.clone(),
                                name: p.name.clone(),
                                reserved: p.reserved,
                            })
                            .collect(),
                        mtu: cfg.mtu,
                        udp: cfg.udp,
                        udp_timeout: cfg.udp_timeout,
                    };
                    let listener = WireGuardListener::new(tunnel.clone(), spec, nl.name.clone())
                        .with_max_connections(nl.max_connections)
                        .with_sniffer(Arc::clone(&sniffer_runtime))
                        .with_route_override(nl.route_override.clone())
                        .with_client_acl(nl.client_acl.clone());
                    match listener.spawn(socket) {
                        Ok(guard) => {
                            tokio::spawn(async move {
                                if let Err(e) = guard.wait().await {
                                    error!("WireGuard listener error: {e}");
                                }
                            });
                        }
                        Err(e) => {
                            listener_failed(&nl.name, &format!("spawn failed: {e}"));
                            continue;
                        }
                    }
                }
                #[cfg(not(feature = "listener-wireguard"))]
                {
                    let _ = cfg;
                    warn_listener_feature(&nl.name, "wireguard", "listener-wireguard");
                    continue;
                }
            }
            ListenerSpec::Anytls(cfg) => {
                #[cfg(feature = "listener-anytls")]
                {
                    let spec = anytls_listener_spec(cfg);
                    let listener = match meow_listener::AnytlsListener::new(
                        tunnel.clone(),
                        nl.name.clone(),
                        spec,
                    ) {
                        Ok(l) => std::sync::Arc::new(
                            l.with_max_connections(nl.max_connections)
                                .with_tcp_keepalive(config.listeners.tcp_keepalive)
                                .with_route_override(nl.route_override.clone())
                                .with_client_acl(nl.client_acl.clone()),
                        ),
                        Err(e) => {
                            listener_failed(&nl.name, &format!("invalid anytls config: {e}"));
                            return Err(anyhow::anyhow!(
                                "listener '{}': invalid anytls config: {e}",
                                nl.name
                            ));
                        }
                    };
                    let sockets =
                        bind_multi_tcp_sockets(&nl.name, &cfg.addresses, nl.routing_mark).await?;
                    let bound_addrs: Vec<(String, u16)> = sockets
                        .iter()
                        .map(|s| {
                            s.local_addr()
                                .map(|b| (b.ip().to_string(), b.port()))
                                .map_err(|e| {
                                    anyhow::anyhow!(
                                        "listener '{}': bound address read failed: {e}",
                                        nl.name
                                    )
                                })
                        })
                        .collect::<Result<_, _>>()?;
                    if let ListenerSpec::Anytls(cfg) = &mut nl.spec {
                        for (a, (ip, port)) in cfg.addresses.iter_mut().zip(&bound_addrs) {
                            a.listen = ip.clone();
                            a.port = *port;
                        }
                    }
                    if let Some((ip, port)) = bound_addrs.first() {
                        nl.listen = ip.clone();
                        nl.port = *port;
                    }
                    for socket in sockets {
                        let listener = std::sync::Arc::clone(&listener);
                        tokio::spawn(async move {
                            if let Err(e) = listener.run_on(socket).await {
                                error!("AnyTLS listener error: {}", e);
                            }
                        });
                    }
                }
                #[cfg(not(feature = "listener-anytls"))]
                {
                    let _ = cfg;
                    return Err(fail_listener_feature(&nl.name, "anytls", "listener-anytls"));
                }
            }
            ListenerSpec::Vless(cfg) => {
                #[cfg(feature = "listener-vless")]
                {
                    let security = vless_security_spec(&cfg.security);
                    let spec = meow_listener::VlessListenerSpec {
                        users: cfg
                            .users
                            .iter()
                            .map(|u| meow_listener::VlessUserSpec {
                                username: u.username.clone(),
                                uuid: u.uuid,
                            })
                            .collect(),
                        security,
                        udp: cfg.udp,
                    };
                    let listener = match meow_listener::VlessListener::new(
                        tunnel.clone(),
                        nl.name.clone(),
                        spec,
                    ) {
                        Ok(l) => std::sync::Arc::new(
                            l.with_max_connections(nl.max_connections)
                                .with_tcp_keepalive(config.listeners.tcp_keepalive)
                                .with_route_override(nl.route_override.clone())
                                .with_client_acl(nl.client_acl.clone()),
                        ),
                        Err(e) => {
                            listener_failed(&nl.name, &format!("invalid vless config: {e}"));
                            return Err(anyhow::anyhow!(
                                "listener '{}': invalid vless config: {e}",
                                nl.name
                            ));
                        }
                    };
                    // Bind eagerly so REALITY self-loop protection knows ephemeral ports before accept starts.
                    let sockets =
                        bind_multi_tcp_sockets(&nl.name, &cfg.addresses, nl.routing_mark).await?;
                    let bound_addrs: Vec<(String, u16)> = sockets
                        .iter()
                        .map(|s| {
                            s.local_addr()
                                .map(|b| {
                                    listener.note_bound_endpoint(s, b);
                                    (b.ip().to_string(), b.port())
                                })
                                .map_err(|e| {
                                    anyhow::anyhow!(
                                        "listener '{}': bound address read failed: {e}",
                                        nl.name
                                    )
                                })
                        })
                        .collect::<Result<_, _>>()?;
                    if let ListenerSpec::Vless(cfg) = &mut nl.spec {
                        for (a, (ip, port)) in cfg.addresses.iter_mut().zip(&bound_addrs) {
                            a.listen = ip.clone();
                            a.port = *port;
                        }
                    }
                    if let Some((ip, port)) = bound_addrs.first() {
                        nl.listen = ip.clone();
                        nl.port = *port;
                    }
                    for socket in sockets {
                        let listener = std::sync::Arc::clone(&listener);
                        tokio::spawn(async move {
                            if let Err(e) = listener.run_on(socket).await {
                                error!("VLESS listener error: {}", e);
                            }
                        });
                    }
                }
                #[cfg(not(feature = "listener-vless"))]
                {
                    let _ = cfg;
                    return Err(fail_listener_feature(&nl.name, "vless", "listener-vless"));
                }
            }
            ListenerSpec::Tun(_) | ListenerSpec::Tailscale(_) => {}
        }
        named_listeners.push(nl);
    }

    meow_api::routes::tailscale::commit_tailscale_generation(
        &tunnel,
        &config.raw,
        config.tailscale_nodes,
    );

    let mut controller_file = None;
    // Declared outside the API block so the Unix socket file stays cleaned up until shutdown.
    #[cfg(unix)]
    let mut _unix_socket_guard: Option<meow_api::endpoint::UnixSocketGuard> = None;
    #[cfg(not(unix))]
    if let Some(ref unix_path) = config.api.external_controller_unix {
        warn!("external-controller-unix '{unix_path}' ignored — Unix sockets are unsupported on this platform");
    }
    #[cfg(not(windows))]
    if let Some(ref pipe_name) = config.api.external_controller_pipe {
        warn!("external-controller-pipe '{pipe_name}' ignored — named pipes are Windows-only");
    }
    #[cfg(not(feature = "api-tls"))]
    if let Some(ref tls_addr) = config.api.external_controller_tls {
        warn!("external-controller-tls '{tls_addr}' ignored — the HTTPS controller is not compiled into this build (feature 'api-tls')");
    }
    if api_endpoint_servable(&config.api) {
        // Auto-download is omitted from minimal builds and disabled on iOS/Android.
        if let (Some(url), Some(dir)) = (&config.api.external_ui_url, &config.api.external_ui) {
            let download_dir = match config.api.external_ui_name.as_deref() {
                Some(name) => dir.join(name),
                None => dir.clone(),
            };
            if external_ui_needs_download(&download_dir) {
                #[cfg(all(
                    feature = "external-ui-download",
                    not(any(target_os = "ios", target_os = "android"))
                ))]
                {
                    match meow_api::external_ui::resolve_download_proxy(&tunnel, url).await {
                        Ok(routed) => {
                            let (proxy, _route) = match routed {
                                Some((p, r)) => (Some(p), Some(r)),
                                None => (None, None),
                            };
                            if let Err(e) =
                                meow_config::external_ui::download_external_ui_with_proxy(
                                    url,
                                    &download_dir,
                                    proxy.as_ref(),
                                )
                                .await
                            {
                                warn!("failed to download external-ui from {url}: {e:#}");
                            }
                        }
                        Err(e) => {
                            warn!("failed to route external-ui download from {url}: {e:#}");
                        }
                    }
                }
                #[cfg(not(all(
                    feature = "external-ui-download",
                    not(any(target_os = "ios", target_os = "android"))
                )))]
                {
                    warn!(
                        "external-ui-url ({url}) is set but auto-download is unavailable in this \
                         build; download and extract the UI into {} manually",
                        download_dir.display()
                    );
                }
            }
        }
        let api_server = std::sync::Arc::new(ApiServer::new(
            tunnel.clone(),
            config.api.external_controller,
            config.api.secret.clone(),
            config.api.cors.clone(),
            config_path.clone(),
            Arc::clone(&raw_config),
            Arc::clone(&disk_baseline),
            log_tx.clone(),
            Arc::clone(&proxy_providers),
            Arc::clone(&rule_providers),
            Arc::clone(&rule_provider_refresh),
            Arc::clone(&proxy_provider_refresh),
            named_listeners.clone(),
            config.api.external_ui.as_deref(),
            config.api.external_ui_name.as_deref(),
            Arc::clone(&dns_server_handle),
            config.provider_dialer_registry.clone(),
            Some({
                let supervisor = Arc::clone(&ntp_supervisor);
                Arc::new(move |cfg| supervisor.reconcile(cfg)) as meow_api::routes::NtpReconcile
            }),
            Arc::clone(&config.listeners.lan_acl_slot),
        ));
        // Plain TCP controller is startup-fatal; TLS/Unix/pipe endpoints are best-effort.
        let mut bound_any = false;
        if let Some(api_addr) = config.api.external_controller {
            let socket = tokio::net::TcpListener::bind(api_addr)
                .await
                .map_err(|e| anyhow::anyhow!("external-controller {api_addr}: {e}"))?;
            controller_file = publish_controller(
                &socket,
                config.api.secret.as_deref(),
                config_path.as_deref(),
            );
            bound_any = true;
            let server = std::sync::Arc::clone(&api_server);
            tokio::spawn(async move {
                if let Err(e) = server.run_on(socket).await {
                    error!("API server error: {}", e);
                }
            });
        }
        #[cfg(feature = "api-tls")]
        if let Some(ref tls_addr) = config.api.external_controller_tls {
            match meow_api::endpoint::bind_tls(
                tls_addr,
                config.api.tls_certificate.as_deref(),
                config.api.tls_private_key.as_deref(),
            )
            .await
            {
                Ok(endpoint) => {
                    bound_any = true;
                    info!("REST API (TLS) listening on https://{}", endpoint.addr());
                    let server = std::sync::Arc::clone(&api_server);
                    tokio::spawn(async move {
                        if let Err(e) = server.serve_tls_on(endpoint).await {
                            error!("API TLS server error: {e}");
                        }
                    });
                }
                Err(e) => {
                    error!("external-controller-tls {tls_addr}: {e:#} — endpoint skipped");
                }
            }
        }
        #[cfg(unix)]
        if let Some(ref unix_path) = config.api.external_controller_unix {
            let bound = if mihomo_unix {
                meow_api::endpoint::bind_mihomo_unix(unix_path).await
            } else {
                meow_api::endpoint::bind_unix(unix_path).await
            };
            match bound {
                Ok((endpoint, guard)) => {
                    bound_any = true;
                    info!("REST API listening on unix://{}", guard.path().display());
                    _unix_socket_guard = Some(guard);
                    let server = std::sync::Arc::clone(&api_server);
                    tokio::spawn(async move {
                        if let Err(e) = server.serve_unix_on(endpoint).await {
                            error!("API unix server error: {e}");
                        }
                    });
                }
                Err(e) => {
                    if mihomo_unix {
                        anyhow::bail!("cannot start the requested mihomo Unix controller: {e:#}");
                    }
                    error!("external-controller-unix {unix_path}: {e:#} — endpoint skipped");
                }
            }
        }

        #[cfg(windows)]
        if let Some(ref pipe_name) = config.api.external_controller_pipe {
            match meow_api::endpoint::bind_pipe(pipe_name) {
                Ok(endpoint) => {
                    bound_any = true;
                    info!("REST API listening on named pipe {pipe_name}");
                    let server = std::sync::Arc::clone(&api_server);
                    tokio::spawn(async move {
                        if let Err(e) = server.serve_on(endpoint).await {
                            error!("API pipe server error: {e}");
                        }
                    });
                }
                Err(e) => {
                    error!("external-controller-pipe '{pipe_name}': {e:#} — endpoint skipped");
                }
            }
        }
        if !bound_any {
            error!("external-controller endpoints are configured but no controller is available");
        }
    }

    if config.tun.enable {
        #[cfg(feature = "listener-tun")]
        {
            let startup_tun = config.tun.clone();
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let mut listener = TunListener::new(
                tunnel.clone(),
                tun_config_to_listener_config(&config.tun),
                "meow-tun".to_string(),
            )
            .with_readiness_signal(ready_tx)
            .with_sniffer(Arc::clone(&sniffer_runtime))
            .with_tcp_dns_hijack(config.tun.dns_hijack);
            if let Some(binding) = early_binding.take() {
                listener = listener.with_outbound_binding(binding);
            }

            let handle = tokio::spawn(async move {
                if let Err(e) = listener.run().await {
                    error!("TUN listener error: {}", e);
                }
            });

            match tokio::time::timeout(meow_api::TUN_STARTUP_TIMEOUT, ready_rx).await {
                Ok(Ok(meow_listener::TunReady::Ready {
                    core_done,
                    udp_flows,
                })) => {
                    publish_tun_if_committed(
                        &tunnel,
                        &raw_config,
                        &startup_tun,
                        meow_tunnel::TunHandle {
                            task: handle,
                            owner: meow_tunnel::TunOwner::TopLevel,
                            core_done: Some(core_done),
                            udp_flows,
                        },
                    )
                    .await;
                }
                Ok(Ok(meow_listener::TunReady::Failed(msg))) => {
                    if msg.contains("wintun.dll") {
                        error!("TUN listener failed to start: {msg}");
                    } else {
                        error!(
                            "TUN listener failed to start: {msg} — \
                             check permissions / admin / CAP_NET_ADMIN"
                        );
                    }
                    meow_api::routes::tun_failed(format!(
                        "TUN failed to start and was turned off: {msg}"
                    ));
                    handle.abort();
                    rollback_tun_enable(&tunnel, &raw_config).await;
                }
                Ok(Err(_)) => {
                    error!("TUN listener readiness signal dropped unexpectedly");
                    meow_api::routes::tun_failed(
                        "TUN failed to start and was turned off: the listener exited".into(),
                    );
                    handle.abort();
                    rollback_tun_enable(&tunnel, &raw_config).await;
                }
                Err(_) => {
                    let timeout = meow_api::TUN_STARTUP_TIMEOUT.as_secs();
                    error!("TUN listener startup timed out after {timeout} s");
                    meow_api::routes::tun_failed(format!(
                        "TUN failed to start and was turned off: timed out after {timeout} s"
                    ));
                    handle.abort();
                    rollback_tun_enable(&tunnel, &raw_config).await;
                }
            }
        }
        #[cfg(not(feature = "listener-tun"))]
        {
            let _ = early_binding;
            warn!("tun.enable is set but this build lacks the 'listener-tun' feature");
        }
    }

    // Reconcile NTP from raw_config under CONFIG_MUTATION in case PUT /configs ran during TUN startup.
    {
        let _mutation = meow_api::routes::CONFIG_MUTATION.lock().await;
        // Arm after TUN settles so any queued PUT reconcile takes effect instead of stale boot config.
        ntp_supervisor.settle();
        match meow_config::resolve_ntp(&raw_config.read()) {
            Ok(ntp) => ntp_supervisor.reconcile(ntp),
            Err(e) => warn!("startup ntp resolution failed; worker left stopped: {e}"),
        }
    }

    // Record after shutdown signal setup so early signals don't look like unclean exits.
    meow_common::logbook::engine_started(config_path.as_deref().unwrap_or("--config-string"));
    if let Some(on_ready) = on_ready {
        on_ready()?;
    }
    info!("meow-rs is running");
    if let Some(ref reclaimer) = reclaimer {
        reclaimer.reclaim_current_thread_and_c_heap();
    }

    let by = shutdown.wait().await?;
    info!("Shutting down ({by})...");
    meow_api::routes::begin_shutdown();
    ntp_supervisor.shutdown().await;
    // Serialize with config reloads, stop accepting DNS queries, and drain
    // active query tasks before freezing fake-IP persistence. If a reload is
    // wedged (e.g. cold TUN startup), bound the wait and rely on the shutdown
    // fence to prevent a late resolver/DNS publish.
    let mutation = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        meow_api::routes::CONFIG_MUTATION.lock(),
    )
    .await
    {
        Ok(guard) => Some(guard),
        Err(_) => {
            warn!(
                "shutdown: timed out waiting for config mutation lane; proceeding with DNS stop and final fake-IP persist"
            );
            None
        }
    };
    {
        let old_dns = dns_server_handle.write().take();
        if let Some(mut handle) = old_dns {
            if let Some(stop) = &handle.shutdown {
                stop.stop();
            } else {
                handle.task.abort();
            }
            const DNS_SHUTDOWN_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
            if tokio::time::timeout(DNS_SHUTDOWN_WAIT, &mut handle.task)
                .await
                .is_err()
            {
                warn!(
                    "DNS server did not finish graceful stop within {}s; aborting",
                    DNS_SHUTDOWN_WAIT.as_secs()
                );
                handle.task.abort();
            }
        }
    }
    meow_api::routes::tailscale::shutdown_tailscale_runtime(&tunnel).await;

    // Global host-resolver hook holds an Arc to this resolver, so FileStore
    // Drop would not run before process exit. Freeze + persist explicitly on
    // the blocking pool and surface write failures.
    let resolver = tunnel.resolver();
    match tokio::task::spawn_blocking(move || resolver.shutdown_fake_ip()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => error!("fakeip: final shutdown persist failed: {e}"),
        Err(e) => error!("fakeip: final shutdown persist task failed: {e}"),
    }
    meow_common::clear_host_resolver();
    meow_common::logbook::engine_stopped(meow_common::logbook::Stop::Requested(by));
    meow_common::traffic_ledger::uninstall();
    drop(controller_file);

    // Caller keeps this guard until the runtime itself is dropped (None when
    // the bounded lane wait timed out under the shutdown fence).
    Ok(mutation)
}

fn publish_controller(
    socket: &tokio::net::TcpListener,
    secret: Option<&str>,
    config_path: Option<&str>,
) -> Option<meow_common::controller_file::Published> {
    let published = socket.local_addr().and_then(|addr| {
        meow_common::controller_file::publish(addr, secret, config_path.map(std::path::Path::new))
    });
    match published {
        Ok(published) => published,
        Err(e) => {
            warn!("cannot publish the external-controller for meow-cli: {e}");
            None
        }
    }
}

#[allow(
    dead_code,
    reason = "needed whenever ANY listener feature or the linux mark \
              path compiles — --no-default-features makes every call site \
              cfg'd out"
)]
fn listener_failed(name: &str, message: &str) {
    error!("listener '{name}': {message}");
    meow_common::logbook::event(
        meow_common::logbook::kind::LISTENER_START,
        meow_common::logbook::Level::Error,
        format!("Listener '{name}' did not start: {message}"),
    )
    .subject(name)
    .record();
}

/// Applies SO_MARK on Linux; failed setsockopt rejects the listener instead of evading policy routing.
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "every call site sits inside a `listener-*`-gated arm — \
              --no-default-features compiles them all out"
)]
fn apply_listener_mark<F: std::os::fd::AsRawFd>(name: &str, sock: &F, mark: Option<u32>) -> bool {
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    if let Some(mark) = mark {
        if let Err(e) = meow_common::set_listener_socket_mark(sock.as_raw_fd(), mark) {
            listener_failed(
                name,
                &format!("routing-mark {mark}: {e} (SO_MARK needs CAP_NET_ADMIN)"),
            );
            return false;
        }
    }
    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    let _ = (name, sock, mark);
    true
}

#[cfg(not(unix))]
#[allow(
    dead_code,
    reason = "every call site sits inside a `listener-*`-gated arm — \
              --no-default-features compiles them all out"
)]
fn apply_listener_mark<F>(_name: &str, _sock: &F, _mark: Option<u32>) -> bool {
    true
}

/// Rolls `tun.enable` back to false after startup failure unless a concurrent PUT already installed a live TUN.
#[cfg(feature = "listener-tun")]
async fn rollback_tun_enable(tunnel: &Tunnel, raw_config: &RwLock<meow_config::raw::RawConfig>) {
    let _mutation = meow_api::routes::CONFIG_MUTATION.lock().await;
    rollback_committed_enable(tunnel, raw_config);
}

/// Caller must hold CONFIG_MUTATION.
#[cfg(feature = "listener-tun")]
fn rollback_committed_enable(tunnel: &Tunnel, raw_config: &RwLock<meow_config::raw::RawConfig>) {
    if tunnel.has_tun() {
        return;
    }
    if let Some(ref mut tun) = raw_config.write().tun {
        tun.enable = false;
        warn!("tun.enable rolled back to false (startup failed)");
    }
}

/// Publishes startup TUN only if committed config still matches `startup_tun` and the task hasn't exited.
#[cfg(feature = "listener-tun")]
async fn publish_tun_if_committed(
    tunnel: &Tunnel,
    raw_config: &RwLock<meow_config::raw::RawConfig>,
    startup_tun: &meow_config::TunConfig,
    tun_handle: meow_tunnel::TunHandle,
) {
    let _mutation = meow_api::routes::CONFIG_MUTATION.lock().await;
    let still_current = {
        let committed = raw_config.read();
        committed.tun.as_ref().is_some_and(|t| t.enable)
            && meow_config::parse_tun_config(
                committed.tun.as_ref(),
                committed.max_connections,
                committed.fake_ip_range(),
            )
            .is_ok_and(|c| c == *startup_tun)
    };
    if !still_current {
        warn!(
            "TUN startup finished after the committed config \
             moved on — tearing down the stale device"
        );
        tunnel.teardown_tun_handle(tun_handle).await;
        return;
    }
    if tun_handle.task.is_finished() {
        warn!("TUN listener reported ready then exited before its handle was stored");
        tunnel.teardown_tun_handle(tun_handle).await;
        rollback_committed_enable(tunnel, raw_config);
        return;
    }
    tunnel.set_tun_handle(tun_handle).await;
}

/// Spawns a named TUN; startup failure is fatal since PUT cannot restart or roll it back.
#[cfg(feature = "listener-tun")]
async fn spawn_named_tun(
    tunnel: &Tunnel,
    cfg: &meow_config::TunConfig,
    name: &str,
    route_override: Option<meow_common::InboundRouteOverride>,
    sniffer: Arc<SnifferRuntime>,
    binding: Option<meow_listener::OutboundBinding>,
) -> Result<(), String> {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut listener = TunListener::new(
        tunnel.clone(),
        tun_config_to_listener_config(cfg),
        name.to_string(),
    )
    .with_readiness_signal(ready_tx)
    .with_sniffer(sniffer)
    .with_route_override(route_override);
    if let Some(binding) = binding {
        listener = listener.with_outbound_binding(binding);
    }
    let task_name = name.to_string();
    let handle = tokio::spawn(async move {
        if let Err(e) = listener.run().await {
            error!("TUN listener '{task_name}' error: {e}");
        }
    });

    let (core_done, udp_flows) =
        match tokio::time::timeout(meow_api::TUN_STARTUP_TIMEOUT, ready_rx).await {
            Ok(Ok(meow_listener::TunReady::Ready {
                core_done,
                udp_flows,
            })) => (core_done, udp_flows),
            Ok(Ok(meow_listener::TunReady::Failed(msg))) => {
                handle.abort();
                let _ = handle.await;
                return Err(msg);
            }
            Ok(Err(_)) => {
                handle.abort();
                let _ = handle.await;
                return Err("TUN readiness signal dropped unexpectedly".into());
            }
            Err(_) => {
                handle.abort();
                let _ = handle.await;
                return Err(format!(
                    "TUN startup timed out after {} s",
                    meow_api::TUN_STARTUP_TIMEOUT.as_secs()
                ));
            }
        };

    let tun_handle = meow_tunnel::TunHandle {
        task: handle,
        owner: meow_tunnel::TunOwner::Named(name.to_string()),
        core_done: Some(core_done),
        udp_flows,
    };
    if tun_handle.task.is_finished() {
        tunnel.teardown_tun_handle(tun_handle).await;
        return Err("TUN listener exited after reporting ready".into());
    }
    tunnel.set_tun_handle(tun_handle).await;
    Ok(())
}

#[cfg(test)]
mod main_tests;
