//! Server-inbound protocol matrix: five TCP loopback legs (AnyTLS, VLESS
//! Vision over TLS 1.3, the same over REALITY, and Shadowsocks chained
//! inside AnyTLS and VLESS Vision/REALITY), each measured as a
//! same-implementation pair — the benchmark SOCKS5 client drives the
//! measured binary's mixed listener into its `outer` outbound, tunnelled
//! to a second process of the SAME binary terminating the server inbound
//! and exiting DIRECT to the harness echo endpoint. meow→meow and
//! mihomo→mihomo are measured row by row; this is an end-to-end pair
//! measurement, not an interoperability score.
//!
//! Chained legs add a third process: the client's `inner-ss` outbound
//! carries `dialer-proxy: outer`, so encrypted SS bytes travel inside the
//! outer tunnel to a standalone shadowsocks listener which exits DIRECT
//! to echo. The outer server never originates an SS outbound, and the SS
//! listener is never combined into the outer server's process (mihomo's
//! loopback guard rejects that return path).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

use crate::bench_latency::{
    collect_latency_samples, summarize_latency_samples, LatencyResult, LATENCY_WARMUP,
};
use crate::bench_throughput::{
    bench_bulk_sample_with_rounds, select_median_throughput, ThroughputResult,
};
use crate::echo_server::start_echo_server;
use crate::results::ServerInboundResult;
use crate::socks5_client::socks5_connect;
use crate::{ensure_port_free, wait_for_port_guarded, ChildGuard};

/// Hard wall deadline per pair, startup through graceful shutdown. A
/// healthy pair finishes in a few seconds; the deadline only fires on a
/// wedged binary or datapath.
const PAIR_DEADLINE: Duration = Duration::from_secs(45);
/// Per-role readiness bound for `wait_for_port_guarded`.
const ROLE_READY_TIMEOUT: Duration = Duration::from_secs(3);
/// Per-round-trip bound for each pre-timing echo probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// TCP readiness proves neither auth nor routing: this many consecutive
/// SOCKS5 echo round-trips must succeed before any timing starts.
const PROBE_ROUNDS: usize = 3;
/// Number of alternating meow/mihomo rounds executed per matrix leg. Odd
/// count so cross-round throughput aggregation selects an exact median.
const SERVER_INBOUND_ROUNDS: usize = 3;
/// Untimed bulk transfers per pair before recording W1 throughput samples.
const PAIR_BULK_WARMUP: usize = 1;
/// Measured bulk transfers per pair (3 rounds × 3 samples = 9 total per impl).
const PAIR_BULK_SAMPLES: usize = 3;
/// W2 iterations per pair (3 rounds × 500 = 1500 pooled samples per impl) —
/// fixed by the matrix, independent of `--latency-iterations`.
const LATENCY_ITERATIONS: usize = 500;
/// log-level warning mode rule etc. shared by every generated config.
const CONFIG_HEADER: &str = "log-level: warning\nmode: rule\nallow-lan: false\nipv6: false\n";
const VLESS_UUID: &str = "9b2e0d8a-0000-4000-8000-00000000b1e5";
const REALITY_SHORT_ID: &str = "0123456789abcdef";

/// Outer transport of a matrix row. AnyTLS and VLESS/TLS terminate the
/// run's self-signed `bench.test` identity; VLESS/REALITY uses the run's
/// X25519 keypair against the in-process cover peer instead.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Outer {
    Anytls,
    VlessTls,
    VlessReality,
}

impl Outer {
    fn yaml_type(self) -> &'static str {
        match self {
            Self::Anytls => "anytls",
            Self::VlessTls | Self::VlessReality => "vless",
        }
    }
}

pub(crate) struct Leg {
    pub(crate) slug: &'static str,
    outer: Outer,
    chained: bool,
}

/// The five matrix rows in mandatory run order. Within each row, rounds
/// alternate starting implementation (meow→mihomo on even rounds,
/// mihomo→meow on odd rounds), never two pairs concurrently.
pub(crate) const LEGS: &[Leg] = &[
    Leg {
        slug: "anytls",
        outer: Outer::Anytls,
        chained: false,
    },
    Leg {
        slug: "vless_vision_tls",
        outer: Outer::VlessTls,
        chained: false,
    },
    Leg {
        slug: "vless_vision_reality",
        outer: Outer::VlessReality,
        chained: false,
    },
    Leg {
        slug: "ss_over_anytls",
        outer: Outer::Anytls,
        chained: true,
    },
    Leg {
        slug: "ss_over_vless_vision_reality",
        outer: Outer::VlessReality,
        chained: true,
    },
];

/// Alternating implementation order per round: even rounds run meow (0)
/// before mihomo (1); odd rounds reverse the order to cancel directional
/// runner drift.
fn round_impl_order(round_index: usize) -> [usize; 2] {
    if round_index.is_multiple_of(2) {
        [0, 1]
    } else {
        [1, 0]
    }
}

/// `M`/`O`/`S` for one pair: leg `leg_index`, round `round_index`, and
/// implementation `impl_index` (0 meow, 1 mihomo). Unchained legs never
/// bind `S`. Distinct port triples per round avoid TIME_WAIT collisions.
fn ports(leg_index: usize, round_index: usize, impl_index: usize) -> (u16, u16, u16) {
    #[allow(clippy::cast_possible_truncation)]
    let slot = ((leg_index * SERVER_INBOUND_ROUNDS + round_index) * 2 + impl_index) as u16;
    let m = 17900 + 3 * slot;
    (m, m + 1, m + 2)
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Per-run cryptographic identity: one fresh ECDSA self-signed
/// `bench.test` certificate shared by every TLS-terminating config and
/// the neutral cover peer, plus one fresh REALITY X25519 keypair shared
/// by every REALITY pair of the run (both implementations of both
/// VlessReality legs). Generated once per opted-in run, never written
/// to artifacts.
struct RunIdentity {
    cert_pem: String,
    key_pem: String,
    cert_der: rustls::pki_types::CertificateDer<'static>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
    reality_private_b64: String,
    reality_public_b64: String,
}

fn generate_identity() -> anyhow::Result<RunIdentity> {
    let ck = rcgen::generate_simple_self_signed(vec!["bench.test".into()])
        .context("generate bench.test identity")?;
    let cert_pem = ck.cert.pem();
    let key_pem = ck.key_pair.serialize_pem();
    let cert_der = ck.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
    );

    let secret = x25519_dalek::StaticSecret::random();
    let public = x25519_dalek::PublicKey::from(&secret);
    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Ok(RunIdentity {
        cert_pem,
        key_pem,
        cert_der,
        key_der,
        reality_private_b64: enc.encode(secret.to_bytes()),
        reality_public_b64: enc.encode(public.to_bytes()),
    })
}

fn render_header(out: &mut String) {
    out.push_str(CONFIG_HEADER);
}

/// The PEM identity fragment of rows 0/1/3: block scalars whose lines
/// are expanded with six-space indentation, delimiters included. PEM is
/// normalized to LF so the YAML is stable on hosts where rcgen emits
/// CRLF line endings.
fn render_identity(out: &mut String, identity: &RunIdentity) {
    out.push_str("    certificate: |\n");
    for line in identity.cert_pem.lines() {
        let _ = writeln!(out, "      {line}");
    }
    out.push_str("    private-key: |\n");
    for line in identity.key_pem.lines() {
        let _ = writeln!(out, "      {line}");
    }
}

fn render_vless_users(out: &mut String) {
    let _ = writeln!(out, "    users:");
    let _ = writeln!(out, "      - username: bench");
    let _ = writeln!(out, "        uuid: \"{VLESS_UUID}\"");
    let _ = writeln!(out, "        flow: xtls-rprx-vision");
}

/// Outer-server config: common header, the `outer-in` listener on `O`,
/// one server protocol fragment, the TLS identity or REALITY security
/// block, and the all-DIRECT rule.
///
/// When `disable_reality_mimic` is true (meow-rs rows), REALITY v2
/// dial-first cover mirroring is turned off (`mimic.mode: off`) so the
/// comparison against mihomo's REALITY v1 server measures apples-to-apples
/// protocol overhead without the 15 ms dial-first quiescence window.
fn render_outer_server(
    leg: &Leg,
    outer_port: u16,
    cover_port: u16,
    identity: &RunIdentity,
    disable_reality_mimic: bool,
) -> String {
    let mut out = String::new();
    render_header(&mut out);
    let _ = writeln!(out, "listeners:");
    let _ = writeln!(out, "  - name: outer-in");
    let _ = writeln!(out, "    type: {}", leg.outer.yaml_type());
    let _ = writeln!(out, "    listen: 127.0.0.1");
    let _ = writeln!(out, "    port: {outer_port}");
    match leg.outer {
        Outer::Anytls => {
            out.push_str("    users: {bench: bench-anytls-local}\n");
            render_identity(&mut out, identity);
        }
        Outer::VlessTls => {
            render_vless_users(&mut out);
            render_identity(&mut out, identity);
        }
        Outer::VlessReality => {
            render_vless_users(&mut out);
            let _ = writeln!(out, "    reality-config:");
            let _ = writeln!(out, "      dest: \"127.0.0.1:{cover_port}\"");
            let _ = writeln!(
                out,
                "      private-key: \"{}\"",
                identity.reality_private_b64
            );
            let _ = writeln!(out, "      short-id: [\"{REALITY_SHORT_ID}\"]");
            let _ = writeln!(out, "      server-names: [bench.test]");
            if disable_reality_mimic {
                let _ = writeln!(out, "      mimic:");
                let _ = writeln!(out, "        mode: off");
            }
        }
    }
    out.push_str("rules: [\"MATCH,DIRECT\"]\n");
    out
}

/// Client config: common header, mixed listener on `M`, the `outer`
/// outbound toward the outer server, and either the plain MATCH rule or
/// the chained `inner-ss` outbound with its `dialer-proxy` edge.
fn render_client(
    leg: &Leg,
    mixed_port: u16,
    outer_port: u16,
    ss_port: u16,
    identity: &RunIdentity,
) -> String {
    let mut out = String::new();
    render_header(&mut out);
    let _ = writeln!(out, "mixed-port: {mixed_port}");
    let _ = writeln!(out, "proxies:");
    let _ = writeln!(out, "  - name: outer");
    let _ = writeln!(out, "    type: {}", leg.outer.yaml_type());
    let _ = writeln!(out, "    server: 127.0.0.1");
    let _ = writeln!(out, "    port: {outer_port}");
    let _ = writeln!(out, "    udp: false");
    match leg.outer {
        Outer::Anytls => {
            out.push_str("    password: bench-anytls-local\n");
            out.push_str("    sni: bench.test\n");
            out.push_str("    skip-cert-verify: true\n");
        }
        Outer::VlessTls => {
            render_vless_client_fields(&mut out);
            out.push_str("    skip-cert-verify: true\n");
        }
        Outer::VlessReality => {
            render_vless_client_fields(&mut out);
            out.push_str("    client-fingerprint: chrome\n");
            out.push_str("    reality-opts:\n");
            let _ = writeln!(out, "      public-key: \"{}\"", identity.reality_public_b64);
            let _ = writeln!(out, "      short-id: \"{REALITY_SHORT_ID}\"");
            out.push_str("      support-x25519mlkem768: false\n");
        }
    }
    if leg.chained {
        let _ = writeln!(out, "  - name: inner-ss");
        let _ = writeln!(out, "    type: ss");
        let _ = writeln!(out, "    server: 127.0.0.1");
        let _ = writeln!(out, "    port: {ss_port}");
        let _ = writeln!(out, "    cipher: aes-128-gcm");
        let _ = writeln!(out, "    password: bench-ss-local");
        let _ = writeln!(out, "    udp: false");
        let _ = writeln!(out, "    dialer-proxy: outer");
        out.push_str("rules: [\"MATCH,inner-ss\"]\n");
    } else {
        out.push_str("rules: [\"MATCH,outer\"]\n");
    }
    out
}

fn render_vless_client_fields(out: &mut String) {
    let _ = writeln!(out, "    uuid: \"{VLESS_UUID}\"");
    out.push_str("    flow: xtls-rprx-vision\n");
    out.push_str("    network: tcp\n");
    out.push_str("    tls: true\n");
    out.push_str("    servername: bench.test\n");
}

/// The standalone shadowsocks server of chained rows — the only content
/// of the third child's config. No other listener or proxy exists in
/// that process.
fn render_ss_server(ss_port: u16) -> String {
    let mut out = String::new();
    render_header(&mut out);
    let _ = writeln!(out, "listeners:");
    let _ = writeln!(out, "  - name: ss-in");
    let _ = writeln!(out, "    type: shadowsocks");
    let _ = writeln!(out, "    listen: 127.0.0.1");
    let _ = writeln!(out, "    port: {ss_port}");
    let _ = writeln!(out, "    cipher: aes-128-gcm");
    let _ = writeln!(out, "    password: bench-ss-local");
    let _ = writeln!(out, "    udp: false");
    out.push_str("rules: [\"MATCH,DIRECT\"]\n");
    out
}

/// The neutral REALITY cover peer: an in-process rustls TLS 1.3 server
/// with the run's `bench.test` identity, the same SAN and settings for
/// both implementations. It accepts and completes handshakes, then sends
/// close-notify — no HTTP or application content, and it never forwards
/// data (it is not the echo endpoint).
struct Cover {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

async fn start_cover(identity: &RunIdentity) -> anyhow::Result<Cover> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("cover TLS 1.3 versions")?
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert_der.clone()],
            identity.key_der.clone_key(),
        )
        .context("cover identity")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.send_tls13_tickets = 0;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        // Concurrent handshakes are owned by the set and reaped as they
        // complete; dropping the set with the listener task aborts any
        // connection still in flight.
        let mut conns = JoinSet::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            if let Err(error) = stream.set_nodelay(true) {
                eprintln!("cover TCP_NODELAY failed: {error}");
                continue;
            }
            let acceptor = acceptor.clone();
            conns.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), async move {
                    // shortcut: TLS handshake only; extend only for a
                    // separate cover-traffic benchmark
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        let _ = tls.shutdown().await;
                    }
                })
                .await;
            });
            while conns.try_join_next().is_some() {}
        }
    });
    Ok(Cover { addr, task })
}

/// Spawn one measured-binary child with `-d <home> -f <config>`, stdout
/// and stderr sharing the same per-role log file.
fn spawn_child(
    binary: &Path,
    binary_arg: &str,
    home: &Path,
    log_path: &Path,
) -> anyhow::Result<std::process::Child> {
    let config = home.join("config.yaml");
    let out = std::fs::File::create(log_path)
        .with_context(|| format!("create {}", log_path.display()))?;
    let err = out.try_clone()?;
    Command::new(binary)
        .arg("-d")
        .arg(home)
        .arg(binary_arg)
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .map_err(|e| anyhow::anyhow!("failed to start {}: {e}", binary.display()))
}

fn write_config(home: &Path, text: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(home).with_context(|| format!("create {}", home.display()))?;
    std::fs::write(home.join("config.yaml"), text)
        .with_context(|| format!("write {}/config.yaml", home.display()))
}

/// Last 4 KiB of one child log — enough for the config-rejection or
/// bind-failure lines without dumping a pair's whole stdout.
fn log_tail(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let start = bytes.len().saturating_sub(4096);
    // The cut point may split a UTF-8 sequence; lossy decoding is fine
    // for a diagnostic tail.
    Some(String::from_utf8_lossy(&bytes[start..]).into_owned())
}

struct PairContext<'a> {
    binary: &'a Path,
    binary_arg: &'a str,
    leg: &'static Leg,
    leg_index: usize,
    round_index: usize,
    impl_index: usize,
    key_prefix: &'static str,
    identity: &'a RunIdentity,
    pair_dir: PathBuf,
}

impl PairContext<'_> {
    fn label(&self) -> String {
        format!(
            "{}_server_{}[r{}]",
            self.key_prefix,
            self.leg.slug,
            self.round_index + 1
        )
    }
}

struct PairMeasurement {
    throughput: ThroughputResult,
    latency_samples: Vec<f64>,
    latency_summary: LatencyResult,
}

fn aggregate_leg_rounds(
    throughputs: Vec<ThroughputResult>,
    latency_samples: Vec<f64>,
) -> anyhow::Result<ServerInboundResult> {
    anyhow::ensure!(
        throughputs.len() == SERVER_INBOUND_ROUNDS,
        "expected {SERVER_INBOUND_ROUNDS} throughput rounds, got {}",
        throughputs.len()
    );
    let expected_latencies = SERVER_INBOUND_ROUNDS * LATENCY_ITERATIONS;
    anyhow::ensure!(
        latency_samples.len() == expected_latencies,
        "expected {expected_latencies} pooled latency samples, got {}",
        latency_samples.len()
    );
    let throughput = select_median_throughput(throughputs)?;
    let latency = summarize_latency_samples(latency_samples)?;
    Ok(ServerInboundResult {
        throughput: [throughput],
        latency,
    })
}

/// Last pair phase reached by the timed future. The cell is shared with
/// the deadline wrapper: cancellation drops the future mid-await, while
/// this value remains available for the failure report.
type PairPhase = Arc<Mutex<&'static str>>;

fn set_pair_phase(cell: &PairPhase, next: &'static str) {
    *cell.lock().expect("pair phase mutex poisoned") = next;
}

fn pair_phase(cell: &PairPhase) -> &'static str {
    *cell.lock().expect("pair phase mutex poisoned")
}

fn pair_deadline_error(label: &str, phase: &str) -> anyhow::Error {
    anyhow::anyhow!("{label}: pair deadline of {PAIR_DEADLINE:?} exceeded during phase {phase}")
}

/// One measurement pair of the matrix: children lifecycle, readiness
/// probes, W1 bulk sample, W2 latency series, validation and the
/// graceful client → outer → SS shutdown. Everything time-sensitive
/// lives inside the pair deadline; the echo/cover teardown stays outside
/// in `measure_pair` so it happens even on failure.
#[allow(clippy::too_many_lines)]
async fn run_pair_inner(
    ctx: &PairContext<'_>,
    echo_addr: SocketAddr,
    cover_addr: Option<SocketAddr>,
    phase: &PairPhase,
) -> anyhow::Result<PairMeasurement> {
    set_pair_phase(phase, "setup");
    let leg = ctx.leg;
    let (m, o, s) = ports(ctx.leg_index, ctx.round_index, ctx.impl_index);
    let mixed_addr = loopback(m);
    let outer_addr = loopback(o);
    let ss_addr = loopback(s);
    let name = ctx.label();

    ensure_port_free(mixed_addr, &name)?;
    ensure_port_free(outer_addr, &name)?;
    if leg.chained {
        ensure_port_free(ss_addr, &name)?;
    }

    // Configs are rendered after the cover/echo binds so the REALITY
    // `dest` and the ports are final. Each child gets its own home.
    let server_home = ctx.pair_dir.join("server-home");
    let client_home = ctx.pair_dir.join("client-home");
    write_config(
        &server_home,
        &render_outer_server(
            leg,
            o,
            cover_addr.map_or(0, |a| a.port()),
            ctx.identity,
            ctx.impl_index == 0,
        ),
    )?;
    write_config(&client_home, &render_client(leg, m, o, s, ctx.identity))?;

    // Start order: optional SS child, outer server, client. Each child
    // is guarded immediately and waited on with the per-role bound.
    let mut ss_guard = if leg.chained {
        let ss_home = ctx.pair_dir.join("ss-home");
        write_config(&ss_home, &render_ss_server(s))?;
        set_pair_phase(phase, "spawn:ss");
        let mut guard = ChildGuard::new(
            spawn_child(
                ctx.binary,
                ctx.binary_arg,
                &ss_home,
                &ctx.pair_dir.join("ss.log"),
            )
            .with_context(|| format!("{name}: spawn ss child"))?,
        );
        set_pair_phase(phase, "readiness:ss");
        wait_for_port_guarded(ss_addr, ROLE_READY_TIMEOUT, &mut guard, "ss-in")
            .await
            .with_context(|| format!("{name}: ss child readiness"))?;
        Some(guard)
    } else {
        None
    };

    set_pair_phase(phase, "spawn:outer");
    let mut server_guard = ChildGuard::new(
        spawn_child(
            ctx.binary,
            ctx.binary_arg,
            &server_home,
            &ctx.pair_dir.join("server.log"),
        )
        .with_context(|| format!("{name}: spawn outer server"))?,
    );
    set_pair_phase(phase, "readiness:outer");
    wait_for_port_guarded(
        outer_addr,
        ROLE_READY_TIMEOUT,
        &mut server_guard,
        "outer-in",
    )
    .await
    .with_context(|| format!("{name}: outer server readiness"))?;

    set_pair_phase(phase, "spawn:client");
    let mut client_guard = ChildGuard::new(
        spawn_child(
            ctx.binary,
            ctx.binary_arg,
            &client_home,
            &ctx.pair_dir.join("client.log"),
        )
        .with_context(|| format!("{name}: spawn client"))?,
    );
    set_pair_phase(phase, "readiness:client");
    wait_for_port_guarded(mixed_addr, ROLE_READY_TIMEOUT, &mut client_guard, "mixed")
        .await
        .with_context(|| format!("{name}: client readiness"))?;

    // TCP readiness proves neither auth nor routing: require consecutive
    // exact echo round-trips through the whole chain before timing.
    set_pair_phase(phase, "probe");
    for round in 1..=PROBE_ROUNDS {
        tokio::time::timeout(PROBE_TIMEOUT, async {
            let mut stream = socks5_connect(mixed_addr, echo_addr).await?;
            stream.write_all(&[0x42]).await?;
            let mut buf = [0u8; 1];
            stream.read_exact(&mut buf).await?;
            anyhow::ensure!(
                buf[0] == 0x42,
                "probe echo returned {:#04x}, expected 0x42",
                buf[0]
            );
            Ok::<_, anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("probe round {round} timed out after {PROBE_TIMEOUT:?}"))
        .and_then(|r| r)
        .with_context(|| format!("{name}: readiness probe round {round}"))?;
    }

    // W1 — steady-state bulk sample median; W2 — raw serial one-byte echoes
    // after warmup discard (pooled across rounds in `run_suite`).
    // TLS/session reuse within the pair follows the implementations'
    // defaults; this measures observed setup plus first echo, not a
    // cold-handshake microbenchmark.
    set_pair_phase(phase, "w1");
    let throughput =
        bench_bulk_sample_with_rounds(mixed_addr, echo_addr, PAIR_BULK_WARMUP, PAIR_BULK_SAMPLES)
            .await
            .with_context(|| format!("{name}: W1 bulk sample"))?;
    set_pair_phase(phase, "w2");
    let latency_samples =
        collect_latency_samples(mixed_addr, echo_addr, LATENCY_WARMUP, LATENCY_ITERATIONS)
            .await
            .with_context(|| format!("{name}: W2 latency"))?;
    let latency_summary = summarize_latency_samples(latency_samples.clone())
        .with_context(|| format!("{name}: W2 latency summary"))?;

    // Never serialize a zero/null score: a short transfer, timeout or
    // missing sample must already have failed above; what remains is
    // validated before it can reach the report.
    set_pair_phase(phase, "validate");
    anyhow::ensure!(
        throughput.gbps.is_finite() && throughput.gbps > 0.0,
        "{name}: non-positive or non-finite bulk gbps {}",
        throughput.gbps
    );
    anyhow::ensure!(
        throughput.total_bytes == 2 * crate::bench_throughput::BULK_SIZE as u64,
        "{name}: bulk byte count {} != {}",
        throughput.total_bytes,
        2 * crate::bench_throughput::BULK_SIZE as u64
    );
    anyhow::ensure!(
        latency_summary.iterations == LATENCY_ITERATIONS,
        "{name}: latency iterations {} != {LATENCY_ITERATIONS}",
        latency_summary.iterations
    );
    for (field, value) in [
        ("p50_us", latency_summary.p50_us),
        ("p95_us", latency_summary.p95_us),
        ("p99_us", latency_summary.p99_us),
        ("min_us", latency_summary.min_us),
        ("max_us", latency_summary.max_us),
    ] {
        anyhow::ensure!(
            value.is_finite() && value > 0.0,
            "{name}: latency {field} not positive finite ({value})"
        );
    }

    // All expected children must still be alive after the measurement.
    client_guard
        .ensure_alive("client")
        .with_context(|| format!("{name}: client died during measurement"))?;
    server_guard
        .ensure_alive("outer server")
        .with_context(|| format!("{name}: outer server died during measurement"))?;
    if let Some(guard) = ss_guard.as_mut() {
        guard
            .ensure_alive("ss child")
            .with_context(|| format!("{name}: ss child died during measurement"))?;
    }

    // Success-path shutdown: client, outer server, then the SS child.
    set_pair_phase(phase, "shutdown:client");
    client_guard.shutdown().await;
    set_pair_phase(phase, "shutdown:outer");
    server_guard.shutdown().await;
    if let Some(guard) = ss_guard {
        set_pair_phase(phase, "shutdown:ss");
        guard.shutdown().await;
    }

    Ok(PairMeasurement {
        throughput,
        latency_samples,
        latency_summary,
    })
}

/// Run one pair under its wall deadline. The single absolute deadline
/// starts before endpoint setup and covers child startup, measurement,
/// and the success-path graceful child shutdown. The echo (always) and
/// REALITY cover (every VlessReality row, chained or not) are owned
/// here: their task handles move out of the timed future as soon as
/// they exist, so they can still be stopped and awaited after child
/// teardown even when the deadline fires.
async fn measure_pair(ctx: &PairContext<'_>) -> anyhow::Result<PairMeasurement> {
    let deadline = tokio::time::Instant::now() + PAIR_DEADLINE;
    let phase: PairPhase = Arc::new(Mutex::new("setup"));
    let mut echo_task = None;
    let mut cover = None;

    let pair = async {
        let (echo_addr, task) = start_echo_server().await.context("echo server bind")?;
        echo_task = Some(task);

        if ctx.leg.outer == Outer::VlessReality {
            match start_cover(ctx.identity).await {
                Ok(started) => cover = Some(started),
                Err(e) => return Err(e).context(format!("{}: cover startup", ctx.label())),
            }
        }

        let result = run_pair_inner(ctx, echo_addr, cover.as_ref().map(|c| c.addr), &phase).await?;
        // `timeout_at` wins the race once the deadline arrives, but make
        // the boundary explicit inside the pair as well: a shutdown that
        // completes after the absolute deadline can never become a
        // successful measurement.
        if tokio::time::Instant::now() >= deadline {
            return Err(pair_deadline_error(&ctx.label(), pair_phase(&phase)));
        }
        Ok(result)
    };
    let timed = tokio::time::timeout_at(deadline, pair).await;

    // Child teardown is inside the timed region on the success path and
    // falls back to ChildGuard's drop (kill/reap) on timeout. Either way
    // the echo/cover listeners are stopped and awaited here, after the
    // children, even on failure; cover connection tasks are scoped to
    // their listener and echo streams close with the clients.
    if let Some(task) = echo_task.take() {
        task.abort();
        let _ = task.await;
    }
    if let Some(cover) = cover.take() {
        cover.task.abort();
        let _ = cover.task.await;
    }

    let result = match timed {
        Ok(result) => result,
        Err(_) => Err(pair_deadline_error(&ctx.label(), pair_phase(&phase))),
    };
    match result {
        Ok(res) => Ok(res),
        Err(e) => {
            // Slug and implementation come from the error chain, as does
            // the phase for a deadline failure; attach the per-role log
            // tails of every started child.
            let mut tails = String::new();
            for role in ["ss", "server", "client"] {
                if let Some(tail) = log_tail(&ctx.pair_dir.join(format!("{role}.log"))) {
                    let _ = write!(tails, "\n--- {role}.log tail ---\n{tail}");
                    if !tail.ends_with('\n') {
                        tails.push('\n');
                    }
                }
            }
            if tails.is_empty() {
                Err(e)
            } else {
                Err(e).context(format!("{}: child log tails:{tails}", ctx.label()))
            }
        }
    }
}

/// The full matrix: five legs in order, `SERVER_INBOUND_ROUNDS` alternating
/// rounds per row, one fresh pair per implementation — never concurrent.
/// Returns the ten flattened report keys (cross-round median throughput and
/// pooled latency percentiles); any pair failure aborts the suite.
pub(crate) async fn run_suite(
    rust_binary: &Path,
    go_binary: &Path,
    binary_arg: &str,
) -> anyhow::Result<BTreeMap<String, ServerInboundResult>> {
    let identity = generate_identity()?;
    let suite_dir = tempfile::tempdir().context("server-inbound suite tempdir")?;
    let mut results = BTreeMap::new();
    let impls = [(rust_binary, "rust"), (go_binary, "go")];

    for (leg_index, leg) in LEGS.iter().enumerate() {
        #[cfg(target_os = "macos")]
        if leg_index > 0 {
            // macOS allocates ephemeral ports per local IP (16,383 ports, 2*MSL = 30 s);
            // fast Apple Silicon hosts finish back-to-back legs within one MSL window.
            eprintln!("[server-inbound] waiting 35s for macOS ephemeral ports to recycle...");
            tokio::time::sleep(Duration::from_secs(35)).await;
        }
        let mut throughputs = [
            Vec::with_capacity(SERVER_INBOUND_ROUNDS),
            Vec::with_capacity(SERVER_INBOUND_ROUNDS),
        ];
        let mut latencies = [
            Vec::with_capacity(SERVER_INBOUND_ROUNDS * LATENCY_ITERATIONS),
            Vec::with_capacity(SERVER_INBOUND_ROUNDS * LATENCY_ITERATIONS),
        ];

        for round_index in 0..SERVER_INBOUND_ROUNDS {
            for impl_index in round_impl_order(round_index) {
                let (binary, key_prefix) = impls[impl_index];
                let ctx = PairContext {
                    binary,
                    binary_arg,
                    leg,
                    leg_index,
                    round_index,
                    impl_index,
                    key_prefix,
                    identity: &identity,
                    pair_dir: suite_dir
                        .path()
                        .join(format!("l{leg_index}r{round_index}i{impl_index}")),
                };
                let name = ctx.label();
                eprintln!("[server-inbound] {name}: starting pair");
                let measurement = measure_pair(&ctx).await?;
                eprintln!(
                    "[server-inbound] {name}: {:.2} Gbps, p50 {:.0}us p99 {:.0}us ({} iters)",
                    measurement.throughput.gbps,
                    measurement.latency_summary.p50_us,
                    measurement.latency_summary.p99_us,
                    measurement.latency_summary.iterations,
                );
                throughputs[impl_index].push(measurement.throughput);
                latencies[impl_index].extend(measurement.latency_samples);
            }
        }

        let [rust_tp, go_tp] = throughputs;
        let [rust_lat, go_lat] = latencies;
        for (key_prefix, tp, lat) in [("rust", rust_tp, rust_lat), ("go", go_tp, go_lat)] {
            let key = format!("{key_prefix}_server_{}", leg.slug);
            let aggregated = aggregate_leg_rounds(tp, lat)
                .with_context(|| format!("{key}: aggregate {SERVER_INBOUND_ROUNDS} rounds"))?;
            eprintln!(
                "[server-inbound] {key} (median/{SERVER_INBOUND_ROUNDS} rounds): {:.2} Gbps, p50 {:.0}us p99 {:.0}us over {} iterations",
                aggregated.throughput[0].gbps,
                aggregated.latency.p50_us,
                aggregated.latency.p99_us,
                aggregated.latency.iterations,
            );
            results.insert(key, aggregated);
        }
    }

    Ok(results)
}

/// Markdown table of the matrix in leg order: three rows per slug (bulk
/// Gbps, latency p50/p99), Go and meow columns with the same
/// direction-aware delta convention as the direct/proxied tables.
pub(crate) fn render_server_inbound_table(
    results: &BTreeMap<String, ServerInboundResult>,
) -> String {
    if results.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "### Server inbound (meow→meow vs mihomo→mihomo pairs)\n\n| Metric | mihomo (Go) | meow-rs | Delta |\n|--------|-------------|---------|-------|\n",
    );
    for leg in LEGS {
        let rust = results.get(&format!("rust_server_{}", leg.slug));
        let go = results.get(&format!("go_server_{}", leg.slug));
        let gbps = |r: Option<&ServerInboundResult>| {
            r.map_or_else(
                || "N/A".to_string(),
                |r| format!("{:.2} Gbps", r.throughput[0].gbps),
            )
        };
        let us = |r: Option<&ServerInboundResult>, pick: fn(&LatencyResult) -> f64| {
            r.map_or_else(
                || "N/A".to_string(),
                |r| format!("{:.0} µs", pick(&r.latency)),
            )
        };
        let delta = |r: Option<&ServerInboundResult>,
                     g: Option<&ServerInboundResult>,
                     pick: fn(&ServerInboundResult) -> f64| match (r, g) {
            (Some(r), Some(g)) => {
                let (rv, gv) = (pick(r), pick(g));
                if gv == 0.0 {
                    "N/A".to_string()
                } else {
                    let pct = ((rv - gv) / gv) * 100.0;
                    let sign = if pct > 0.0 { "+" } else { "" };
                    format!("{sign}{pct:.0}%")
                }
            }
            _ => "N/A".to_string(),
        };
        let tp = |r: &ServerInboundResult| r.throughput[0].gbps;
        let p50 = |r: &ServerInboundResult| r.latency.p50_us;
        let p99 = |r: &ServerInboundResult| r.latency.p99_us;
        let slug = leg.slug;
        let _ = writeln!(
            out,
            "| {slug} throughput (64 MB x 1) | {} | {} | {} |",
            gbps(go),
            gbps(rust),
            delta(rust, go, tp)
        );
        let _ = writeln!(
            out,
            "| {slug} latency p50 | {} | {} | {} |",
            us(go, |l| l.p50_us),
            us(rust, |l| l.p50_us),
            delta(rust, go, p50)
        );
        let _ = writeln!(
            out,
            "| {slug} latency p99 | {} | {} | {} |",
            us(go, |l| l.p99_us),
            us(rust, |l| l.p99_us),
            delta(rust, go, p99)
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pair_phase_survives_deadline_cancellation_and_is_reported() {
        let phase: PairPhase = Arc::new(Mutex::new("setup"));
        let timed = tokio::time::timeout(Duration::from_millis(20), async {
            set_pair_phase(&phase, "w2");
            std::future::pending::<()>().await;
        });
        assert!(timed.await.is_err(), "pending pair work must time out");

        let error = pair_deadline_error("rust_server_anytls", pair_phase(&phase));
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("rust_server_anytls"),
            "deadline error names slug and implementation: {rendered}"
        );
        assert!(
            rendered.contains("phase w2"),
            "deadline error names the cancelled phase: {rendered}"
        );
    }

    fn identity() -> RunIdentity {
        generate_identity().expect("identity generation")
    }

    #[test]
    fn port_triples_are_distinct_and_bounded() {
        let mut all = Vec::new();
        for leg in 0..LEGS.len() {
            for round in 0..SERVER_INBOUND_ROUNDS {
                for impl_index in 0..2 {
                    let (m, o, s) = ports(leg, round, impl_index);
                    all.push((m, o, s));
                }
            }
        }
        assert_eq!(all.first().copied(), Some((17900, 17901, 17902)));
        assert_eq!(all.last().copied(), Some((17987, 17988, 17989)));
        let mut flat: Vec<u16> = all.iter().flat_map(|&(m, o, s)| [m, o, s]).collect();
        flat.sort_unstable();
        let len_before = flat.len();
        assert_eq!(len_before, LEGS.len() * SERVER_INBOUND_ROUNDS * 2 * 3);
        flat.dedup();
        assert_eq!(flat.len(), len_before, "all ninety ports must be distinct");
    }

    #[test]
    fn round_impl_order_alternates_start_implementation() {
        assert_eq!(round_impl_order(0), [0, 1]);
        assert_eq!(round_impl_order(1), [1, 0]);
        assert_eq!(round_impl_order(2), [0, 1]);
    }

    #[test]
    fn aggregate_leg_rounds_picks_median_throughput_and_pools_latency_samples() {
        let make_tp = |elapsed: f64| ThroughputResult {
            label: crate::bench_throughput::BULK_LABEL.to_string(),
            total_bytes: 2 * crate::bench_throughput::BULK_SIZE as u64,
            elapsed_secs: elapsed,
            gbps: (2 * crate::bench_throughput::BULK_SIZE as u64) as f64 * 8.0 / elapsed / 1e9,
        };
        let throughputs = vec![make_tp(0.40), make_tp(0.10), make_tp(0.20)];
        let total_lat = SERVER_INBOUND_ROUNDS * LATENCY_ITERATIONS;
        let latencies: Vec<f64> = (1..=total_lat).map(|n| n as f64).collect();

        let aggregated = aggregate_leg_rounds(throughputs, latencies).unwrap();
        assert_eq!(aggregated.throughput[0].elapsed_secs, 0.20);
        assert_eq!(aggregated.latency.iterations, total_lat);
        assert_eq!(aggregated.latency.min_us, 1.0);
        assert_eq!(aggregated.latency.max_us, total_lat as f64);
        assert!(aggregated.latency.min_us <= aggregated.latency.p50_us);
        assert!(aggregated.latency.p50_us <= aggregated.latency.p95_us);
        assert!(aggregated.latency.p95_us <= aggregated.latency.p99_us);
        assert!(aggregated.latency.p99_us <= aggregated.latency.max_us);

        assert!(aggregate_leg_rounds(vec![make_tp(0.20)], vec![1.0; total_lat]).is_err());
        assert!(
            aggregate_leg_rounds(vec![make_tp(0.2); SERVER_INBOUND_ROUNDS], vec![1.0; 10]).is_err()
        );
    }

    #[test]
    fn plain_legs_render_no_ss_and_select_outer() {
        let id = identity();
        for leg in LEGS.iter().filter(|l| !l.chained) {
            let client = render_client(leg, 17900, 17901, 17902, &id);
            assert!(
                !client.contains("inner-ss"),
                "{}: plain client must not render inner-ss",
                leg.slug
            );
            assert!(
                !client.contains("dialer-proxy"),
                "{}: plain client must not render dialer-proxy",
                leg.slug
            );
            assert!(
                client.ends_with("rules: [\"MATCH,outer\"]\n"),
                "{}: plain client selects outer",
                leg.slug
            );
        }
    }

    #[test]
    fn chained_legs_render_ss_with_dialer_proxy_and_select_inner_ss() {
        let id = identity();
        for leg in LEGS.iter().filter(|l| l.chained) {
            let client = render_client(leg, 17900, 17901, 17902, &id);
            for needle in [
                "  - name: inner-ss\n",
                "    type: ss\n",
                "    cipher: aes-128-gcm\n",
                "    password: bench-ss-local\n",
                "    dialer-proxy: outer\n",
            ] {
                assert!(
                    client.contains(needle),
                    "{}: chained client missing {needle:?}",
                    leg.slug
                );
            }
            assert!(
                client.ends_with("rules: [\"MATCH,inner-ss\"]\n"),
                "{}: chained client selects inner-ss",
                leg.slug
            );
            assert!(
                !client.contains("MATCH,outer"),
                "{}: chained client must not select outer",
                leg.slug
            );

            let ss = render_ss_server(17902);
            for needle in [
                "  - name: ss-in\n",
                "    type: shadowsocks\n",
                "    cipher: aes-128-gcm\n",
                "    password: bench-ss-local\n",
            ] {
                assert!(ss.contains(needle), "ss server missing {needle:?}");
            }
            assert!(ss.starts_with(CONFIG_HEADER));
            assert!(ss.ends_with("rules: [\"MATCH,DIRECT\"]\n"));
        }
    }

    #[test]
    fn tls_legs_render_pem_identity_without_reality() {
        let id = identity();
        for leg in LEGS.iter().filter(|l| l.outer != Outer::VlessReality) {
            let server = render_outer_server(leg, 17901, 40000, &id, true);
            assert!(
                server.contains("    certificate: |\n"),
                "{}: server missing cert block",
                leg.slug
            );
            assert!(
                server.contains("    private-key: |\n"),
                "{}: server missing key block",
                leg.slug
            );
            assert!(
                server.contains("      -----BEGIN CERTIFICATE-----\n"),
                "{}: PEM delimiter at six-space indent",
                leg.slug
            );
            assert!(
                server.contains("      -----BEGIN PRIVATE KEY-----\n"),
                "{}: key PEM delimiter at six-space indent",
                leg.slug
            );
            // Every line of the PEM block scalars — delimiters and
            // base64 payload alike — is indented exactly six spaces.
            let cert_block = server
                .split_once("    certificate: |\n")
                .and_then(|(_, rest)| rest.split_once("    private-key: |\n"))
                .map(|(cert, _)| cert)
                .expect("certificate block scalar present");
            assert!(
                cert_block
                    .lines()
                    .all(|line| line.starts_with("      ") && !line[6..].trim().is_empty()),
                "{}: certificate PEM lines at six-space indent",
                leg.slug
            );
            assert!(cert_block.contains("-----BEGIN CERTIFICATE-----"));
            assert!(cert_block.contains("-----END CERTIFICATE-----"));
            assert!(
                !server.contains("reality-config"),
                "{}: TLS server must not render reality-config",
                leg.slug
            );
            assert!(server.ends_with("rules: [\"MATCH,DIRECT\"]\n"));

            let client = render_client(leg, 17900, 17901, 17902, &id);
            assert!(
                client.contains("    skip-cert-verify: true\n"),
                "{}: TLS client missing skip-cert-verify",
                leg.slug
            );
            assert!(
                !client.contains("reality-opts"),
                "{}: TLS client must not render reality-opts",
                leg.slug
            );
        }
    }

    #[test]
    fn reality_legs_render_reality_keys_without_tls_identity() {
        let id = identity();
        let reality: Vec<&Leg> = LEGS
            .iter()
            .filter(|l| l.outer == Outer::VlessReality)
            .collect();
        let slugs: Vec<&str> = reality.iter().map(|l| l.slug).collect();
        assert_eq!(
            slugs,
            ["vless_vision_reality", "ss_over_vless_vision_reality"],
            "the plain and the chained VLESS/REALITY rows, in matrix order"
        );
        for leg in reality {
            let server = render_outer_server(leg, 17901, 44321, &id, false);
            for needle in [
                "    reality-config:\n",
                "      dest: \"127.0.0.1:44321\"\n",
                &format!("      private-key: \"{}\"\n", id.reality_private_b64),
                "      short-id: [\"0123456789abcdef\"]\n",
                "      server-names: [bench.test]\n",
            ] {
                assert!(
                    server.contains(needle),
                    "{}: reality server missing {needle:?}",
                    leg.slug
                );
            }
            assert!(
                !server.contains("mimic:"),
                "{}: mihomo reality server must not render meow-only mimic block",
                leg.slug
            );
            let meow_server = render_outer_server(leg, 17901, 44321, &id, true);
            assert!(
                meow_server.contains("      mimic:\n        mode: off\n"),
                "{}: meow reality server must disable dial-first mimic for v1 parity",
                leg.slug
            );
            assert!(
                !server.contains("certificate"),
                "{}: reality server must not render the PEM identity",
                leg.slug
            );
            assert!(
                !server.contains("private-key: |"),
                "{}: reality server must not render PEM key",
                leg.slug
            );

            let client = render_client(leg, 17900, 17901, 17902, &id);
            for needle in [
                "    client-fingerprint: chrome\n",
                "    reality-opts:\n",
                &format!("      public-key: \"{}\"\n", id.reality_public_b64),
                "      short-id: \"0123456789abcdef\"\n",
                "      support-x25519mlkem768: false\n",
            ] {
                assert!(
                    client.contains(needle),
                    "{}: reality client missing {needle:?}",
                    leg.slug
                );
            }
            assert!(
                !client.contains("skip-cert-verify"),
                "{}: reality client retains authentication — no skip-cert-verify",
                leg.slug
            );
        }
    }

    #[test]
    fn users_shape_is_map_for_anytls_and_list_for_vless() {
        let id = identity();
        let anytls = render_outer_server(&LEGS[0], 17901, 40000, &id, true);
        assert!(anytls.contains("    users: {bench: bench-anytls-local}\n"));
        assert!(!anytls.contains("username"));

        for leg in LEGS.iter().filter(|l| l.outer != Outer::Anytls) {
            let server = render_outer_server(leg, 17901, 40000, &id, false);
            assert!(
                server.contains("    users:\n      - username: bench\n"),
                "{}: vless users list",
                leg.slug
            );
        }
    }

    #[test]
    fn client_fragments_match_outer_type() {
        let id = identity();
        let anytls = render_client(&LEGS[0], 17900, 17901, 17902, &id);
        assert!(anytls.contains("    password: bench-anytls-local\n"));
        assert!(anytls.contains("    sni: bench.test\n"));
        assert!(
            !anytls.contains("uuid"),
            "anytls client must not carry vless fields"
        );

        let vless = render_client(&LEGS[1], 17900, 17901, 17902, &id);
        for needle in [
            "    uuid: \"9b2e0d8a-0000-4000-8000-00000000b1e5\"\n",
            "    flow: xtls-rprx-vision\n",
            "    network: tcp\n",
            "    tls: true\n",
            "    servername: bench.test\n",
        ] {
            assert!(vless.contains(needle), "vless client missing {needle:?}");
        }
        assert!(
            !vless.contains("password: bench-anytls-local"),
            "vless client must not carry anytls fields"
        );
        assert!(
            !vless.contains("sni:"),
            "vless client uses servername, not sni"
        );
    }

    #[tokio::test]
    async fn short_bulk_echo_fails_fast_instead_of_scoring() {
        // A mock SOCKS5 peer echoes a prefix, half-closes only its
        // sending side, then keeps the connection open without reading.
        // The writer therefore remains viable (unlike a full close, which
        // could pass this test on a write error alone); only prompt short
        // EOF handling fails the shared W1 sample within the test bound.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut sync = [0u8; 1];
            stream.read_exact(&mut sync).await.unwrap();
            stream.write_all(&sync).await.unwrap();
            let mut payload = [0; 4096];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload[..2048]).await.unwrap();
            stream.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(stream);
        });
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            bench_bulk_sample_with_rounds(
                proxy,
                "127.0.0.1:9".parse().unwrap(),
                PAIR_BULK_WARMUP,
                PAIR_BULK_SAMPLES,
            ),
        )
        .await
        .expect("truncated bulk echo should finish promptly");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a short bulk echo must fail fast, not burn the pair budget"
        );
        let error = result.expect_err("a short bulk echo must fail the pair, not score");
        assert!(
            format!("{error:#}").contains("received 2048 of"),
            "the short read is reported, got: {error:#}"
        );
        server.abort();
        let _ = server.await;
    }

    #[test]
    fn squatted_pair_port_is_rejected_before_spawning() {
        // The unit-level half of the squatter contract: squatting any
        // port of the first pair makes ensure_port_free fail before a
        // child is ever spawned. The end-to-end half (nonzero exit, no
        // JSON written, children gone) is the CLI integration test and
        // the live negative smoke.
        let (m, o, s) = ports(0, 0, 0);
        for port in [m, o, s] {
            let squatter = std::net::TcpListener::bind(loopback(port)).unwrap();
            let result = ensure_port_free(loopback(port), "squatter-test");
            assert!(
                result.is_err(),
                "port {port} is squatted and must be rejected"
            );
            drop(squatter);
        }
    }
}
