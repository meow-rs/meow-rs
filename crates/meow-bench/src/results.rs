use std::collections::BTreeMap;

use crate::bench_connrate::ConnRateResult;
use crate::bench_dns::DnsResult;
use crate::bench_latency::LatencyResult;
use crate::bench_throughput::ThroughputResult;

#[derive(Debug, Clone, serde::Serialize)]
pub struct BenchmarkResults {
    pub target: String,
    pub binary_size_bytes: u64,
    pub rss_idle_bytes: u64,
    pub rss_load_bytes: u64,
    pub throughput: Vec<ThroughputResult>,
    /// `None` when a `--only` run skipped the workload — never a zeroed
    /// struct, so consumers can distinguish "not measured" from "measured 0".
    pub latency: Option<LatencyResult>,
    pub conn_rate: Option<ConnRateResult>,
    pub dns: Option<DnsResult>,
}

/// Provenance for a run: enough to tell two artifacts apart without
/// joining run IDs back to commits through the CI API. All fields are
/// best-effort — missing metadata degrades to `None`, never an error.
#[derive(Debug, serde::Serialize)]
pub struct BenchMeta {
    /// `CARGO_PKG_VERSION` of the meow-bench build (tracks the workspace).
    pub meow_version: String,
    /// What the *tested* binary reports via `-v` (e.g. "Meow Meta
    /// 0.21.2") — unlike `git_sha` this follows `--rust-binary`, so a
    /// foreign or stale binary can't be mislabeled by the checkout's HEAD.
    pub tested_version: Option<String>,
    /// `git rev-parse HEAD` when run inside a checkout. Describes the
    /// harness source tree, NOT necessarily the tested binary.
    pub git_sha: Option<String>,
    /// `rustc --version` output (the toolchain on PATH, not necessarily
    /// the one that built the tested binary).
    pub rustc: Option<String>,
    /// mihomo release tag, exported as `MIHOMO_VERSION` by bench.sh.
    pub mihomo_version: Option<String>,
    /// e.g. "linux-x86_64", "macos-aarch64".
    pub platform: String,
    /// Steady-state duration per workload as *invoked*. Contrast with
    /// `conn_rate.duration_secs`, which is the *measured* elapsed time.
    pub duration_secs: u64,
}

/// One server-inbound pair measurement: exactly one `64 MB x 1` bulk
/// sample and the 200-iteration latency series. Serialized under the
/// flattened `rust_server_*`/`go_server_*` keys with the existing field
/// names — no synthetic RSS, conn-rate, binary-size or DNS fields.
#[derive(Debug, serde::Serialize)]
pub struct ServerInboundResult {
    pub throughput: [ThroughputResult; 1],
    pub latency: LatencyResult,
}

#[derive(Debug, serde::Serialize)]
pub struct ComparisonReport {
    pub meta: BenchMeta,
    /// `None` on a `--only proxied` run (the direct leg is skipped).
    pub rust: Option<BenchmarkResults>,
    /// W1–W3 through the proxied outbound chain (#558) — present only when
    /// `--proxy-config` + `--singbox-binary` were provided.
    pub rust_proxied: Option<BenchmarkResults>,
    pub go: Option<BenchmarkResults>,
    /// mihomo through the same proxied chain — the YAML shape is shared,
    /// so `config-bench-vless.yaml` runs on both binaries.
    pub go_proxied: Option<BenchmarkResults>,
    /// Server-inbound matrix legs, flattened to top-level
    /// `rust_server_<slug>`/`go_server_<slug>` keys. Empty unless the
    /// matrix was requested (`--server-inbound`/`--only server-inbound`),
    /// in which case exactly the ten table keys are present — a partial
    /// matrix fails the run before any report is written.
    #[serde(flatten)]
    pub server_inbound: BTreeMap<String, ServerInboundResult>,
}

fn fmt_dns_rows(rust: Option<&DnsResult>, go: Option<&DnsResult>) -> String {
    match (rust, go) {
        (Some(r), Some(g)) => format!(
            "| DNS QPS | {:.0} | {:.0} | {} |\n| DNS p99 latency | {:.0} µs | {:.0} µs | {} |\n",
            g.qps,
            r.qps,
            fmt_delta(r.qps, g.qps, true),
            g.p99_us,
            r.p99_us,
            fmt_delta(r.p99_us, g.p99_us, false),
        ),
        (Some(r), None) => format!(
            "| DNS QPS | N/A | {:.0} | N/A |\n| DNS p99 latency | N/A | {:.0} µs | N/A |\n",
            r.qps, r.p99_us,
        ),
        (None, Some(g)) => format!(
            "| DNS QPS | {:.0} | N/A | N/A |\n| DNS p99 latency | {:.0} µs | N/A | N/A |\n",
            g.qps, g.p99_us,
        ),
        _ => String::new(),
    }
}

fn fmt_dns_rows_rust_only(rust: Option<&DnsResult>) -> String {
    match rust {
        Some(r) => format!(
            "| DNS QPS | {:.0} |\n| DNS p99 latency | {:.0} µs |\n",
            r.qps, r.p99_us,
        ),
        None => String::new(),
    }
}

fn fmt_bytes(b: u64) -> String {
    let mb = b as f64 / (1024.0 * 1024.0);
    format!("{mb:.1} MB")
}

fn fmt_delta(rust: f64, go: f64, _higher_is_better: bool) -> String {
    if go == 0.0 {
        return "N/A".to_string();
    }
    let pct = ((rust - go) / go) * 100.0;
    let sign = if pct > 0.0 { "+" } else { "" };
    format!("{sign}{pct:.0}%")
}

fn fmt_meta_line(meta: &BenchMeta) -> String {
    let sha = meta
        .git_sha
        .as_deref()
        .map_or_else(String::new, |s| format!(" `{}`", s.get(..10).unwrap_or(s)));
    let rustc = meta
        .rustc
        .as_deref()
        .map_or_else(String::new, |s| format!(" · {s}"));
    let mihomo = meta
        .mihomo_version
        .as_deref()
        .map_or_else(String::new, |s| format!(" · mihomo {s}"));
    // Prefer the tested binary's own `-v` report; fall back to the
    // harness's package version (equal whenever they share a build).
    let tested = meta
        .tested_version
        .as_deref()
        .map_or(meta.meow_version.as_str(), |s| {
            s.strip_prefix("Meow Meta ").unwrap_or(s)
        });
    format!("meow-rs {tested}{sha}{rustc}{mihomo}")
}

/// One per-leg table: `rust` (or the single side) vs optional `go`.
/// `heading` distinguishes the direct path from a proxied chain.
fn render_leg(r: &BenchmarkResults, g: Option<&BenchmarkResults>, heading: &str) -> String {
    // `None` when a `--only` run skipped throughput entirely.
    let tp_1mb = r.throughput.iter().find(|t| t.label.starts_with("1 MB"));
    let headline_tp = r
        .throughput
        .iter()
        .find(|t| t.label.starts_with("64 MB"))
        .or_else(|| r.throughput.last());
    let gbps = |t: Option<&ThroughputResult>| {
        t.map_or_else(|| "N/A".to_string(), |t| format!("{:.2} Gbps", t.gbps))
    };
    let rust_tp_str = gbps(headline_tp);
    let us = |v: Option<f64>| v.map_or_else(|| "N/A".to_string(), |v| format!("{v:.0} us"));
    let num = |v: Option<f64>| v.map_or_else(|| "N/A".to_string(), |v| format!("{v:.0}"));
    let lat_p50 = r.latency.as_ref().map(|l| l.p50_us);
    let lat_p95 = r.latency.as_ref().map(|l| l.p95_us);
    let lat_p99 = r.latency.as_ref().map(|l| l.p99_us);
    let cr = r.conn_rate.as_ref().map(|c| c.connections_per_sec);

    if let Some(g) = g {
        let go_tp_1mb = g.throughput.iter().find(|t| t.label.starts_with("1 MB"));
        let go_tp = g
            .throughput
            .iter()
            .find(|t| t.label.starts_with("64 MB"))
            .or_else(|| g.throughput.last());
        let go_tp_str = gbps(go_tp);
        let tp_delta = match (headline_tp, go_tp) {
            (Some(rt), Some(gt)) => fmt_delta(rt.gbps, gt.gbps, true),
            _ => "N/A".to_string(),
        };
        let tp_1mb_row = if tp_1mb.is_some() || go_tp_1mb.is_some() {
            let delta_1mb = match (tp_1mb, go_tp_1mb) {
                (Some(rt), Some(gt)) => fmt_delta(rt.gbps, gt.gbps, true),
                _ => "N/A".to_string(),
            };
            format!(
                "| TCP throughput (1 MB x 10) | {} | {} | {} |\n",
                gbps(go_tp_1mb),
                gbps(tp_1mb),
                delta_1mb,
            )
        } else {
            String::new()
        };
        let go_lat_p50 = g.latency.as_ref().map(|l| l.p50_us);
        let go_lat_p95 = g.latency.as_ref().map(|l| l.p95_us);
        let go_lat_p99 = g.latency.as_ref().map(|l| l.p99_us);
        let go_cr = g.conn_rate.as_ref().map(|c| c.connections_per_sec);
        let delta = |a: Option<f64>, b: Option<f64>, hib: bool| match (a, b) {
            (Some(a), Some(b)) => fmt_delta(a, b, hib),
            _ => "N/A".to_string(),
        };

        format!(
            r#"{heading}

| Metric | mihomo (Go) | meow-rs | Delta |
|--------|-------------|-------------|-------|
| Binary size (stripped) | {} | {} | {} |
| RSS idle | {} | {} | {} |
| RSS under load | {} | {} | {} |
{}| TCP throughput (64 MB) | {} | {} | {} |
| Latency p50 | {} | {} | {} |
| Latency p95 | {} | {} | {} |
| Latency p99 | {} | {} | {} |
| Connections/sec | {} | {} | {} |
{}"#,
            fmt_bytes(g.binary_size_bytes),
            fmt_bytes(r.binary_size_bytes),
            fmt_delta(
                r.binary_size_bytes as f64,
                g.binary_size_bytes as f64,
                false
            ),
            fmt_bytes(g.rss_idle_bytes),
            fmt_bytes(r.rss_idle_bytes),
            fmt_delta(r.rss_idle_bytes as f64, g.rss_idle_bytes as f64, false),
            fmt_bytes(g.rss_load_bytes),
            fmt_bytes(r.rss_load_bytes),
            fmt_delta(r.rss_load_bytes as f64, g.rss_load_bytes as f64, false),
            tp_1mb_row,
            go_tp_str,
            rust_tp_str,
            tp_delta,
            us(go_lat_p50),
            us(lat_p50),
            delta(lat_p50, go_lat_p50, false),
            us(go_lat_p95),
            us(lat_p95),
            delta(lat_p95, go_lat_p95, false),
            us(go_lat_p99),
            us(lat_p99),
            delta(lat_p99, go_lat_p99, false),
            num(go_cr),
            num(cr),
            delta(cr, go_cr, true),
            fmt_dns_rows(r.dns.as_ref(), g.dns.as_ref()),
        )
    } else {
        let tp_1mb_row = tp_1mb.map_or_else(String::new, |t| {
            format!("| TCP throughput (1 MB x 10) | {:.2} Gbps |\n", t.gbps)
        });
        format!(
            r#"{heading}

| Metric | meow-rs |
|--------|-------------|
| Binary size (stripped) | {} |
| RSS idle | {} |
| RSS under load | {} |
{}| TCP throughput (64 MB) | {} |
| Latency p50 | {} |
| Latency p95 | {} |
| Latency p99 | {} |
| Connections/sec | {} |
{}"#,
            fmt_bytes(r.binary_size_bytes),
            fmt_bytes(r.rss_idle_bytes),
            fmt_bytes(r.rss_load_bytes),
            tp_1mb_row,
            rust_tp_str,
            us(lat_p50),
            us(lat_p95),
            us(lat_p99),
            num(cr),
            fmt_dns_rows_rust_only(r.dns.as_ref()),
        )
    }
}

pub fn render_markdown(report: &ComparisonReport) -> String {
    let mut out = format!(
        "## Benchmarks\n\nMeasured on {}, loopback (`127.0.0.1`). Run with `bash bench.sh`.\n\n{}\n",
        report.meta.platform,
        fmt_meta_line(&report.meta),
    );
    if let Some(r) = &report.rust {
        out.push_str(&render_leg(
            r,
            report.go.as_ref(),
            "### Direct (`mode: direct`, mixed listener)",
        ));
    }
    if let Some(r) = &report.rust_proxied {
        out.push_str(&render_leg(
            r,
            report.go_proxied.as_ref(),
            "### Proxied (SOCKS5 → VLESS adapter → sing-box → echo)",
        ));
    }
    out.push_str(&crate::bench_server_inbound::render_server_inbound_table(
        &report.server_inbound,
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench_latency::LatencyResult;
    use crate::bench_throughput::ThroughputResult;

    fn meta() -> BenchMeta {
        BenchMeta {
            meow_version: "0.30.0".to_string(),
            tested_version: None,
            git_sha: None,
            rustc: None,
            mihomo_version: None,
            platform: "linux-x86_64".to_string(),
            duration_secs: 30,
        }
    }

    fn sample_result() -> ServerInboundResult {
        ServerInboundResult {
            throughput: [ThroughputResult {
                label: "64 MB x 1".to_string(),
                total_bytes: 134217728,
                elapsed_secs: 0.5,
                gbps: 2.5,
            }],
            latency: LatencyResult {
                iterations: 200,
                p50_us: 100.0,
                p95_us: 150.0,
                p99_us: 200.0,
                min_us: 90.0,
                max_us: 300.0,
            },
        }
    }

    fn empty_report() -> ComparisonReport {
        ComparisonReport {
            meta: meta(),
            rust: None,
            rust_proxied: None,
            go: None,
            go_proxied: None,
            server_inbound: BTreeMap::new(),
        }
    }

    #[test]
    fn server_inbound_keys_are_absent_when_not_requested() {
        let json = serde_json::to_value(empty_report()).expect("report serializes");
        let obj = json.as_object().expect("report is an object");
        for key in obj.keys() {
            assert!(
                !key.contains("server_"),
                "unexpected server-inbound key {key} in an unrequested report"
            );
        }
        // The direct/proxied legs stay present-but-null.
        for key in ["rust", "rust_proxied", "go", "go_proxied"] {
            assert_eq!(json.get(key), Some(&serde_json::Value::Null));
        }
    }

    #[test]
    fn server_inbound_keys_serialize_in_the_documented_shape() {
        let mut report = empty_report();
        report
            .server_inbound
            .insert("rust_server_anytls".to_string(), sample_result());
        let json = serde_json::to_value(report).expect("report serializes");

        // Flattened: the key sits at the top level of the report object.
        let leg = json
            .get("rust_server_anytls")
            .expect("flattened rust_server_anytls key");
        let tp = leg
            .get("throughput")
            .and_then(serde_json::Value::as_array)
            .expect("throughput array");
        assert_eq!(tp.len(), 1, "exactly one bulk sample");
        assert_eq!(tp[0].get("label"), Some(&serde_json::json!("64 MB x 1")));
        assert_eq!(
            tp[0].get("total_bytes"),
            Some(&serde_json::json!(134217728))
        );
        assert!(tp[0].get("elapsed_secs").is_some());
        assert!(tp[0].get("gbps").is_some());

        let latency = leg.get("latency").expect("latency object");
        for field in [
            "iterations",
            "p50_us",
            "p95_us",
            "p99_us",
            "min_us",
            "max_us",
        ] {
            assert!(latency.get(field).is_some(), "latency missing {field}");
        }
        assert_eq!(latency.get("iterations"), Some(&serde_json::json!(200)));

        // No synthetic fields on the leg.
        for absent in ["rss_idle_bytes", "conn_rate", "binary_size_bytes", "dns"] {
            assert!(leg.get(absent).is_none(), "leg must not carry {absent}");
        }
    }

    #[test]
    fn markdown_has_three_rows_per_slug_in_matrix_order() {
        let mut report = empty_report();
        for slug in [
            "anytls",
            "vless_vision_tls",
            "vless_vision_reality",
            "ss_over_anytls",
            "ss_over_vless_vision_reality",
        ] {
            report
                .server_inbound
                .insert(format!("rust_server_{slug}"), sample_result());
            report
                .server_inbound
                .insert(format!("go_server_{slug}"), sample_result());
        }
        let md = render_markdown(&report);
        let mut last_pos = 0;
        for slug in [
            "anytls",
            "vless_vision_tls",
            "vless_vision_reality",
            "ss_over_anytls",
            "ss_over_vless_vision_reality",
        ] {
            for row in ["throughput (64 MB x 1)", "latency p50", "latency p99"] {
                let needle = format!("| {slug} {row} |");
                let pos = md
                    .find(&needle)
                    .unwrap_or_else(|| panic!("missing row {needle}"));
                assert!(
                    pos > last_pos || last_pos == 0,
                    "matrix order broken at {needle}"
                );
                last_pos = pos;
            }
        }
    }

    #[test]
    fn render_leg_includes_1mb_throughput_and_p95_latency() {
        let make_leg = |target: &str, gbps_1mb: Option<f64>, gbps_64mb: f64, p95: f64| {
            let mut throughput = Vec::new();
            if let Some(g) = gbps_1mb {
                throughput.push(ThroughputResult {
                    label: "1 MB x 10".to_string(),
                    total_bytes: 20_971_520,
                    elapsed_secs: 0.1,
                    gbps: g,
                });
            }
            throughput.push(ThroughputResult {
                label: "64 MB x 1".to_string(),
                total_bytes: 134_217_728,
                elapsed_secs: 0.5,
                gbps: gbps_64mb,
            });
            BenchmarkResults {
                target: target.to_string(),
                binary_size_bytes: 20 * 1024 * 1024,
                rss_idle_bytes: 18 * 1024 * 1024,
                rss_load_bytes: 40 * 1024 * 1024,
                throughput,
                latency: Some(LatencyResult {
                    iterations: 200,
                    p50_us: 100.0,
                    p95_us: p95,
                    p99_us: 200.0,
                    min_us: 90.0,
                    max_us: 300.0,
                }),
                conn_rate: None,
                dns: None,
            }
        };

        let mut report = empty_report();
        report.rust = Some(make_leg("rust", Some(8.0), 10.0, 150.0));
        report.go = Some(make_leg("go", Some(10.0), 10.0, 120.0));
        let md = render_markdown(&report);
        assert!(
            md.contains("| TCP throughput (1 MB x 10) | 10.00 Gbps | 8.00 Gbps | -20% |"),
            "missing 1 MB x 10 dual-side row:\n{md}"
        );
        assert!(
            md.contains("| Latency p95 | 120 us | 150 us | +25% |"),
            "missing Latency p95 dual-side row:\n{md}"
        );

        let mut rust_only = empty_report();
        rust_only.rust = Some(make_leg("rust", Some(6.25), 7.52, 180.0));
        let md_only = render_markdown(&rust_only);
        assert!(
            md_only.contains("| TCP throughput (1 MB x 10) | 6.25 Gbps |"),
            "missing 1 MB x 10 rust-only row:\n{md_only}"
        );
        assert!(
            md_only.contains("| Latency p95 | 180 us |"),
            "missing Latency p95 rust-only row:\n{md_only}"
        );

        let mut without_1mb = empty_report();
        without_1mb.rust = Some(make_leg("rust", None, 9.0, 140.0));
        let md_no_1mb = render_markdown(&without_1mb);
        assert!(
            !md_no_1mb.contains("1 MB x 10"),
            "1 MB x 10 row should be omitted when absent:\n{md_no_1mb}"
        );
    }
}
