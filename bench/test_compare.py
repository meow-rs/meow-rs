#!/usr/bin/env python3
"""Stdlib unittest coverage for bench/compare.py."""

import json
import math
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
COMPARE = ROOT / "bench" / "compare.py"

NEUTRAL = {
    "conn_rate": 1000.0,
    "p50": 100.0,
    "p99": 200.0,
    "rss_idle": 10000.0,
    "rss_load": 20000.0,
    "gbps": 10.0,
}

SIDECAR_NEUTRAL = {
    "idle": {"bytes_per_idle_conn": 100.0},
    "steady": {"median_bytes_per_conn": 200.0, "p95_bytes_per_conn": 220.0},
    "reload": {
        "mean_reload_ms": 5.0,
        "p95_reload_ms": 10.0,
        "pre_reload_conns_per_sec": 100.0,
        "post_reload_conns_per_sec": 100.0,
        "reloads_attempted": 10,
        "reloads_ok": 10,
        "post_reload_errors": 0,
        "datapath_verify_failures": 0,
    },
}


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


SERVER_INBOUND_SLUGS = [
    "anytls",
    "vless_vision_tls",
    "vless_vision_reality",
    "ss_over_anytls",
    "ss_over_vless_vision_reality",
]

INBOUND_NEUTRAL = {"p50": 100.0, "p99": 200.0, "gbps": 10.0}


def server_inbound_doc(
    p50=INBOUND_NEUTRAL["p50"],
    p99=INBOUND_NEUTRAL["p99"],
    gbps=INBOUND_NEUTRAL["gbps"],
    *,
    go_p50=None,
    go_p99=None,
    go_gbps=None,
):
    """The ten flattened server-inbound matrix keys in measured shape."""
    doc = {}
    for slug in SERVER_INBOUND_SLUGS:
        for side in ("rust", "go"):
            side_p50 = p50 if side == "rust" or go_p50 is None else go_p50
            side_p99 = p99 if side == "rust" or go_p99 is None else go_p99
            side_gbps = gbps if side == "rust" or go_gbps is None else go_gbps
            doc[f"{side}_server_{slug}"] = {
                "throughput": [
                    {
                        "label": "64 MB x 1",
                        "total_bytes": 134217728,
                        "elapsed_secs": 1.0,
                        "gbps": side_gbps,
                    }
                ],
                "latency": {
                    "iterations": 200,
                    "p50_us": side_p50,
                    "p95_us": 150.0,
                    "p99_us": side_p99,
                    "min_us": 90.0,
                    "max_us": 300.0,
                },
            }
    return doc


def results_doc(
    conn_rate=NEUTRAL["conn_rate"],
    p50=NEUTRAL["p50"],
    p99=NEUTRAL["p99"],
    rss_idle=NEUTRAL["rss_idle"],
    rss_load=NEUTRAL["rss_load"],
    gbps=NEUTRAL["gbps"],
    duration=30,
    inbound=None,
):
    def leg(target):
        return {
            "target": target,
            "rss_idle_bytes": rss_idle,
            "rss_load_bytes": rss_load,
            "throughput": [{"label": "64 MB x 1", "gbps": gbps}],
            "latency": {"p50_us": p50, "p99_us": p99},
            "conn_rate": {"connections_per_sec": conn_rate},
        }

    doc = {
        "meta": {"platform": "linux-x86_64", "duration_secs": duration},
        "rust": leg("rust"),
        "rust_proxied": leg("rust-proxied"),
    }
    if inbound is not None:
        doc.update(inbound)
    return doc


def write_run(
    directory,
    results=None,
    idle=None,
    steady=None,
    reload=None,
    malformed=(),
):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    write_json(directory / "results.json", results if results is not None else results_doc())
    sidecars = {"idle.json": idle, "steady.json": steady, "reload.json": reload}
    for filename, data in sidecars.items():
        if data is not None:
            write_json(directory / filename, data)
    for filename in malformed:
        (directory / filename).write_text("{ malformed json", encoding="utf-8")
    return directory / "results.json"


def write_neutral_run(directory, conn_rate=NEUTRAL["conn_rate"], **sidecar_overrides):
    idle = dict(SIDECAR_NEUTRAL["idle"])
    steady = dict(SIDECAR_NEUTRAL["steady"])
    reload_doc = dict(SIDECAR_NEUTRAL["reload"])
    idle.update(sidecar_overrides.get("idle", {}))
    steady.update(sidecar_overrides.get("steady", {}))
    reload_doc.update(sidecar_overrides.get("reload", {}))
    return write_run(
        directory,
        results=results_doc(conn_rate=conn_rate),
        idle=idle,
        steady=steady,
        reload=reload_doc,
    )


def run_compare(baseline, current, *extra_args, threshold="0.20"):
    cmd = [
        sys.executable,
        str(COMPARE),
        str(baseline),
        str(current),
        "--threshold",
        threshold,
        *extra_args,
    ]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def metric_entry(metric_id, label, source, path, direction, unit, median):
    return {
        "id": metric_id,
        "label": label,
        "source": source,
        "path": path,
        "direction": direction,
        "unit": unit,
        "median": median,
    }


def anchor_doc(overrides=None, duration=30, metric_definitions="meow-bench-v1", include_inbound=False):
    overrides = overrides or {}
    specs = []
    for leg, prefix in (("rust", ""), ("rust_proxied", "proxied: ")):
        specs.extend(
            [
                (
                    f"results.{leg}.conn_rate.connections_per_sec",
                    f"{prefix}conn_rate (conns/s)",
                    "results.json",
                    f"{leg}.conn_rate.connections_per_sec",
                    "higher_is_better",
                    "connections/s",
                    NEUTRAL["conn_rate"],
                ),
                (
                    f"results.{leg}.latency.p50_us",
                    f"{prefix}latency p50 (µs)",
                    "results.json",
                    f"{leg}.latency.p50_us",
                    "lower_is_better",
                    "µs",
                    NEUTRAL["p50"],
                ),
                (
                    f"results.{leg}.latency.p99_us",
                    f"{prefix}latency p99 (µs)",
                    "results.json",
                    f"{leg}.latency.p99_us",
                    "lower_is_better",
                    "µs",
                    NEUTRAL["p99"],
                ),
                (
                    f"results.{leg}.rss_idle_bytes",
                    f"{prefix}RSS idle (bytes)",
                    "results.json",
                    f"{leg}.rss_idle_bytes",
                    "lower_is_better",
                    "bytes",
                    NEUTRAL["rss_idle"],
                ),
                (
                    f"results.{leg}.rss_load_bytes",
                    f"{prefix}RSS load (bytes)",
                    "results.json",
                    f"{leg}.rss_load_bytes",
                    "lower_is_better",
                    "bytes",
                    NEUTRAL["rss_load"],
                ),
                (
                    f"results.{leg}.throughput.64mb_x1.gbps",
                    f"{prefix}throughput 64 MB x 1 (Gbps)",
                    "results.json",
                    f"{leg}.throughput[label=64 MB x 1].gbps",
                    "higher_is_better",
                    "Gbps",
                    NEUTRAL["gbps"],
                ),
            ]
        )
    if include_inbound:
        for slug in SERVER_INBOUND_SLUGS:
            key = f"rust_server_{slug}"
            prefix = f"server-inbound {slug}: "
            specs.extend(
                [
                    (
                        f"results.{key}.latency.p50_us",
                        f"{prefix}latency p50 (µs)",
                        "results.json",
                        f"{key}.latency.p50_us",
                        "lower_is_better",
                        "µs",
                        INBOUND_NEUTRAL["p50"],
                    ),
                    (
                        f"results.{key}.latency.p99_us",
                        f"{prefix}latency p99 (µs)",
                        "results.json",
                        f"{key}.latency.p99_us",
                        "lower_is_better",
                        "µs",
                        INBOUND_NEUTRAL["p99"],
                    ),
                    (
                        f"results.{key}.throughput.64mb_x1.gbps",
                        f"{prefix}throughput 64 MB x 1 (Gbps)",
                        "results.json",
                        f"{key}.throughput[label=64 MB x 1].gbps",
                        "higher_is_better",
                        "Gbps",
                        INBOUND_NEUTRAL["gbps"],
                    ),
                ]
            )
    specs.extend(
        [
            (
                "idle.bytes_per_idle_conn",
                "idle bytes/conn",
                "idle.json",
                "bytes_per_idle_conn",
                "lower_is_better",
                "bytes/conn",
                SIDECAR_NEUTRAL["idle"]["bytes_per_idle_conn"],
            ),
            (
                "steady.median_bytes_per_conn",
                "steady median bytes/conn",
                "steady.json",
                "median_bytes_per_conn",
                "lower_is_better",
                "bytes/conn",
                SIDECAR_NEUTRAL["steady"]["median_bytes_per_conn"],
            ),
            (
                "steady.p95_bytes_per_conn",
                "steady p95 bytes/conn",
                "steady.json",
                "p95_bytes_per_conn",
                "lower_is_better",
                "bytes/conn",
                SIDECAR_NEUTRAL["steady"]["p95_bytes_per_conn"],
            ),
            (
                "reload.mean_reload_ms",
                "reload mean (ms)",
                "reload.json",
                "mean_reload_ms",
                "lower_is_better",
                "ms",
                SIDECAR_NEUTRAL["reload"]["mean_reload_ms"],
            ),
            (
                "reload.p95_reload_ms",
                "reload p95 (ms)",
                "reload.json",
                "p95_reload_ms",
                "lower_is_better",
                "ms",
                SIDECAR_NEUTRAL["reload"]["p95_reload_ms"],
            ),
            (
                "reload.pre_reload_conns_per_sec",
                "reload pre rate (conns/s)",
                "reload.json",
                "pre_reload_conns_per_sec",
                "higher_is_better",
                "connections/s",
                SIDECAR_NEUTRAL["reload"]["pre_reload_conns_per_sec"],
            ),
            (
                "reload.post_reload_conns_per_sec",
                "reload post rate (conns/s)",
                "reload.json",
                "post_reload_conns_per_sec",
                "higher_is_better",
                "connections/s",
                SIDECAR_NEUTRAL["reload"]["post_reload_conns_per_sec"],
            ),
        ]
    )
    metrics = []
    for metric_id, label, source, path, direction, unit, default in specs:
        metrics.append(
            metric_entry(
                metric_id,
                label,
                source,
                path,
                direction,
                unit,
                overrides.get(metric_id, default),
            )
        )
    return {
        "schema_version": 1,
        "kind": "meow-bench-hosted-anchor",
        "compatibility": {
            "metric_definitions": metric_definitions,
            "platform": "linux-x86_64",
            "duration_secs": duration,
        },
        "provenance": {
            "runner_label": "ubuntu-latest",
            "os_arch": "linux-x86_64",
            "source_runs": [
                {"run_id": 46142254048 + i, "attempt": 1, "artifact": f"bench-daily-{46142254048 + i}-1"}
                for i in range(5)
            ],
        },
        "metrics": metrics,
    }


def write_anchor(path, **kwargs):
    write_json(path, anchor_doc(**kwargs))
    return path


class CompareTest(unittest.TestCase):
    def test_headline_medians_and_output_shape_with_five_runs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            rates = [100.0, 200.0, 300.0, 400.0, 500.0]
            for i, rate in enumerate(rates):
                write_run(history / f"run{i}", results=results_doc(conn_rate=rate))
            current = write_run(root / "current", results=results_doc(conn_rate=300.0))

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertEqual(proc.stdout.count("baseline: per-metric median over 5 previous run(s)"), 2)
            self.assertRegex(
                proc.stdout,
                r"conn_rate \(conns/s\)\s+300\.00\s+300\.00\s+\+0\.0%",
            )
            self.assertIn("proxied: conn_rate (conns/s)", proc.stdout)
            self.assertIn("PASS: no regressions beyond 20% threshold.", proc.stdout)

    def test_headline_even_sample_exact_boundary_uses_decimal_median(self):
        # The binary-float median of these samples is 4.199999999999999.
        samples = [3.8, 4.1, 4.3, 5.4]
        for current_value, expect_regression in ((5.04, False), (5.05, True)):
            with self.subTest(current_value=current_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "history"
                for i, sample in enumerate(samples):
                    write_run(history / f"run{i}", results=results_doc(p50=sample))
                current = write_run(root / "current", results=results_doc(p50=current_value))

                proc = run_compare(history, current)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                regression_lines = [
                    line for line in proc.stdout.splitlines()
                    if line.startswith("latency p50 (µs) ") and "REGRESSED" in line
                ]
                self.assertEqual(bool(regression_lines), expect_regression, proc.stdout)

    def test_headline_higher_is_better_exact_boundary_uses_decimal_median(self):
        # The binary-float median of these samples is 1000.1500000000001.
        samples = [900.0, 1000.1, 1000.2, 1100.0]
        for current_value, expect_regression in ((800.12, False), (800.11, True)):
            with self.subTest(current_value=current_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "history"
                for i, sample in enumerate(samples):
                    write_run(history / f"run{i}", results=results_doc(conn_rate=sample))
                current = write_run(root / "current", results=results_doc(conn_rate=current_value))

                proc = run_compare(history, current)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                regression_lines = [
                    line for line in proc.stdout.splitlines()
                    if line.startswith("conn_rate (conns/s) ") and "REGRESSED" in line
                ]
                self.assertEqual(bool(regression_lines), expect_regression, proc.stdout)

    def test_headline_throughput_exact_boundary_uses_decimal_median(self):
        # The binary-float median of these samples is 9.350000000000001.
        samples = [8.0, 9.3, 9.4, 10.0]
        for current_value, expect_regression in ((7.48, False), (7.47, True)):
            with self.subTest(current_value=current_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "history"
                for i, sample in enumerate(samples):
                    write_run(history / f"run{i}", results=results_doc(gbps=sample))
                current = write_run(root / "current", results=results_doc(gbps=current_value))

                proc = run_compare(history, current)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                regression_lines = [
                    line for line in proc.stdout.splitlines()
                    if line.startswith("throughput 64 MB x 1 (Gbps) ") and "REGRESSED" in line
                ]
                self.assertEqual(bool(regression_lines), expect_regression, proc.stdout)

    def test_multiple_attempts_same_run_count_once_and_use_final_attempt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            run_id = "12345"
            write_run(
                history / run_id / f"bench-daily-{run_id}-9",
                results=results_doc(conn_rate=100.0),
                idle={"bytes_per_idle_conn": 100.0},
            )
            write_run(
                history / run_id / f"bench-daily-{run_id}-10",
                results=results_doc(conn_rate=200.0),
                idle={"bytes_per_idle_conn": 100.0},
            )
            current = write_run(root / "current", results=results_doc(conn_rate=200.0))

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertEqual(proc.stdout.count("baseline: per-metric median over 1 previous run(s)"), 2)
            self.assertNotIn("median over 2 previous run(s)", proc.stdout)
            self.assertIn(
                "coverage: idle bytes/conn skipped - only 1 usable prior value(s) (need 3)",
                proc.stdout,
            )
            self.assertRegex(
                proc.stdout,
                r"conn_rate \(conns/s\)\s+200\.00\s+200\.00\s+\+0\.0%",
            )

    def test_partial_high_attempt_does_not_evict_complete_low_attempt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            run_id = "12345"
            write_run(
                history / run_id / f"bench-daily-{run_id}-9",
                results=results_doc(conn_rate=100.0),
                idle={"bytes_per_idle_conn": 100.0},
            )
            partial_high = history / run_id / f"bench-daily-{run_id}-10"
            partial_high.mkdir(parents=True)
            write_json(partial_high / "reload.json", dict(SIDECAR_NEUTRAL["reload"]))
            current = write_run(root / "current", results=results_doc(conn_rate=100.0))

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertEqual(proc.stdout.count("baseline: per-metric median over 1 previous run(s)"), 2)
            self.assertRegex(
                proc.stdout,
                r"conn_rate \(conns/s\)\s+100\.00\s+100\.00\s+\+0\.0%",
            )
            self.assertIn(
                "coverage: idle bytes/conn skipped - only 1 usable prior value(s) (need 3)",
                proc.stdout,
            )

    def test_selected_attempt_never_mixes_sidecar_from_older_attempt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            mixed_run = "12345"
            write_run(
                history / mixed_run / f"bench-daily-{mixed_run}-9",
                results=results_doc(conn_rate=100.0),
                idle={"bytes_per_idle_conn": 100.0},
            )
            write_run(
                history / mixed_run / f"bench-daily-{mixed_run}-10",
                results=results_doc(conn_rate=200.0),
            )
            for run_id in ("22345", "32345"):
                write_run(
                    history / run_id / f"bench-daily-{run_id}-1",
                    results=results_doc(conn_rate=200.0),
                    idle={"bytes_per_idle_conn": 100.0},
                )
            current = write_run(
                root / "current",
                results=results_doc(conn_rate=200.0),
                idle={"bytes_per_idle_conn": 100.0},
            )

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn(
                "coverage: idle bytes/conn skipped - only 2 usable prior value(s) (need 3)",
                proc.stdout,
            )
            self.assertNotRegex(proc.stdout, r"idle bytes/conn\s+100\.00\s+100\.00")

    def test_sidecar_higher_is_worse_exact_threshold_does_not_trigger(self):
        for current_value, expect_regression in ((120.0, False), (121.0, True)):
            with self.subTest(current_value=current_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "history"
                for i in range(3):
                    write_run(history / f"run{i}", results=results_doc(), idle={"bytes_per_idle_conn": 100.0})
                current = write_run(
                    root / "current",
                    results=results_doc(),
                    idle={"bytes_per_idle_conn": current_value},
                )

                proc = run_compare(history, current)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("idle bytes/conn", proc.stdout)
                if expect_regression:
                    self.assertRegex(proc.stdout, r"idle bytes/conn\s+100\.00\s+121\.00.*REGRESSED")
                    self.assertIn("::warning::", proc.stdout)
                else:
                    self.assertNotIn("idle bytes/conn", "\n".join(
                        line for line in proc.stdout.splitlines() if "REGRESSED" in line
                    ))

    def test_fractional_exact_rolling_boundary_uses_decimal_not_float(self):
        for current_value, expect_regression in ((120.12, False), (120.1200001001, True)):
            with self.subTest(current_value=current_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "history"
                for i in range(3):
                    write_run(history / f"run{i}", results=results_doc(), idle={"bytes_per_idle_conn": 100.1})
                current = write_run(
                    root / "current",
                    results=results_doc(),
                    idle={"bytes_per_idle_conn": current_value},
                )

                proc = run_compare(history, current)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                regression_lines = [
                    line for line in proc.stdout.splitlines()
                    if line.startswith("idle bytes/conn ") and "REGRESSED" in line
                ]
                self.assertEqual(bool(regression_lines), expect_regression, proc.stdout)

    def test_sidecar_even_sample_exact_boundary_uses_decimal_median(self):
        # The binary-float median of these samples is 4.199999999999999.
        samples = [3.8, 4.1, 4.3, 5.4]
        for current_value, expect_regression in ((5.04, False), (5.05, True)):
            with self.subTest(current_value=current_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "history"
                for i, sample in enumerate(samples):
                    history_reload = dict(SIDECAR_NEUTRAL["reload"])
                    history_reload["mean_reload_ms"] = sample
                    write_run(history / f"run{i}", results=results_doc(), reload=history_reload)
                current_reload = dict(SIDECAR_NEUTRAL["reload"])
                current_reload["mean_reload_ms"] = current_value
                current = write_run(root / "current", results=results_doc(), reload=current_reload)

                proc = run_compare(history, current)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                regression_lines = [
                    line for line in proc.stdout.splitlines()
                    if line.startswith("reload mean (ms) ") and "REGRESSED" in line
                ]
                self.assertEqual(bool(regression_lines), expect_regression, proc.stdout)

    def test_sidecar_higher_is_better_even_sample_exact_boundary_uses_decimal_median(self):
        # The binary-float median of these samples is 0.6000000000000001.
        samples = [0.1, 0.1, 1.1, 2.0]
        for current_value, expect_regression in ((0.48, False), (0.47, True)):
            with self.subTest(current_value=current_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "history"
                for i, sample in enumerate(samples):
                    history_reload = dict(SIDECAR_NEUTRAL["reload"])
                    history_reload["pre_reload_conns_per_sec"] = sample
                    write_run(history / f"run{i}", results=results_doc(), reload=history_reload)
                current_reload = dict(SIDECAR_NEUTRAL["reload"])
                current_reload["pre_reload_conns_per_sec"] = current_value
                current = write_run(root / "current", results=results_doc(), reload=current_reload)

                proc = run_compare(history, current)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                regression_lines = [
                    line for line in proc.stdout.splitlines()
                    if line.startswith("reload pre rate (conns/s) ") and "REGRESSED" in line
                ]
                self.assertEqual(bool(regression_lines), expect_regression, proc.stdout)

    def test_sidecar_lower_is_worse_exact_threshold_does_not_trigger(self):
        for current_value, expect_regression in ((80.0, False), (79.0, True)):
            with self.subTest(current_value=current_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "history"
                history_reload = dict(SIDECAR_NEUTRAL["reload"])
                current_reload = dict(SIDECAR_NEUTRAL["reload"])
                current_reload["pre_reload_conns_per_sec"] = current_value
                for i in range(3):
                    write_run(history / f"run{i}", results=results_doc(), reload=history_reload)
                current = write_run(root / "current", results=results_doc(), reload=current_reload)

                proc = run_compare(history, current)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                if expect_regression:
                    self.assertRegex(proc.stdout, r"reload pre rate \(conns/s\)\s+100\.00\s+79\.00.*REGRESSED")
                    self.assertIn("::warning::", proc.stdout)

    def test_sidecar_coverage_requires_three_usable_prior_values(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            write_run(history / "valid0", results=results_doc(), idle={"bytes_per_idle_conn": 100.0})
            write_run(history / "valid1", results=results_doc(), idle={"bytes_per_idle_conn": 100.0})
            write_run(history / "missing", results=results_doc())
            write_run(history / "malformed", results=results_doc(), malformed=("idle.json",))
            current = write_run(root / "current", results=results_doc(), idle={"bytes_per_idle_conn": 500.0})

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("coverage: idle bytes/conn skipped - only 2 usable prior value(s) (need 3)", proc.stdout)
            self.assertIn("PASS: no regressions", proc.stdout)

    def test_three_usable_prior_values_are_compared(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"valid{i}", results=results_doc(), idle={"bytes_per_idle_conn": 100.0})
            write_run(history / "malformed", results=results_doc(), malformed=("idle.json",))
            current = write_run(root / "current", results=results_doc(), idle={"bytes_per_idle_conn": 130.0})

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("coverage: idle bytes/conn skipped", proc.stdout)
            self.assertRegex(proc.stdout, r"idle bytes/conn\s+100\.00\s+130\.00.*REGRESSED")

    def test_regression_exits_zero_and_emits_workflow_warning(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"run{i}", results=results_doc(), idle={"bytes_per_idle_conn": 100.0})
            current = write_run(root / "current", results=results_doc(), idle={"bytes_per_idle_conn": 130.0})

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("::warning::benchmark regression", proc.stdout)
            self.assertIn("FAIL: 1 regression(s)", proc.stdout)

    def test_top_level_input_error_exits_two_without_traceback(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            missing_current = root / "missing-results.json"

            proc = run_compare(history, missing_current)

            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("error: benchmark comparison failed", proc.stderr)
            self.assertIn("FileNotFoundError", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_malformed_current_sidecar_isolated_from_headline(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"run{i}", results=results_doc(), idle={"bytes_per_idle_conn": 100.0})
            current = write_run(root / "current", results=results_doc(), malformed=("idle.json",))

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("coverage: idle bytes/conn skipped - current value unusable", proc.stdout)
            self.assertIn("malformed idle.json", proc.stdout)
            self.assertIn("PASS: no regressions", proc.stdout)

    def test_invalid_values_are_rejected_per_metric_independently(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            invalid_idle_values = [-1.0, True, math.nan]
            for i, idle_value in enumerate(invalid_idle_values):
                write_run(
                    history / f"run{i}",
                    results=results_doc(),
                    idle={"bytes_per_idle_conn": idle_value},
                    steady={"median_bytes_per_conn": 200.0, "p95_bytes_per_conn": 220.0},
                )
            current = write_run(
                root / "current",
                results=results_doc(),
                idle={"bytes_per_idle_conn": 500.0},
                steady={"median_bytes_per_conn": 500.0, "p95_bytes_per_conn": 220.0},
            )

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("coverage: idle bytes/conn skipped - only 0 usable prior value(s) (need 3)", proc.stdout)
            self.assertRegex(proc.stdout, r"steady median bytes/conn\s+200\.00\s+500\.00.*REGRESSED")

    def test_huge_json_integer_is_rejected_in_rolling_history(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            huge = 10**400
            for i in range(3):
                write_run(history / f"run{i}", results=results_doc(), idle={"bytes_per_idle_conn": huge})
            current = write_run(root / "current", results=results_doc(), idle={"bytes_per_idle_conn": 100.0})

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("coverage: idle bytes/conn skipped - only 0 usable prior value(s) (need 3)", proc.stdout)
            self.assertNotIn("Traceback", proc.stderr)

    def test_zero_current_rate_is_usable(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"run{i}", results=results_doc(), reload=SIDECAR_NEUTRAL["reload"])
            current_reload = dict(SIDECAR_NEUTRAL["reload"])
            current_reload["pre_reload_conns_per_sec"] = 0.0
            current = write_run(root / "current", results=results_doc(), reload=current_reload)

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertRegex(proc.stdout, r"reload pre rate \(conns/s\)\s+100\.00\s+0\.00.*REGRESSED")

    def test_zero_reference_is_skipped_with_coverage_message(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            zero_reload = dict(SIDECAR_NEUTRAL["reload"])
            zero_reload["pre_reload_conns_per_sec"] = 0.0
            for i in range(3):
                write_run(history / f"run{i}", results=results_doc(), reload=zero_reload)
            current = write_run(root / "current", results=results_doc(), reload=SIDECAR_NEUTRAL["reload"])

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("coverage: reload pre rate (conns/s) skipped - zero reference median", proc.stdout)

    def test_sidecar_rolling_threshold_stays_20_with_lower_headline_threshold(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"run{i}", results=results_doc(), idle={"bytes_per_idle_conn": 100.0})
            current = write_run(root / "current", results=results_doc(), idle={"bytes_per_idle_conn": 110.0})

            proc = run_compare(history, current, threshold="0.05")

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertRegex(proc.stdout, r"idle bytes/conn\s+100\.00\s+110\.00\s+\+10\.0%\s+ok")
            self.assertIn("PASS: no regressions beyond rolling thresholds (headline 5%, sidecar 20%).", proc.stdout)

    def test_gradual_drift_anchor_line_when_rolling_is_quiet(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i, idle_value in enumerate([110.0, 112.0, 114.0, 116.0, 118.0]):
                write_neutral_run(history / f"run{i}", idle={"bytes_per_idle_conn": idle_value})
            current = write_neutral_run(root / "current", idle={"bytes_per_idle_conn": 120.0})
            anchor = write_anchor(root / "anchor.json")

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor drift: idle bytes/conn current=120.00 anchor=100.00 change=+20.0%", proc.stdout)
            self.assertIn("threshold 10%", proc.stdout)
            self.assertIn("PASS: no regressions", proc.stdout)
            self.assertNotIn("::warning", proc.stdout)
            self.assertNotIn("::error", proc.stdout)

    def test_anchor_cold_start_without_history(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            current = write_neutral_run(root / "current")
            anchor = write_anchor(root / "anchor.json")

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor: compared 19 metric(s); no drift beyond thresholds", proc.stdout)
            self.assertNotIn("anchor drift:", proc.stdout)
            self.assertIn("coverage: idle bytes/conn skipped - only 0 usable prior value(s) (need 3)", proc.stdout)

    def test_anchor_covers_headline_metrics_and_direction(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_neutral_run(history / f"run{i}", conn_rate=79.0)
            current = write_neutral_run(root / "current", conn_rate=79.0)
            anchor = write_anchor(root / "anchor.json")

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor drift: conn_rate (conns/s) current=79.00 anchor=1000.00 change=-92.1%", proc.stdout)
            self.assertIn("anchor drift: proxied: conn_rate (conns/s)", proc.stdout)

    def test_anchor_threshold_boundaries_are_strict(self):
        cases = [
            ("idle exact 10 percent", {"idle": {"bytes_per_idle_conn": 110.0}}, "idle bytes/conn", False),
            ("idle beyond 10 percent", {"idle": {"bytes_per_idle_conn": 111.0}}, "idle bytes/conn", True),
            ("reload latency exact 20 percent", {"reload": {"mean_reload_ms": 6.0}}, "reload mean (ms)", False),
            ("reload latency beyond 20 percent", {"reload": {"mean_reload_ms": 6.1}}, "reload mean (ms)", True),
        ]
        for case_name, sidecar_overrides, label, should_drift in cases:
            with self.subTest(case_name=case_name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "empty-history"
                history.mkdir()
                current = write_neutral_run(root / "current", **sidecar_overrides)
                anchor = write_anchor(root / "anchor.json")

                proc = run_compare(history, current, "--anchor", str(anchor))

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                drift_lines = [
                    line for line in proc.stdout.splitlines()
                    if line.startswith(f"anchor drift: {label} ")
                ]
                self.assertEqual(bool(drift_lines), should_drift, proc.stdout)

    def test_fractional_exact_anchor_boundary_uses_decimal_not_float(self):
        for current_value, should_drift in ((1.1, False), (1.1000000001, True)):
            with self.subTest(current_value=current_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                history = root / "empty-history"
                history.mkdir()
                current = write_neutral_run(
                    root / "current",
                    idle={"bytes_per_idle_conn": current_value},
                )
                anchor = write_anchor(
                    root / "anchor.json",
                    overrides={"idle.bytes_per_idle_conn": 1.0},
                )

                proc = run_compare(history, current, "--anchor", str(anchor))

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                drift_lines = [
                    line for line in proc.stdout.splitlines()
                    if line.startswith("anchor drift: idle bytes/conn ")
                ]
                self.assertEqual(bool(drift_lines), should_drift, proc.stdout)

    def test_anchor_zero_reference_is_coverage_not_crash(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            current = write_neutral_run(root / "current")
            anchor = write_anchor(
                root / "anchor.json",
                overrides={"idle.bytes_per_idle_conn": 0.0},
            )

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor coverage: idle bytes/conn skipped - zero reference median", proc.stdout)
            self.assertNotIn("anchor drift: idle bytes/conn", proc.stdout)

    def test_huge_json_integer_is_rejected_in_anchor_median(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            current = write_neutral_run(root / "current")
            anchor_data = anchor_doc()
            for entry in anchor_data["metrics"]:
                if entry["id"] == "idle.bytes_per_idle_conn":
                    entry["median"] = 10**400
            anchor = root / "anchor.json"
            write_json(anchor, anchor_data)

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor coverage: idle bytes/conn skipped - missing or invalid anchored median", proc.stdout)
            self.assertNotIn("Traceback", proc.stderr)

    def test_anchor_unit_mismatch_skips_metric_as_coverage(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            current = write_neutral_run(root / "current")
            anchor_data = anchor_doc()
            for entry in anchor_data["metrics"]:
                if entry["id"] == "idle.bytes_per_idle_conn":
                    entry["unit"] = "seconds"
            anchor = root / "anchor.json"
            write_json(anchor, anchor_data)

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor coverage: idle bytes/conn skipped - incompatible unit", proc.stdout)
            self.assertIn("anchor: compared 18 metric(s); no drift beyond thresholds", proc.stdout)

    def test_anchor_incomplete_provenance_is_coverage_not_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            current = write_neutral_run(root / "current")
            anchor_data = anchor_doc()
            anchor_data["provenance"]["source_runs"] = anchor_data["provenance"]["source_runs"][:4]
            anchor = root / "anchor.json"
            write_json(anchor, anchor_data)

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor coverage: skipped - provenance does not establish 5 distinct source runs", proc.stdout)
            self.assertNotIn("anchor drift:", proc.stdout)

    def test_malformed_anchor_is_plain_text_and_rolling_still_runs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_neutral_run(history / f"run{i}")
            current = write_neutral_run(root / "current")
            anchor = root / "anchor.json"
            anchor.write_text("{ malformed anchor", encoding="utf-8")

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor: skipped - could not load", proc.stdout)
            self.assertIn("PASS: no regressions", proc.stdout)
            self.assertNotIn("::warning", proc.stdout)

    def test_incompatible_anchor_is_plain_text(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            history.mkdir()
            current = write_neutral_run(root / "current")
            anchor = write_anchor(root / "anchor.json", duration=10)

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor: skipped - incompatible benchmark settings", proc.stdout)
            self.assertNotIn("anchor drift:", proc.stdout)

    def test_reload_correctness_counters_do_not_affect_performance_compare(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_neutral_run(history / f"run{i}")
            bad_correctness_reload = dict(SIDECAR_NEUTRAL["reload"])
            bad_correctness_reload.update(
                {
                    "reloads_ok": 8,
                    "post_reload_errors": 7,
                    "datapath_verify_failures": 2,
                }
            )
            current = write_neutral_run(root / "current", reload=bad_correctness_reload)

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("PASS: no regressions", proc.stdout)

    def test_inbound_rolling_median_ignores_runs_without_the_key(self):
        # Mixed old/new history: the three old runs predate the matrix and
        # carry no rust_server_* keys. The usable priors are exactly the two
        # new runs (p50 100/300 -> median 200); diluting the missing keys
        # into the sample would produce a different (here zero) baseline.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"old{i}", results=results_doc())
            write_run(history / "new0", results=results_doc(inbound=server_inbound_doc(p50=100.0)))
            write_run(history / "new1", results=results_doc(inbound=server_inbound_doc(p50=300.0)))
            current = write_run(root / "current", results=results_doc(inbound=server_inbound_doc(p50=200.0)))

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertRegex(
                proc.stdout,
                r"server-inbound anytls: latency p50 \(µs\)\s+200\.00\s+200\.00\s+\+0\.0%",
            )

    def test_inbound_rolling_three_rows_per_leg_no_go_or_sidecar_duplication(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"run{i}", results=results_doc(inbound=server_inbound_doc()))
            current = write_run(root / "current", results=results_doc(inbound=server_inbound_doc()))

            proc = run_compare(history, current)

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            rows = [
                line for line in proc.stdout.splitlines()
                if re.search(r"\s(ok|REGRESSED)( <-- REGRESSION)?$", line)
            ]
            # rust + rust_proxied: 6 rows each; 5 server-inbound legs x
            # (latency p50, latency p99, throughput) = 15; no sidecars in
            # the fixture. Nothing else may appear.
            self.assertEqual(len(rows), 27, proc.stdout)
            for slug in SERVER_INBOUND_SLUGS:
                leg_rows = [line for line in rows if line.startswith(f"server-inbound {slug}: ")]
                self.assertEqual(len(leg_rows), 3, proc.stdout)
                self.assertTrue(any("latency p50" in line for line in leg_rows), proc.stdout)
                self.assertTrue(any("latency p99" in line for line in leg_rows), proc.stdout)
                self.assertTrue(any("throughput 64 MB x 1" in line for line in leg_rows), proc.stdout)
            self.assertNotIn("go_server", proc.stdout)
            self.assertNotIn("server-inbound anytls: conn_rate", proc.stdout)
            self.assertNotIn("server-inbound anytls: RSS", proc.stdout)

    def test_inbound_rolling_threshold_boundary_both_directions(self):
        # Exact 20% is not a regression in either direction; a hair past it
        # is, for latency deterioration (rise) and throughput deterioration
        # (drop) alike.
        cases = [
            ("latency exact boundary", {"p50": 100.0}, {"p50": 120.0}, "latency p50", False),
            ("latency past boundary", {"p50": 100.0}, {"p50": 120.0000001}, "latency p50", True),
            ("throughput exact boundary", {"gbps": 10.0}, {"gbps": 8.0}, "throughput 64 MB x 1", False),
            ("throughput past boundary", {"gbps": 10.0}, {"gbps": 7.99}, "throughput 64 MB x 1", True),
        ]
        for case_name, base_kwargs, curr_kwargs, label, expect_regression in cases:
            with self.subTest(case_name=case_name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                baseline = root / "baseline.json"
                write_json(baseline, results_doc(inbound=server_inbound_doc(**base_kwargs)))
                current = write_run(
                    root / "current",
                    results=results_doc(
                        inbound=server_inbound_doc(
                            **curr_kwargs,
                            go_p50=base_kwargs.get("p50", INBOUND_NEUTRAL["p50"]),
                            go_p99=base_kwargs.get("p99", INBOUND_NEUTRAL["p99"]),
                            go_gbps=base_kwargs.get("gbps", INBOUND_NEUTRAL["gbps"]),
                        )
                    ),
                )

                proc = run_compare(baseline, current)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                regression_lines = [
                    line for line in proc.stdout.splitlines()
                    if line.startswith(f"server-inbound anytls: {label}") and "REGRESSED" in line
                ]
                self.assertEqual(bool(regression_lines), expect_regression, proc.stdout)
                if expect_regression:
                    self.assertIn("::warning::benchmark regression", proc.stdout)
                else:
                    self.assertNotIn("::warning", proc.stdout)

    def test_inbound_old_anchor_reports_new_ids_missing_and_compares_original_rows(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            current = write_neutral_run(root / "current")
            # A current run that does carry the matrix keys still cannot
            # anchor-compare them: the committed v1 anchor has no entries.
            current_doc = json.loads(current.read_text(encoding="utf-8"))
            current_doc.update(server_inbound_doc())
            write_json(current, current_doc)
            anchor = write_anchor(root / "anchor.json")

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor: compared 19 metric(s); no drift beyond thresholds", proc.stdout)
            missing_lines = [
                line for line in proc.stdout.splitlines()
                if "missing metric entry" in line
            ]
            self.assertEqual(len(missing_lines), 15, proc.stdout)
            self.assertIn(
                "anchor coverage: server-inbound anytls: latency p50 (µs) skipped - missing metric entry",
                proc.stdout,
            )
            self.assertIn(
                "anchor coverage: server-inbound ss_over_vless_vision_reality: throughput 64 MB x 1 (Gbps) skipped - missing metric entry",
                proc.stdout,
            )
            self.assertNotIn("anchor drift:", proc.stdout)

    def test_inbound_synthetic_anchor_with_new_ids_extracts_and_compares(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            current = write_neutral_run(root / "current")
            current_doc = json.loads(current.read_text(encoding="utf-8"))
            current_doc.update(server_inbound_doc())
            write_json(current, current_doc)
            anchor = write_anchor(root / "anchor.json", include_inbound=True)

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            # 19 legacy rows plus the 15 new server-inbound rows.
            self.assertIn("anchor: compared 34 metric(s); no drift beyond thresholds", proc.stdout)

    def test_inbound_synthetic_anchor_drift_uses_metric_direction(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            current = write_neutral_run(root / "current")
            current_doc = json.loads(current.read_text(encoding="utf-8"))
            current_doc.update(server_inbound_doc())
            write_json(current, current_doc)
            anchor = write_anchor(
                root / "anchor.json",
                include_inbound=True,
                overrides={
                    # Latency: current 100 vs anchor 50 is +100% (worse —
                    # lower is better). Throughput: current 10 vs anchor 20
                    # is -50% (worse — higher is better).
                    "results.rust_server_anytls.latency.p50_us": 50.0,
                    "results.rust_server_ss_over_anytls.throughput.64mb_x1.gbps": 20.0,
                },
            )

            proc = run_compare(history, current, "--anchor", str(anchor))

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn(
                "anchor drift: server-inbound anytls: latency p50 (µs) current=100.00 anchor=50.00 change=+100.0%",
                proc.stdout,
            )
            self.assertIn(
                "anchor drift: server-inbound ss_over_anytls: throughput 64 MB x 1 (Gbps) current=10.00 anchor=20.00 change=-50.0%",
                proc.stdout,
            )
            self.assertIn("anchor: compared 34 metric(s); 2 drift(s) beyond thresholds", proc.stdout)

    def test_direct_only_dns_and_binary_size_metrics_compare_without_proxied_duplication(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                run_dir = history / f"bench-daily-{100 + i}-1"
                doc = results_doc()
                doc["rust"]["dns"] = {"qps": 20000.0, "p99_us": 50.0}
                doc["rust"]["binary_size_bytes"] = 20_000_000
                doc["rust_proxied"]["binary_size_bytes"] = 20_000_000
                write_run(run_dir, results=doc)
            curr_doc = results_doc()
            curr_doc["rust"]["dns"] = {"qps": 15000.0, "p99_us": 50.0}
            curr_doc["rust"]["binary_size_bytes"] = 20_000_000
            curr_doc["rust_proxied"]["binary_size_bytes"] = 20_000_000
            current = write_run(root / "current", results=curr_doc)

            proc = run_compare(history, current, "--threshold", "0.20")

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("DNS QPS", proc.stdout)
            self.assertIn("DNS p99 (µs)", proc.stdout)
            self.assertIn("binary size (bytes)", proc.stdout)
            self.assertNotIn("proxied: binary size", proc.stdout)
            self.assertIn("- DNS QPS", proc.stdout)

    def test_rust_go_ratio_and_criterion_sections_render_informational_deltas(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                run_dir = history / f"bench-daily-{200 + i}-1"
                doc = results_doc(gbps=10.0)
                doc["go"] = {
                    "throughput": [{"label": "64 MB x 1", "gbps": 10.0}],
                    "latency": {"p50_us": 100.0, "p99_us": 200.0},
                    "conn_rate": {"connections_per_sec": 1000.0},
                }
                write_run(run_dir, results=doc)
                (run_dir / "criterion.txt").write_text(
                    "ipcidr_ruleset/hit_10k  time:   [1.90 ns 2.00 ns 2.10 ns]\n"
                    "rule_scan/hit_last/200\n"
                    "                        time:   [1.90 µs 2.00 µs 2.10 µs]\n",
                    encoding="utf-8",
                )
            curr_doc = results_doc(gbps=12.0)
            curr_doc["go"] = {
                "throughput": [{"label": "64 MB x 1", "gbps": 10.0}],
                "latency": {"p50_us": 100.0, "p99_us": 200.0},
                "conn_rate": {"connections_per_sec": 1000.0},
            }
            curr_dir = root / "current"
            current = write_run(curr_dir, results=curr_doc)
            (curr_dir / "criterion.txt").write_text(
                "ipcidr_ruleset/hit_10k  time:   [1.40 ns 1.50 ns 1.60 ns]\n"
                "rule_scan/hit_last/200\n"
                "                        time:   [2.90 µs 3.00 µs 3.10 µs]\n",
                encoding="utf-8",
            )

            proc = run_compare(history, current, "--threshold", "0.20")

            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("VM-normalized Rust/Go ratio", proc.stdout)
            self.assertIn("1.00x      1.20x   +20.0%", proc.stdout)
            self.assertIn("Criterion micro-benches (informational, 2 benchmarks vs 3 prior run(s); 1 faster, 1 slower beyond 20%)", proc.stdout)
            self.assertIn("ipcidr_ruleset/hit_10k", proc.stdout)
            self.assertIn("rule_scan/hit_last/200", proc.stdout)
            # Criterion is informational and must not fail the main PASS status.
            self.assertIn("PASS: no regressions beyond 20% threshold.", proc.stdout)

    def test_slow_sku_shift_suppresses_cpu_bound_false_alarms_but_keeps_rss_and_ratio_regressions(self):
        def paired_doc(scale=1.0, rust_proxied_gbps_mult=1.0, rust_rss_load_mult=1.0):
            # scale > 1.0 simulates a slower runner CPU SKU.
            def make_leg(target, gbps_mult=1.0, rss_mult=1.0):
                return {
                    "target": target,
                    "rss_idle_bytes": 10000.0,
                    "rss_load_bytes": 20000.0 * rss_mult,
                    "throughput": [
                        {"label": "1 MB x 10", "gbps": (8.0 / scale) * gbps_mult},
                        {"label": "64 MB x 1", "gbps": (10.0 / scale) * gbps_mult},
                    ],
                    "latency": {"p50_us": 100.0 * scale, "p99_us": 200.0 * scale},
                    "conn_rate": {"connections_per_sec": 1000.0 / scale},
                    "dns": {"qps": 20000.0 / scale, "p99_us": 50.0 * scale},
                }

            return {
                "meta": {"platform": "linux-x86_64", "duration_secs": 30},
                "rust": make_leg("rust", rss_mult=rust_rss_load_mult),
                "go": make_leg("go"),
                "rust_proxied": make_leg("rust-proxied", gbps_mult=rust_proxied_gbps_mult),
                "go_proxied": make_leg("go-proxied"),
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"bench-daily-{300 + i}-1", results=paired_doc(scale=1.0))

            curr_pure = write_run(root / "curr_pure", results=paired_doc(scale=1.35))
            proc = run_compare(history, curr_pure, "--threshold", "0.20")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("runner SKU: Go reference slowed 1.35x", proc.stdout)
            self.assertIn("SKU-DRIFT (R/G ok)", proc.stdout)
            self.assertIn("PASS: no regressions beyond 20% threshold.", proc.stdout)
            self.assertNotIn("::warning", proc.stdout)
            self.assertIn("throughput 1 MB x 10", proc.stdout)

            curr_mixed = write_run(
                root / "curr_mixed",
                results=paired_doc(scale=1.35, rust_proxied_gbps_mult=0.70, rust_rss_load_mult=1.30),
            )
            proc2 = run_compare(history, curr_mixed, "--threshold", "0.20")
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("FAIL: 2 regression(s) beyond 20% threshold:", proc2.stdout)
            self.assertIn("  - RSS load (bytes)", proc2.stdout)
            self.assertIn("  - proxied: throughput 64 MB x 1", proc2.stdout)
            self.assertIn("::warning::benchmark regression", proc2.stdout)

    def test_fast_sku_shift_catches_hidden_rust_regression_via_ratio(self):
        def paired_doc(go_scale=1.0, rust_scale=1.0, rust_tp_override=None):
            def make_leg(target, scale, tp_override=None):
                return {
                    "target": target,
                    "rss_idle_bytes": 10000.0,
                    "rss_load_bytes": 20000.0,
                    "throughput": [{"label": "64 MB x 1", "gbps": tp_override if tp_override is not None else 10.0 / scale}],
                    "latency": {"p50_us": 100.0 * scale, "p99_us": 200.0 * scale},
                    "conn_rate": {"connections_per_sec": 1000.0 / scale},
                }

            return {
                "meta": {"platform": "linux-x86_64", "duration_secs": 30},
                "rust": make_leg("rust", rust_scale, tp_override=rust_tp_override),
                "go": make_leg("go", go_scale),
                "rust_proxied": make_leg("rust-proxied", rust_scale),
                "go_proxied": make_leg("go-proxied", go_scale),
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"bench-daily-{400 + i}-1", results=paired_doc())

            curr = write_run(
                root / "current",
                results=paired_doc(go_scale=0.70, rust_scale=0.70, rust_tp_override=10.0),
            )
            proc = run_compare(history, curr, "--threshold", "0.20")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("runner SKU: Go reference sped up 0.70x", proc.stdout)
            self.assertIn("REGRESSED (R/G) <-- REGRESSION", proc.stdout)
            self.assertIn("  - throughput 64 MB x 1 (R/G)", proc.stdout)
            self.assertIn("::warning::benchmark regression", proc.stdout)

    def test_fast_sku_heterogeneous_metric_drift_uses_ratio_gating(self):
        # Heterogeneous runner: faster overall (median Go 0.80x) on bulk/conn_rate,
        # but slower on a specific metric (DNS p99) for both Go and Rust.
        def paired_doc(scale=1.0, go_dns_p99=50.0, rust_dns_p99=50.0):
            def make_leg(target, dns_p99):
                return {
                    "target": target,
                    "rss_idle_bytes": 10000.0,
                    "rss_load_bytes": 20000.0,
                    "throughput": [{"label": "64 MB x 1", "gbps": 10.0 / scale}],
                    "latency": {"p50_us": 100.0 * scale, "p99_us": 200.0 * scale},
                    "conn_rate": {"connections_per_sec": 1000.0 / scale},
                    "dns": {"qps": 20000.0 / scale, "p99_us": dns_p99},
                }

            return {
                "meta": {"platform": "linux-x86_64", "duration_secs": 30},
                "rust": make_leg("rust", rust_dns_p99),
                "go": make_leg("go", go_dns_p99),
                "rust_proxied": make_leg("rust-proxied", rust_dns_p99),
                "go_proxied": make_leg("go-proxied", go_dns_p99),
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"bench-daily-{450 + i}-1", results=paired_doc())

            # Both Go (+25%) and Rust (+35%) slowed on DNS p99 -> R/G +8% <= 20% -> SKU-DRIFT.
            curr_drift = write_run(
                root / "curr_drift",
                results=paired_doc(scale=0.80, go_dns_p99=62.5, rust_dns_p99=67.5),
            )
            proc = run_compare(history, curr_drift, "--threshold", "0.20")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("runner SKU: Go reference sped up 0.80x", proc.stdout)
            self.assertIn("DNS p99 (µs)", proc.stdout)
            self.assertIn("SKU-DRIFT (R/G ok)", proc.stdout)
            self.assertIn("PASS: no regressions beyond 20% threshold.", proc.stdout)
            self.assertNotIn("::warning", proc.stdout)

            # Real Rust regression (+65% vs Go +25% -> R/G +32% > 20%) still flags REGRESSED.
            curr_reg = write_run(
                root / "curr_reg",
                results=paired_doc(scale=0.80, go_dns_p99=62.5, rust_dns_p99=82.5),
            )
            proc2 = run_compare(history, curr_reg, "--threshold", "0.20")
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("FAIL: 1 regression(s) beyond 20% threshold:", proc2.stdout)
            self.assertIn("  - DNS p99 (µs)", proc2.stdout)
            self.assertIn("::warning::benchmark regression", proc2.stdout)

    def test_per_metric_go_drift_gates_without_whole_vm_sku_shift(self):
        # Mixed runner where overall Go median stays near 1.0x (no global SKU shift),
        # while DNS p99 slows for both Go and Rust.
        def paired_doc(go_dns_p99=50.0, rust_dns_p99=50.0):
            def make_leg(target, dns_p99):
                return {
                    "target": target,
                    "rss_idle_bytes": 10000.0,
                    "rss_load_bytes": 20000.0,
                    "throughput": [{"label": "64 MB x 1", "gbps": 10.0}],
                    "latency": {"p50_us": 100.0, "p99_us": 200.0},
                    "conn_rate": {"connections_per_sec": 1000.0},
                    "dns": {"qps": 20000.0, "p99_us": dns_p99},
                }

            return {
                "meta": {"platform": "linux-x86_64", "duration_secs": 30},
                "rust": make_leg("rust", rust_dns_p99),
                "go": make_leg("go", go_dns_p99),
                "rust_proxied": make_leg("rust-proxied", rust_dns_p99),
                "go_proxied": make_leg("go-proxied", go_dns_p99),
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"bench-daily-{460 + i}-1", results=paired_doc())

            # Go slowed +20% (> 5%) and Rust slowed +30% -> R/G +8.3% <= 20% -> SKU-DRIFT.
            curr_drift = write_run(
                root / "curr_drift",
                results=paired_doc(go_dns_p99=60.0, rust_dns_p99=65.0),
            )
            proc = run_compare(history, curr_drift, "--threshold", "0.20")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("runner SKU:", proc.stdout)
            self.assertIn("SKU-DRIFT (R/G ok)", proc.stdout)
            self.assertIn("PASS: no regressions beyond 20% threshold.", proc.stdout)
            self.assertNotIn("::warning", proc.stdout)

            # Tiny Go noise (+3% <= 5%) must NOT suppress a +22% Rust regression (R/G +18.4%).
            curr_small_go = write_run(
                root / "curr_small_go",
                results=paired_doc(go_dns_p99=51.5, rust_dns_p99=61.0),
            )
            proc2 = run_compare(history, curr_small_go, "--threshold", "0.20")
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("FAIL: 1 regression(s) beyond 20% threshold:", proc2.stdout)
            self.assertIn("  - DNS p99 (µs)", proc2.stdout)

            # Real Rust regression (+50% vs Go +20% -> R/G +25% > 20%) still flags REGRESSED.
            curr_real = write_run(
                root / "curr_real",
                results=paired_doc(go_dns_p99=60.0, rust_dns_p99=75.0),
            )
            proc3 = run_compare(history, curr_real, "--threshold", "0.20")
            self.assertEqual(proc3.returncode, 0, proc3.stdout + proc3.stderr)
            self.assertIn("FAIL: 1 regression(s) beyond 20% threshold:", proc3.stdout)
            self.assertIn("  - DNS p99 (µs)", proc3.stdout)

    def test_criterion_sku_normalization_suppresses_uniform_shift_and_highlights_outlier(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            base_lines = "\n".join(
                f"bench_group/case_{i:02d}  time:   [9.50 ns 10.00 ns 10.50 ns]"
                for i in range(12)
            ) + "\n"
            for i in range(3):
                run_dir = history / f"bench-daily-{500 + i}-1"
                write_run(run_dir, results=results_doc())
                (run_dir / "criterion.txt").write_text(base_lines, encoding="utf-8")

            curr_uniform = root / "curr_uniform"
            curr_uniform_res = write_run(curr_uniform, results=results_doc())
            (curr_uniform / "criterion.txt").write_text(
                "\n".join(
                    f"bench_group/case_{i:02d}  time:   [12.50 ns 13.00 ns 13.50 ns]"
                    for i in range(12)
                ) + "\n",
                encoding="utf-8",
            )
            proc = run_compare(history, curr_uniform_res, "--threshold", "0.20")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("runner CPU scale (median): 1.30x vs prior; 0 outlier(s) beyond +/-10% after SKU normalization", proc.stdout)
            self.assertIn("all 12 micro-benchmarks within +/-10% after 1.30x SKU normalization", proc.stdout)
            self.assertNotIn("bench_group/case_00", proc.stdout)

            curr_outlier = root / "curr_outlier"
            curr_outlier_res = write_run(curr_outlier, results=results_doc())
            lines = [
                f"bench_group/case_{i:02d}  time:   [17.50 ns 18.00 ns 18.50 ns]"
                if i == 7
                else f"bench_group/case_{i:02d}  time:   [12.50 ns 13.00 ns 13.50 ns]"
                for i in range(12)
            ]
            (curr_outlier / "criterion.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
            proc2 = run_compare(history, curr_outlier_res, "--threshold", "0.20")
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("1 outlier(s) beyond +/-10% after SKU normalization", proc2.stdout)
            self.assertIn("bench_group/case_07", proc2.stdout)
            self.assertNotIn("bench_group/case_00", proc2.stdout)

    def test_committed_hosted_anchor_covers_all_anchor_metrics(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "empty-history"
            history.mkdir()
            current_dir = root / "current"
            doc = results_doc(inbound=server_inbound_doc())
            current = write_run(
                current_dir,
                results=doc,
                idle=SIDECAR_NEUTRAL["idle"],
                steady=SIDECAR_NEUTRAL["steady"],
                reload=SIDECAR_NEUTRAL["reload"],
            )
            anchor_path = ROOT / "bench" / "hosted-anchor.json"
            proc = run_compare(history, current, "--anchor", str(anchor_path))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("anchor: compared 34 metric(s);", proc.stdout)
            self.assertNotIn("anchor coverage:", proc.stdout)

    def test_ratio_threshold_boundary_is_exact_for_repeating_decimals(self):
        # Base ratio 10/3 vs current ratio 12/3 is an exact +20% increase on a
        # lower-is-better metric (must not regress due to decimal truncation).
        def make_doc(scale, rust_p50):
            def leg(target, p50, tp):
                return {
                    "target": target,
                    "rss_idle_bytes": 10000.0,
                    "rss_load_bytes": 20000.0,
                    "throughput": [{"label": "64 MB x 1", "gbps": tp}],
                    "latency": {"p50_us": p50, "p99_us": 200.0 * scale},
                    "conn_rate": {"connections_per_sec": 1000.0 / scale},
                }

            return {
                "meta": {"platform": "linux-x86_64", "duration_secs": 30},
                "rust": leg("rust", rust_p50, 10.0 / scale),
                "go": leg("go", 30.0 * scale, 10.0 / scale),
                "rust_proxied": leg("rust-proxied", 100.0 * scale, 10.0 / scale),
                "go_proxied": leg("go-proxied", 100.0 * scale, 10.0 / scale),
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"bench-daily-{600 + i}-1", results=make_doc(1.0, 100.0))

            curr_exact = write_run(root / "exact", results=make_doc(1.5, 180.0))
            proc = run_compare(history, curr_exact, "--threshold", "0.20")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("PASS: no regressions beyond 20% threshold.", proc.stdout)

            curr_over = write_run(root / "over", results=make_doc(1.5, 180.001))
            proc2 = run_compare(history, curr_over, "--threshold", "0.20")
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("  - latency p50 (µs)", proc2.stdout)

    def test_heterogeneous_fast_metric_catches_masked_regression_under_slow_or_neutral_vm(self):
        def paired_doc(scale=1.0, go_tp=None, rust_tp=None):
            def make_leg(target, tp_override=None):
                tp = tp_override if tp_override is not None else 10.0 / scale
                return {
                    "target": target,
                    "rss_idle_bytes": 10000.0,
                    "rss_load_bytes": 20000.0,
                    "throughput": [{"label": "64 MB x 1", "gbps": tp}],
                    "latency": {"p50_us": 100.0 * scale, "p99_us": 200.0 * scale},
                    "conn_rate": {"connections_per_sec": 1000.0 / scale},
                    "dns": {"qps": 20000.0 / scale, "p99_us": 50.0 * scale},
                }

            return {
                "meta": {"platform": "linux-x86_64", "duration_secs": 30},
                "rust": make_leg("rust", tp_override=rust_tp),
                "go": make_leg("go", tp_override=go_tp),
                "rust_proxied": make_leg("rust-proxied"),
                "go_proxied": make_leg("go-proxied"),
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"bench-daily-{610 + i}-1", results=paired_doc())

            curr_neutral = write_run(
                root / "curr_neutral",
                results=paired_doc(scale=1.0, go_tp=14.0, rust_tp=10.5),
            )
            proc = run_compare(history, curr_neutral, "--threshold", "0.20")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("runner SKU:", proc.stdout)
            self.assertIn("FAIL: 1 regression(s) beyond 20% threshold:", proc.stdout)
            self.assertIn("  - throughput 64 MB x 1 (R/G)", proc.stdout)

            curr_slow_vm = write_run(
                root / "curr_slow_vm",
                results=paired_doc(scale=1.30, go_tp=14.0, rust_tp=10.5),
            )
            proc2 = run_compare(history, curr_slow_vm, "--threshold", "0.20")
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("runner SKU: Go reference slowed 1.30x", proc2.stdout)
            self.assertIn("SKU-DRIFT (R/G ok)", proc2.stdout)
            self.assertIn("FAIL: 1 regression(s) beyond 20% threshold:", proc2.stdout)
            self.assertIn("  - throughput 64 MB x 1 (R/G)", proc2.stdout)

    def test_heterogeneous_flat_metric_avoids_false_ratio_alarm_and_false_sku_excuse(self):
        def paired_doc(scale=1.0, go_dns_p99=None, rust_dns_p99=None, go_tp=None, rust_tp=None):
            def make_leg(target, dns_p99_val, tp_val):
                return {
                    "target": target,
                    "rss_idle_bytes": 10000.0,
                    "rss_load_bytes": 20000.0,
                    "throughput": [{"label": "64 MB x 1", "gbps": tp_val}],
                    "latency": {"p50_us": 100.0 * scale, "p99_us": 200.0 * scale},
                    "conn_rate": {"connections_per_sec": 1000.0 / scale},
                    "dns": {"qps": 20000.0 / scale, "p99_us": dns_p99_val},
                }

            return {
                "meta": {"platform": "linux-x86_64", "duration_secs": 30},
                "rust": make_leg(
                    "rust",
                    50.0 * scale if rust_dns_p99 is None else rust_dns_p99,
                    10.0 / scale if rust_tp is None else rust_tp,
                ),
                "go": make_leg(
                    "go",
                    50.0 * scale if go_dns_p99 is None else go_dns_p99,
                    10.0 / scale if go_tp is None else go_tp,
                ),
                "rust_proxied": make_leg("rust-proxied", 50.0 * scale, 10.0 / scale),
                "go_proxied": make_leg("go-proxied", 50.0 * scale, 10.0 / scale),
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"bench-daily-{620 + i}-1", results=paired_doc())

            curr_fast_flat = write_run(
                root / "curr_fast_flat",
                results=paired_doc(scale=0.80, go_dns_p99=49.0, rust_dns_p99=59.5),
            )
            proc = run_compare(history, curr_fast_flat, "--threshold", "0.20")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("runner SKU: Go reference sped up 0.80x", proc.stdout)
            self.assertIn("PASS: no regressions beyond 20% threshold.", proc.stdout)
            self.assertNotIn("REGRESSED", proc.stdout)

            curr_slow_flat = write_run(
                root / "curr_slow_flat",
                results=paired_doc(scale=1.30, go_tp=9.90, rust_tp=7.95),
            )
            proc2 = run_compare(history, curr_slow_flat, "--threshold", "0.20")
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("runner SKU: Go reference slowed 1.30x", proc2.stdout)
            self.assertIn("FAIL: 1 regression(s) beyond 20% threshold:", proc2.stdout)
            self.assertIn("  - throughput 64 MB x 1", proc2.stdout)

    def test_neutral_vm_moderate_p99_jitter_does_not_trigger_ratio_false_alarm(self):
        def paired_doc(scale=1.0, go_dns_p99=50.0, rust_dns_p99=50.0):
            def make_leg(target, dns_p99_val):
                return {
                    "target": target,
                    "rss_idle_bytes": 10000.0,
                    "rss_load_bytes": 20000.0,
                    "throughput": [{"label": "64 MB x 1", "gbps": 10.0 / scale}],
                    "latency": {"p50_us": 100.0 * scale, "p99_us": 200.0 * scale},
                    "conn_rate": {"connections_per_sec": 1000.0 / scale},
                    "dns": {"qps": 20000.0 / scale, "p99_us": dns_p99_val},
                }

            return {
                "meta": {"platform": "linux-x86_64", "duration_secs": 30},
                "rust": make_leg("rust", rust_dns_p99),
                "go": make_leg("go", go_dns_p99),
                "rust_proxied": make_leg("rust-proxied", 50.0 * scale),
                "go_proxied": make_leg("go-proxied", 50.0 * scale),
            }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            history = root / "history"
            for i in range(3):
                write_run(history / f"bench-daily-{630 + i}-1", results=paired_doc())

            # Neutral VM: Go DNS p99 is 1.12x faster (ordinary tail jitter, <= 1.20x)
            # and Rust is +9% (within 20%), so R/G (+22.5%) must not fire REGRESSED (R/G).
            curr_jitter = write_run(
                root / "curr_jitter",
                results=paired_doc(scale=1.0, go_dns_p99=44.5, rust_dns_p99=54.5),
            )
            proc = run_compare(history, curr_jitter, "--threshold", "0.20")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("runner SKU:", proc.stdout)
            self.assertIn("PASS: no regressions beyond 20% threshold.", proc.stdout)
            self.assertNotIn("REGRESSED", proc.stdout)

            # On a confirmed fast VM, the same 1.12x (> 1.10x) Go speedup DOES fire.
            curr_fast_vm = write_run(
                root / "curr_fast_vm",
                results=paired_doc(scale=0.80, go_dns_p99=44.5, rust_dns_p99=54.5),
            )
            proc2 = run_compare(history, curr_fast_vm, "--threshold", "0.20")
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("runner SKU: Go reference sped up 0.80x", proc2.stdout)
            self.assertIn("FAIL: 1 regression(s) beyond 20% threshold:", proc2.stdout)
            self.assertIn("  - DNS p99 (µs) (R/G)", proc2.stdout)


if __name__ == "__main__":
    unittest.main()
