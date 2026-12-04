#!/usr/bin/env python3
"""Stdlib unittest coverage for bench/compare.py."""

import json
import math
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


def results_doc(
    conn_rate=NEUTRAL["conn_rate"],
    p50=NEUTRAL["p50"],
    p99=NEUTRAL["p99"],
    rss_idle=NEUTRAL["rss_idle"],
    rss_load=NEUTRAL["rss_load"],
    gbps=NEUTRAL["gbps"],
    duration=30,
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

    return {
        "meta": {"platform": "linux-x86_64", "duration_secs": duration},
        "rust": leg("rust"),
        "rust_proxied": leg("rust-proxied"),
    }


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


def anchor_doc(overrides=None, duration=30, metric_definitions="meow-bench-v1"):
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


if __name__ == "__main__":
    unittest.main()
