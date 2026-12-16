#!/usr/bin/env python3
"""
Compare a new benchmark run against a baseline and flag regressions.

Usage:
    python3 bench/compare.py <baseline> <current.json> [--threshold 0.05] [--anchor anchor.json]

`baseline` may be a single results.json, or a directory of downloaded
run artifacts (searched recursively for *.json). A directory collapses
into a synthetic baseline of per-metric medians — far more robust on
noisy shared CI runners than comparing against any single day.

Sidecar metrics from idle.json, steady.json, and reload.json are compared
against the same selected prior-run directories when at least three usable
prior values exist. Paired CPU-bound metrics use the unchanged Go reference
binary on that metric to separate runner SKU/kernel drift from code changes,
gating by their exact rational Rust/Go ratio (`SKU-DRIFT (R/G ok)` when Go
slows meaningfully, `REGRESSED (R/G)` when a meaningful Go speedup masks a
Rust regression); memory, binary size, and sidecar metrics always gate on raw
values. `--anchor` additionally compares
all performance metrics against a fixed hosted-runner reference; anchor drift
is informational only and never affects the exit status.

Exit codes:
    0  comparison completed, including coverage gaps or regressions
       (regressions are reported through ::warning annotations)
    2  comparator execution error (for example an unreadable current input
       or an unexpected internal failure)
"""

import argparse
import json
import math
import re
import statistics
import sys
from dataclasses import dataclass
from decimal import Decimal, localcontext
from fractions import Fraction
from pathlib import Path
from typing import Optional


METRICS = [
    # (path_in_rust_obj, label, higher_is_better)
    ("conn_rate.connections_per_sec", "conn_rate (conns/s)", True),
    ("latency.p50_us",                "latency p50 (µs)",    False),
    ("latency.p99_us",                "latency p99 (µs)",    False),
    ("rss_idle_bytes",                "RSS idle (bytes)",     False),
    ("rss_load_bytes",                "RSS load (bytes)",     False),
]

# Metrics recorded only on the primary direct `rust` leg (avoid duplicating
# `binary_size_bytes` on `rust_proxied`, and DNS is only measured on `rust`).
DIRECT_ONLY_METRICS = [
    ("dns.qps",                       "DNS QPS",              True),
    ("dns.p99_us",                    "DNS p99 (µs)",         False),
    ("binary_size_bytes",             "binary size (bytes)",  False),
]

CRITERION_UNIT_NS = {
    "ps": 1e-3,
    "ns": 1.0,
    "µs": 1e3,
    "us": 1e3,
    "ms": 1e6,
    "s": 1e9,
}
CRITERION_TIME_RE = re.compile(
    r"time:\s+\[\s*([0-9]+(?:\.[0-9]+)?)\s+(ps|ns|µs|us|ms|s)\s+"
    r"([0-9]+(?:\.[0-9]+)?)\s+(ps|ns|µs|us|ms|s)\s+"
    r"([0-9]+(?:\.[0-9]+)?)\s+(ps|ns|µs|us|ms|s)\s*\]"
)

THROUGHPUT_LABEL = "64 MB x 1"
THROUGHPUT_1MB_LABEL = "1 MB x 10"
CPU_BOUND_METRIC_PATHS = frozenset({
    "conn_rate.connections_per_sec",
    "latency.p50_us",
    "latency.p99_us",
    "dns.qps",
    "dns.p99_us",
})
MIN_SKU_GO_METRICS = 3
SKU_SHIFT_MIN_DELTA = 0.10
SKU_COHERENCE_RATIO = 2 / 3
PER_METRIC_GO_DRIFT_MIN = 0.05
PER_METRIC_GO_SPEEDUP_MIN = SKU_SHIFT_MIN_DELTA
MIN_CRITERION_SKU_BENCHES = 10
CRITERION_OUTLIER_THRESHOLD = 0.10
SIDECAR_ROLLING_THRESHOLD = 0.20
ANCHOR_BYTES_PER_CONN_THRESHOLD = 0.10
ANCHOR_DEFAULT_THRESHOLD = 0.20
ANCHOR_KIND = "meow-bench-hosted-anchor"
ANCHOR_SCHEMA_VERSION = 1
ANCHOR_METRIC_DEFINITIONS = "meow-bench-v1"
MIN_SIDECAR_PRIOR_VALUES = 3
ANCHOR_REQUIRED_SOURCE_RUNS = 5
ARTIFACT_DIR_RE = re.compile(r"^bench-daily-(\d+)-(\d+)$")

# Server-inbound protocol-matrix legs, in matrix order: (results.json
# rust key, row-label prefix). One shared table drives both the rolling
# result-leg iteration in compare() and the anchor metric IDs in
# result_anchor_metrics(). The flattened keys carry only latency and the
# labeled throughput sample, so unmeasured METRICS paths yield no rows.
# Only the Rust keys roll; the paired go_server_* measurements (like the
# direct/proxied Go legs) feed the VM-normalized Rust/Go ratios and whole-VM
# runner SKU drift detector.
SERVER_INBOUND_LEGS = [
    ("rust_server_anytls", "server-inbound anytls: "),
    ("rust_server_vless_vision_tls", "server-inbound vless_vision_tls: "),
    ("rust_server_vless_vision_reality", "server-inbound vless_vision_reality: "),
    ("rust_server_ss_over_anytls", "server-inbound ss_over_anytls: "),
    ("rust_server_ss_over_vless_vision_reality", "server-inbound ss_over_vless_vision_reality: "),
]


@dataclass(frozen=True)
class PerfMetric:
    metric_id: str
    source_file: str
    # Self-describing path in the source JSON. results.json paths include
    # their leg prefix (rust, rust_proxied, or rust_server_*); extraction strips it.
    path: str
    label: str
    unit: str
    higher_is_better: bool
    anchor_threshold: float
    leg: Optional[str] = None
    throughput_label: Optional[str] = None


SIDECAR_METRICS = [
    PerfMetric(
        "idle.bytes_per_idle_conn",
        "idle.json",
        "bytes_per_idle_conn",
        "idle bytes/conn",
        "bytes/conn",
        False,
        ANCHOR_BYTES_PER_CONN_THRESHOLD,
    ),
    PerfMetric(
        "steady.median_bytes_per_conn",
        "steady.json",
        "median_bytes_per_conn",
        "steady median bytes/conn",
        "bytes/conn",
        False,
        ANCHOR_BYTES_PER_CONN_THRESHOLD,
    ),
    PerfMetric(
        "steady.p95_bytes_per_conn",
        "steady.json",
        "p95_bytes_per_conn",
        "steady p95 bytes/conn",
        "bytes/conn",
        False,
        ANCHOR_DEFAULT_THRESHOLD,
    ),
    PerfMetric(
        "reload.mean_reload_ms",
        "reload.json",
        "mean_reload_ms",
        "reload mean (ms)",
        "ms",
        False,
        ANCHOR_DEFAULT_THRESHOLD,
    ),
    PerfMetric(
        "reload.p95_reload_ms",
        "reload.json",
        "p95_reload_ms",
        "reload p95 (ms)",
        "ms",
        False,
        ANCHOR_DEFAULT_THRESHOLD,
    ),
    PerfMetric(
        "reload.pre_reload_conns_per_sec",
        "reload.json",
        "pre_reload_conns_per_sec",
        "reload pre rate (conns/s)",
        "connections/s",
        True,
        ANCHOR_DEFAULT_THRESHOLD,
    ),
    PerfMetric(
        "reload.post_reload_conns_per_sec",
        "reload.json",
        "post_reload_conns_per_sec",
        "reload post rate (conns/s)",
        "connections/s",
        True,
        ANCHOR_DEFAULT_THRESHOLD,
    ),
]


def result_anchor_metrics():
    units = {
        "conn_rate.connections_per_sec": "connections/s",
        "latency.p50_us": "µs",
        "latency.p99_us": "µs",
        "rss_idle_bytes": "bytes",
        "rss_load_bytes": "bytes",
    }
    metrics = []
    for leg, prefix in (("rust", ""), ("rust_proxied", "proxied: ")):
        for path, label, higher_is_better in METRICS:
            metrics.append(
                PerfMetric(
                    f"results.{leg}.{path}",
                    "results.json",
                    f"{leg}.{path}",
                    f"{prefix}{label}",
                    units[path],
                    higher_is_better,
                    ANCHOR_DEFAULT_THRESHOLD,
                    leg=leg,
                )
            )
        metrics.append(
            PerfMetric(
                f"results.{leg}.throughput.64mb_x1.gbps",
                "results.json",
                f"{leg}.throughput[label={THROUGHPUT_LABEL}].gbps",
                f"{prefix}throughput {THROUGHPUT_LABEL} (Gbps)",
                "Gbps",
                True,
                ANCHOR_DEFAULT_THRESHOLD,
                leg=leg,
                throughput_label=THROUGHPUT_LABEL,
            )
        )
    for leg, prefix in SERVER_INBOUND_LEGS:
        for path, label, higher_is_better, unit in (
            ("latency.p50_us", "latency p50 (µs)", False, "µs"),
            ("latency.p99_us", "latency p99 (µs)", False, "µs"),
        ):
            metrics.append(
                PerfMetric(
                    f"results.{leg}.{path}",
                    "results.json",
                    f"{leg}.{path}",
                    f"{prefix}{label}",
                    unit,
                    higher_is_better,
                    ANCHOR_DEFAULT_THRESHOLD,
                    leg=leg,
                )
            )
        metrics.append(
            PerfMetric(
                f"results.{leg}.throughput.64mb_x1.gbps",
                "results.json",
                f"{leg}.throughput[label={THROUGHPUT_LABEL}].gbps",
                f"{prefix}throughput {THROUGHPUT_LABEL} (Gbps)",
                "Gbps",
                True,
                ANCHOR_DEFAULT_THRESHOLD,
                leg=leg,
                throughput_label=THROUGHPUT_LABEL,
            )
        )
    return metrics


ANCHOR_METRICS = result_anchor_metrics() + SIDECAR_METRICS


def get_nested(obj, path):
    for key in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def set_nested(obj, path, value):
    keys = path.split(".")
    for key in keys[:-1]:
        obj = obj.setdefault(key, {})
    obj[keys[-1]] = value


def get_throughput(rust_obj, label):
    for t in rust_obj.get("throughput") or []:
        if t.get("label", "").startswith(label):
            return t.get("gbps")
    return None


def artifact_attempt_location(path):
    """Return ``(run_id, attempt, artifact_dir)`` for a downloaded artifact path."""
    directory = Path(path).parent
    while True:
        match = ARTIFACT_DIR_RE.fullmatch(directory.name)
        if match:
            return int(match.group(1)), int(match.group(2)), directory
        if directory.parent == directory:
            return None
        directory = directory.parent


def dedupe_retry_artifacts(files):
    """Keep one complete results-bearing artifact directory per run id.

    GitHub retains artifacts from every attempt of a retried run. The highest
    attempt *that contains results.json* owns the run: a partial retry artifact
    with only sidecars must not evict the complete earlier attempt, and files
    from different attempts must never be mixed into one synthetic run. Paths
    without the artifact directory shape (for example hand-built local history)
    are left untouched.
    """
    grouped = {}
    unlabeled = []
    for path in files:
        location = artifact_attempt_location(path)
        if location is None:
            unlabeled.append(path)
            continue
        run_id, attempt, artifact_dir = location
        grouped.setdefault(run_id, {}).setdefault((attempt, artifact_dir), []).append(path)

    labeled = []
    for run_groups in grouped.values():
        results_locations = [
            (attempt, artifact_dir)
            for (attempt, artifact_dir), paths in run_groups.items()
            if any(p.name == "results.json" and Path(p).parent == artifact_dir for p in paths)
        ]
        if not results_locations:
            continue
        highest_attempt = max(attempt for attempt, _artifact_dir in results_locations)
        selected_dir = sorted(
            artifact_dir for attempt, artifact_dir in results_locations if attempt == highest_attempt
        )[0]
        for (attempt, artifact_dir), paths in run_groups.items():
            if attempt == highest_attempt and artifact_dir == selected_dir:
                labeled.extend(paths)
    return sorted(unlabeled + labeled)


def candidate_json_files(baseline, current_path):
    p = Path(baseline)
    if not p.is_dir():
        return [p] if p.is_file() else []

    current_resolved = Path(current_path).resolve() if current_path else None
    files = []
    for f in sorted(p.rglob("*.json")):
        # Never let the current run become part of its own baseline —
        # passing e.g. `target/bench` as the dir would otherwise dilute
        # the regression signal with the very numbers being judged.
        if current_resolved is not None and f.resolve() == current_resolved:
            continue
        files.append(f)
    return dedupe_retry_artifacts(files)


def leg_metrics(key):
    if key == "rust":
        return METRICS + DIRECT_ONLY_METRICS
    return METRICS


def load_baseline_rust(baseline, current_path=None, key="rust"):
    p = Path(baseline)
    if not p.is_dir():
        with open(p) as f:
            return json.load(f).get(key, {})

    rusts = []
    files = []
    for f in candidate_json_files(p, current_path):
        try:
            with open(f) as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        rust = doc.get(key)
        if isinstance(rust, dict) and rust:
            rusts.append(rust)
            files.append(f)

    if not rusts:
        return {}

    print(f"baseline: per-metric median over {len(rusts)} previous run(s)")
    for f in files:
        print(f"  - {f}")

    base = {}
    for path, _label, _hib in leg_metrics(key):
        vals = [
            v
            for o in rusts
            if isinstance(v := get_nested(o, path), (int, float))
        ]
        if vals:
            median = exact_median(vals)
            if median is not None:
                set_nested(base, path, median)

    tps = [
        t
        for o in rusts
        if isinstance(t := get_throughput(o, THROUGHPUT_LABEL), (int, float))
    ]
    throughput_median = exact_median(tps)
    base["throughput"] = (
        [{"label": THROUGHPUT_LABEL, "gbps": throughput_median}]
        if throughput_median is not None
        else []
    )
    return base


@dataclass(frozen=True)
class SkuShift:
    direction: str  # "slow" or "fast"
    median_slowdown: float  # > 1.0 slower VM, < 1.0 faster VM
    coherent_count: int
    total_count: int


def go_leg_for_rust(rust_key):
    if rust_key == "rust":
        return "go"
    if rust_key == "rust_proxied":
        return "go_proxied"
    if rust_key.startswith("rust_"):
        return "go_" + rust_key[len("rust_"):]
    return None


def exact_ratio(numerator, denominator):
    num_dec = exact_decimal(numerator)
    den_dec = exact_decimal(denominator)
    if num_dec is None or den_dec is None or num_dec <= 0 or den_dec <= 0:
        return None
    return Fraction(num_dec) / Fraction(den_dec)


def ratio_exceeds_threshold_exactly(current_ratio, reference_ratio, higher_is_better, threshold):
    """Exact rational boundary check for Rust/Go ratios (no repeating-decimal rounding)."""
    threshold_dec = exact_decimal(threshold)
    if (
        not isinstance(current_ratio, Fraction)
        or not isinstance(reference_ratio, Fraction)
        or threshold_dec is None
        or reference_ratio <= 0
    ):
        return False
    threshold_frac = Fraction(threshold_dec)
    if higher_is_better:
        unfavorable = reference_ratio - current_ratio
    else:
        unfavorable = current_ratio - reference_ratio
    return unfavorable > threshold_frac * reference_ratio


def paired_ratio_values(prior_docs, current, rust_key, go_key, path, tp_label=None):
    curr_r = current.get(rust_key)
    curr_g = current.get(go_key)
    if not (isinstance(curr_r, dict) and isinstance(curr_g, dict)):
        return None, None
    cr = get_throughput(curr_r, tp_label) if tp_label else get_nested(curr_r, path)
    cg = get_throughput(curr_g, tp_label) if tp_label else get_nested(curr_g, path)
    curr_ratio = exact_ratio(cr, cg)
    if curr_ratio is None:
        return None, None

    base_ratios = []
    for doc in prior_docs:
        br_obj = doc.get(rust_key)
        bg_obj = doc.get(go_key)
        if not (isinstance(br_obj, dict) and isinstance(bg_obj, dict)):
            continue
        br = get_throughput(br_obj, tp_label) if tp_label else get_nested(br_obj, path)
        bg = get_throughput(bg_obj, tp_label) if tp_label else get_nested(bg_obj, path)
        ratio = exact_ratio(br, bg)
        if ratio is not None:
            base_ratios.append(ratio)
    if not base_ratios:
        return None, None
    return statistics.median(base_ratios), curr_ratio


def load_prior_docs(baseline_path, current_path):
    prior_docs = []
    for res_file in prior_result_files(baseline_path, current_path):
        doc, err = load_json_status(res_file)
        if err is None and doc is not None:
            prior_docs.append(doc)
    return prior_docs


def detect_runner_sku_shift(prior_docs, current):
    """Detect a coherent whole-VM CPU SKU shift using the unchanged Go reference binary."""
    if not prior_docs:
        return None

    factors = []
    leg_keys = ["rust", "rust_proxied", *(key for key, _prefix in SERVER_INBOUND_LEGS)]
    for rust_key in leg_keys:
        go_key = go_leg_for_rust(rust_key)
        if go_key is None:
            continue
        curr_g = current.get(go_key)
        if not isinstance(curr_g, dict):
            continue

        specs = [
            (path, None, hib)
            for path, _label, hib in leg_metrics(rust_key)
            if path in CPU_BOUND_METRIC_PATHS
        ]
        specs.append(("throughput", THROUGHPUT_LABEL, True))

        for path, tp_label, higher_is_better in specs:
            cv = extract_ratio_value(curr_g, path, tp_label)
            if cv is None:
                continue
            prior_vals = [
                v
                for doc in prior_docs
                if (v := extract_ratio_value(doc.get(go_key), path, tp_label)) is not None
            ]
            if not prior_vals:
                continue
            bv = statistics.median(prior_vals)
            slowdown = (bv / cv) if higher_is_better else (cv / bv)
            factors.append(slowdown)

    if len(factors) < MIN_SKU_GO_METRICS:
        return None

    median_slowdown = statistics.median(factors)
    total = len(factors)
    if median_slowdown >= 1.0 + SKU_SHIFT_MIN_DELTA:
        coherent = sum(1 for f in factors if f > 1.0)
        if coherent >= total * SKU_COHERENCE_RATIO:
            return SkuShift("slow", median_slowdown, coherent, total)
    elif median_slowdown <= 1.0 / (1.0 + SKU_SHIFT_MIN_DELTA):
        coherent = sum(1 for f in factors if f < 1.0)
        if coherent >= total * SKU_COHERENCE_RATIO:
            return SkuShift("fast", median_slowdown, coherent, total)
    return None


def paired_go_values(prior_docs, current, rust_key, go_key, path, tp_label=None):
    curr_r = current.get(rust_key)
    curr_g = current.get(go_key)
    if not (isinstance(curr_r, dict) and isinstance(curr_g, dict)):
        return None, None
    cg = get_throughput(curr_g, tp_label) if tp_label else get_nested(curr_g, path)
    cg_dec = exact_decimal(cg)
    if cg_dec is None or cg_dec <= 0:
        return None, None
    prior_go = []
    for doc in prior_docs:
        br_obj = doc.get(rust_key)
        bg_obj = doc.get(go_key)
        if not (isinstance(br_obj, dict) and isinstance(bg_obj, dict)):
            continue
        br = get_throughput(br_obj, tp_label) if tp_label else get_nested(br_obj, path)
        bg = get_throughput(bg_obj, tp_label) if tp_label else get_nested(bg_obj, path)
        br_dec = exact_decimal(br)
        bg_dec = exact_decimal(bg)
        if br_dec is not None and br_dec > 0 and bg_dec is not None and bg_dec > 0:
            prior_go.append(bg_dec)
    base_go = exact_median(prior_go)
    if base_go is None or base_go <= 0:
        return None, None
    return base_go, cg_dec


def paired_go_slowed(base_go, curr_go, higher_is_better, threshold):
    min_drift = (
        min(PER_METRIC_GO_DRIFT_MIN, threshold)
        if usable_number(threshold) and threshold > 0
        else PER_METRIC_GO_DRIFT_MIN
    )
    return exceeds_threshold_exactly(curr_go, base_go, higher_is_better, min_drift)


def paired_go_sped_up(base_go, curr_go, higher_is_better):
    if higher_is_better:
        return exceeds_threshold_exactly(curr_go, base_go, False, PER_METRIC_GO_SPEEDUP_MIN)
    return exceeds_threshold_exactly(base_go, curr_go, False, PER_METRIC_GO_SPEEDUP_MIN)


def classify_metric_status(
    raw_regressed,
    higher_is_better,
    threshold,
    path,
    tp_label=None,
    sku_shift=None,
    prior_docs=None,
    current=None,
    rust_key=None,
):
    _ = sku_shift
    is_cpu_bound = tp_label is not None or path in CPU_BOUND_METRIC_PATHS
    if (
        is_cpu_bound
        and prior_docs
        and current is not None
        and rust_key is not None
    ):
        go_key = go_leg_for_rust(rust_key)
        if go_key is not None:
            base_ratio, curr_ratio = paired_ratio_values(
                prior_docs, current, rust_key, go_key, path, tp_label
            )
            base_go, curr_go = paired_go_values(
                prior_docs, current, rust_key, go_key, path, tp_label
            )
            if (
                base_ratio is not None
                and curr_ratio is not None
                and base_go is not None
                and curr_go is not None
            ):
                ratio_regressed = ratio_exceeds_threshold_exactly(
                    curr_ratio, base_ratio, higher_is_better, threshold
                )
                if raw_regressed:
                    if not ratio_regressed and paired_go_slowed(
                        base_go, curr_go, higher_is_better, threshold
                    ):
                        return "SKU-DRIFT (R/G ok)", False, False
                    return "REGRESSED", True, False
                if ratio_regressed and paired_go_sped_up(
                    base_go, curr_go, higher_is_better
                ):
                    return "REGRESSED (R/G)", True, True
                return "ok", False, False

    return ("REGRESSED" if raw_regressed else "ok"), raw_regressed, False


def compare_leg(
    base_obj,
    curr_obj,
    prefix,
    threshold,
    rows,
    regressions,
    metrics=METRICS,
    sku_shift=None,
    prior_docs=None,
    current=None,
    rust_key=None,
):
    for path, label, higher_is_better in metrics:
        base_val = get_nested(base_obj, path)
        curr_val = get_nested(curr_obj, path)
        if base_val is None or curr_val is None or base_val == 0:
            continue

        delta = exact_relative_change(curr_val, base_val)
        if delta is None:
            continue
        raw_regressed = exceeds_threshold_exactly(curr_val, base_val, higher_is_better, threshold)
        flag, is_reg, ratio_only = classify_metric_status(
            raw_regressed,
            higher_is_better,
            threshold,
            path,
            sku_shift=sku_shift,
            prior_docs=prior_docs,
            current=current,
            rust_key=rust_key,
        )
        rows.append((f"{prefix}{label}", base_val, curr_val, delta * 100, flag))
        if is_reg:
            regressions.append(f"{prefix}{label} (R/G)" if ratio_only else f"{prefix}{label}")

    base_tp = get_throughput(base_obj, THROUGHPUT_LABEL)
    curr_tp = get_throughput(curr_obj, THROUGHPUT_LABEL)
    if base_tp and curr_tp and base_tp != 0:
        delta = exact_relative_change(curr_tp, base_tp)
        if delta is not None:
            raw_regressed = exceeds_threshold_exactly(curr_tp, base_tp, True, threshold)
            flag, is_reg, ratio_only = classify_metric_status(
                raw_regressed,
                True,
                threshold,
                "throughput",
                tp_label=THROUGHPUT_LABEL,
                sku_shift=sku_shift,
                prior_docs=prior_docs,
                current=current,
                rust_key=rust_key,
            )
            rows.append((f"{prefix}throughput {THROUGHPUT_LABEL} (Gbps)", base_tp, curr_tp, delta * 100, flag))
            if is_reg:
                regressions.append(
                    f"{prefix}throughput {THROUGHPUT_LABEL} (R/G)"
                    if ratio_only
                    else f"{prefix}throughput {THROUGHPUT_LABEL}"
                )


def usable_number(value):
    """Strict numeric acceptance for the newly compared performance fields."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        finite = math.isfinite(value)
    except (OverflowError, ValueError):
        # Python's json parser accepts integers too large for math.isfinite's
        # float conversion (for example 10**400). Treat them as corrupt input,
        # not as a comparator crash.
        return False
    return finite and value >= 0


def load_json_status(path):
    try:
        with open(path) as f:
            doc = json.load(f)
    except FileNotFoundError:
        return None, "missing"
    except ValueError:
        return None, "malformed"
    except OSError:
        return None, "unreadable"
    if not isinstance(doc, dict):
        return None, "not-object"
    return doc, None


def load_sidecar(run_dir, filename, cache):
    key = (str(run_dir), filename)
    if key in cache:
        return cache[key]

    doc, status = load_json_status(Path(run_dir) / filename)
    if status is None:
        result = (doc, None)
    elif status == "missing":
        result = (None, f"missing {filename}")
    elif status == "malformed":
        result = (None, f"malformed {filename}")
    elif status == "not-object":
        result = (None, f"{filename} is not a JSON object")
    else:
        result = (None, f"unreadable {filename}")
    cache[key] = result
    return result


def extract_sidecar_value(run_dir, metric, cache):
    doc, error = load_sidecar(run_dir, metric.source_file, cache)
    if error is not None:
        return None, error
    value = get_nested(doc, metric.path)
    if not usable_number(value):
        return None, f"missing or invalid {metric.path} in {metric.source_file}"
    return value, None


def prior_result_files(baseline, current_path):
    """Return the results.json files selected by the existing directory scan.

    Sidecars are tied to the same artifact directories used for headline
    history. A missing or malformed sidecar never removes that artifact from
    headline history; it only reduces coverage for metrics from that sidecar.
    """
    p = Path(baseline)
    if not p.is_dir():
        return [p] if p.is_file() else []

    files = []
    for f in candidate_json_files(p, current_path):
        try:
            with open(f) as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        rust = doc.get("rust")
        if isinstance(rust, dict) and rust:
            files.append(f)
    return files


def exact_decimal(value):
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        if not math.isfinite(value):
            return None
    except (OverflowError, ValueError):
        return None
    try:
        return Decimal(str(value))
    except ValueError:
        return None


def exact_median(values):
    decimals = []
    for value in values:
        decimal = exact_decimal(value)
        if decimal is not None:
            decimals.append(decimal)
    if not decimals:
        return None
    with localcontext() as context:
        context.prec = 1000
        return statistics.median(decimals)


def exact_relative_change(current, reference):
    current_decimal = exact_decimal(current)
    reference_decimal = exact_decimal(reference)
    if current_decimal is None or reference_decimal is None or reference_decimal == 0:
        return None
    with localcontext() as context:
        context.prec = 1000
        return (current_decimal - reference_decimal) / abs(reference_decimal)


def exceeds_threshold_exactly(current, reference, higher_is_better, threshold):
    """Whether the unfavorable change is strictly beyond ``threshold``.

    Cross-multiplying exact decimal values avoids binary-float division at the
    boundary: 120.12 versus 100.1 is exactly 20%, not ``0.20000000000000012``.
    """
    current_decimal = exact_decimal(current)
    reference_decimal = exact_decimal(reference)
    threshold_decimal = exact_decimal(threshold)
    if current_decimal is None or reference_decimal is None or threshold_decimal is None:
        return False
    if reference_decimal <= 0:
        return False
    with localcontext() as context:
        # JSON floats carry at most 17 significant digits, but aligning a
        # near-f64-max integer with a subnormal-scale fraction can need a few
        # hundred digits. 1000 keeps these small arithmetic operations exact.
        context.prec = 1000
        if higher_is_better:
            unfavorable_amount = reference_decimal - current_decimal
        else:
            unfavorable_amount = current_decimal - reference_decimal
        threshold_amount = threshold_decimal * reference_decimal
        return unfavorable_amount > threshold_amount


def rolling_threshold_description(threshold):
    if threshold == SIDECAR_ROLLING_THRESHOLD:
        return f"{threshold * 100:.0f}% threshold"
    return (
        f"rolling thresholds (headline {threshold * 100:g}%, "
        f"sidecar {SIDECAR_ROLLING_THRESHOLD * 100:g}%)"
    )


def compare_sidecar_metrics(baseline_path, current_path, rows, regressions):
    prior_files = prior_result_files(baseline_path, current_path)
    current_dir = Path(current_path).parent
    cache = {}

    for metric in SIDECAR_METRICS:
        current_value, current_error = extract_sidecar_value(current_dir, metric, cache)
        prior_values = []
        for result_file in prior_files:
            value, _error = extract_sidecar_value(result_file.parent, metric, cache)
            if value is not None:
                prior_values.append(value)

        coverage_problems = []
        if len(prior_values) < MIN_SIDECAR_PRIOR_VALUES:
            coverage_problems.append(
                f"only {len(prior_values)} usable prior value(s) "
                f"(need {MIN_SIDECAR_PRIOR_VALUES})"
            )
        if current_value is None:
            coverage_problems.append(f"current value unusable ({current_error})")
        if coverage_problems:
            print(f"coverage: {metric.label} skipped - {'; '.join(coverage_problems)}")
            continue

        reference = exact_median(prior_values)
        if reference == 0:
            print(
                f"coverage: {metric.label} skipped - zero reference median; "
                "percentage comparison is meaningless"
            )
            continue

        delta = exact_relative_change(current_value, reference)
        if delta is None:
            continue
        regressed = exceeds_threshold_exactly(
            current_value,
            reference,
            metric.higher_is_better,
            SIDECAR_ROLLING_THRESHOLD,
        )
        flag = "REGRESSED" if regressed else "ok"
        rows.append((metric.label, reference, current_value, delta * 100, flag))
        if regressed:
            regressions.append(metric.label)


def extract_anchor_current(metric, current, current_path, cache):
    if metric.source_file == "results.json":
        leg_obj = current.get(metric.leg)
        if not isinstance(leg_obj, dict):
            return None, f"missing or invalid {metric.leg} in results.json"
        if metric.throughput_label is not None:
            value = get_throughput(leg_obj, metric.throughput_label)
        else:
            leg_prefix = f"{metric.leg}."
            inner_path = metric.path[len(leg_prefix):] if metric.path.startswith(leg_prefix) else metric.path
            value = get_nested(leg_obj, inner_path)
        if not usable_number(value):
            return None, f"missing or invalid {metric.path} in results.json"
        return value, None

    return extract_sidecar_value(Path(current_path).parent, metric, cache)


def anchor_direction_name(metric):
    return "higher_is_better" if metric.higher_is_better else "lower_is_better"


def load_anchor_document(anchor_path):
    try:
        with open(anchor_path) as f:
            anchor = json.load(f)
    except (OSError, ValueError) as exc:
        print(f"anchor: skipped - could not load {anchor_path}: {exc}")
        return None

    if not isinstance(anchor, dict):
        print(f"anchor: skipped - {anchor_path} is not a JSON object")
        return None
    if anchor.get("schema_version") != ANCHOR_SCHEMA_VERSION or anchor.get("kind") != ANCHOR_KIND:
        print("anchor: skipped - incompatible anchor schema")
        return None
    return anchor


def validate_anchor_compatibility(anchor, current):
    compatibility = anchor.get("compatibility")
    if not isinstance(compatibility, dict):
        print("anchor: skipped - missing compatibility metadata")
        return False

    metric_definitions = compatibility.get("metric_definitions")
    if metric_definitions != ANCHOR_METRIC_DEFINITIONS:
        print(
            "anchor: skipped - incompatible metric definitions "
            f"(anchor {metric_definitions!r}, comparator {ANCHOR_METRIC_DEFINITIONS!r})"
        )
        return False

    meta = current.get("meta")
    if not isinstance(meta, dict):
        meta = {}
    problems = []
    anchor_platform = compatibility.get("platform")
    if anchor_platform != meta.get("platform"):
        problems.append(f"platform anchor={anchor_platform!r} current={meta.get('platform')!r}")
    anchor_duration = compatibility.get("duration_secs")
    if anchor_duration != meta.get("duration_secs"):
        problems.append(
            f"duration_secs anchor={anchor_duration!r} current={meta.get('duration_secs')!r}"
        )
    if problems:
        print(f"anchor: skipped - incompatible benchmark settings ({'; '.join(problems)})")
        return False
    return True


def compare_anchor(anchor_path, current, current_path):
    """Print informational fixed-anchor drift lines; never affects exit status."""
    anchor = load_anchor_document(anchor_path)
    if anchor is None:
        return 0
    if not validate_anchor_compatibility(anchor, current):
        return 0

    raw_metrics = anchor.get("metrics")
    if not isinstance(raw_metrics, list):
        print("anchor: skipped - malformed metrics section")
        return 0
    entries = {}
    malformed_entries = False
    for entry in raw_metrics:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str) or entry["id"] in entries:
            malformed_entries = True
            break
        entries[entry["id"]] = entry
    if malformed_entries:
        print("anchor: skipped - malformed or duplicate metric entries")
        return 0

    provenance = anchor.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {}
    source_runs = provenance.get("source_runs")
    source_run_ids = set()
    valid_source_runs = isinstance(source_runs, list)
    if valid_source_runs:
        for item in source_runs:
            run_id = item.get("run_id") if isinstance(item, dict) else None
            attempt = item.get("attempt") if isinstance(item, dict) else None
            if (
                not isinstance(run_id, (int, str))
                or isinstance(run_id, bool)
                or not isinstance(attempt, int)
                or isinstance(attempt, bool)
                or attempt < 1
            ):
                valid_source_runs = False
                break
            source_run_ids.add(run_id)
    source_run_count = len(source_runs) if isinstance(source_runs, list) else 0
    if (
        not valid_source_runs
        or source_run_count != ANCHOR_REQUIRED_SOURCE_RUNS
        or len(source_run_ids) != ANCHOR_REQUIRED_SOURCE_RUNS
    ):
        print(
            "anchor coverage: skipped - provenance does not establish "
            f"{ANCHOR_REQUIRED_SOURCE_RUNS} distinct source runs"
        )
        return 0
    print(
        "anchor: fixed hosted reference "
        f"({provenance.get('runner_label', 'unknown runner')}, "
        f"{provenance.get('os_arch', 'unknown os/arch')}, "
        f"{source_run_count} source runs)"
    )

    compared = 0
    drifts = 0
    cache = {}
    for metric in ANCHOR_METRICS:
        entry = entries.get(metric.metric_id)
        if entry is None:
            print(f"anchor coverage: {metric.label} skipped - missing metric entry")
            continue
        if entry.get("unit") != metric.unit:
            print(
                f"anchor coverage: {metric.label} skipped - incompatible unit "
                f"(anchor {entry.get('unit')!r}, expected {metric.unit!r})"
            )
            continue
        if (
            entry.get("direction") != anchor_direction_name(metric)
            or entry.get("source") != metric.source_file
            or entry.get("path") != metric.path
        ):
            print(f"anchor coverage: {metric.label} skipped - incompatible metric entry")
            continue

        reference = entry.get("median")
        if not usable_number(reference):
            print(f"anchor coverage: {metric.label} skipped - missing or invalid anchored median")
            continue
        current_value, current_error = extract_anchor_current(metric, current, current_path, cache)
        if current_value is None:
            print(f"anchor coverage: {metric.label} skipped - current value unusable ({current_error})")
            continue
        if reference == 0:
            print(
                f"anchor coverage: {metric.label} skipped - zero reference median; "
                "percentage comparison is meaningless"
            )
            continue

        change = (current_value - reference) / reference
        drifted = exceeds_threshold_exactly(
            current_value,
            reference,
            metric.higher_is_better,
            metric.anchor_threshold,
        )
        compared += 1
        if drifted:
            drifts += 1
            direction = "higher is better" if metric.higher_is_better else "lower is better"
            print(
                f"anchor drift: {metric.label} current={current_value:.2f} "
                f"anchor={reference:.2f} change={change * 100:+.1f}% "
                f"(threshold {metric.anchor_threshold * 100:g}%, {direction})"
            )

    if drifts:
        print(
            f"anchor: compared {compared} metric(s); {drifts} drift(s) beyond thresholds "
            "(informational only)"
        )
    else:
        print(
            f"anchor: compared {compared} metric(s); no drift beyond thresholds "
            "(informational only)"
        )
    return compared


def parse_criterion_file(path):
    """Parse Criterion text output into ``{bench_name: median_ns}``."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}

    results = {}
    pending_name = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line:
            pending_name = None
            continue
        match = CRITERION_TIME_RE.search(line)
        if match:
            prefix = line[: match.start()].strip()
            name = prefix if prefix else pending_name
            pending_name = None
            if not name:
                continue
            median_val = float(match.group(3))
            unit = match.group(4)
            scale = CRITERION_UNIT_NS.get(unit)
            if scale is not None and math.isfinite(median_val) and median_val > 0:
                results[name] = median_val * scale
            continue
        if not raw_line[0].isspace() and not raw_line.startswith(
            ("Found ", "Benchmarking ", "Warning:", "Gnuplot", "running ")
        ):
            pending_name = line.strip()
        else:
            pending_name = None
    return results


def format_ns(ns):
    if ns >= 1e6:
        return f"{ns / 1e6:.2f} ms"
    if ns >= 1e3:
        return f"{ns / 1e3:.2f} µs"
    return f"{ns:.2f} ns"


def compare_criterion(baseline_path, current_path, threshold):
    curr_file = Path(current_path).parent / "criterion.txt"
    curr_benches = parse_criterion_file(curr_file)
    if not curr_benches:
        return

    prior_maps = []
    for res_file in prior_result_files(baseline_path, current_path):
        parsed = parse_criterion_file(Path(res_file).parent / "criterion.txt")
        if parsed:
            prior_maps.append(parsed)
    if not prior_maps:
        return

    compared = []
    faster = 0
    slower = 0
    for name, curr_ns in sorted(curr_benches.items()):
        hist = [m[name] for m in prior_maps if name in m]
        if not hist:
            continue
        base_ns = statistics.median(hist)
        if base_ns <= 0:
            continue
        delta = (curr_ns - base_ns) / base_ns
        if delta <= -threshold:
            faster += 1
        elif delta >= threshold:
            slower += 1
        compared.append((name, base_ns, curr_ns, delta))

    if not compared:
        return

    print(
        f"\nCriterion micro-benches (informational, {len(compared)} benchmarks vs "
        f"{len(prior_maps)} prior run(s); {faster} faster, {slower} slower beyond {threshold * 100:.0f}%):"
    )
    if len(compared) >= MIN_CRITERION_SKU_BENCHES:
        sku_scale = statistics.median(curr_ns / base_ns for _, base_ns, curr_ns, _ in compared)
        norm_rows = [
            (name, base_ns, curr_ns, delta, (curr_ns / base_ns) / sku_scale - 1.0)
            for name, base_ns, curr_ns, delta in compared
        ]
        outliers = [row for row in norm_rows if abs(row[4]) >= CRITERION_OUTLIER_THRESHOLD]
        print(
            f"  runner CPU scale (median): {sku_scale:.2f}x vs prior; "
            f"{len(outliers)} outlier(s) beyond +/-10% after SKU normalization"
        )
        if abs(sku_scale - 1.0) >= SKU_SHIFT_MIN_DELTA:
            if not outliers:
                print(
                    f"  all {len(compared)} micro-benchmarks within +/-10% "
                    f"after {sku_scale:.2f}x SKU normalization"
                )
                return
            outliers.sort(key=lambda row: abs(row[4]), reverse=True)
            print(f"{'Benchmark':<44} {'Baseline':>12} {'Current':>12} {'Raw':>8} {'Norm':>8}")
            print("-" * 89)
            for name, base_ns, curr_ns, delta, norm_delta in outliers[:25]:
                print(
                    f"{name:<44} {format_ns(base_ns):>12} {format_ns(curr_ns):>12} "
                    f"{delta * 100:>+7.1f}% {norm_delta * 100:>+7.1f}%"
                )
            return

    movers = [row for row in compared if abs(row[3]) >= min(0.10, threshold)]
    movers.sort(key=lambda row: abs(row[3]), reverse=True)
    if not movers:
        print("  all micro-benchmarks within +/-10% of prior median")
        return
    print(f"{'Benchmark':<44} {'Baseline':>12} {'Current':>12} {'Delta':>8}")
    print("-" * 80)
    for name, base_ns, curr_ns, delta in movers[:25]:
        print(f"{name:<44} {format_ns(base_ns):>12} {format_ns(curr_ns):>12} {delta * 100:>+7.1f}%")


def extract_ratio_value(leg_obj, path, tp_label=None):
    if not isinstance(leg_obj, dict):
        return None
    val = get_throughput(leg_obj, tp_label) if tp_label else get_nested(leg_obj, path)
    return float(val) if usable_number(val) and val > 0 else None


def compare_rust_go_ratios(baseline_path, current_path, current, prior_docs=None):
    """Print informational same-run Rust/Go ratio deltas to separate code moves from VM variance."""
    if prior_docs is None:
        prior_docs = load_prior_docs(baseline_path, current_path)
    if not prior_docs:
        return

    pairs = [
        ("rust", "go", "", [
            ("throughput", THROUGHPUT_LABEL, "throughput 64 MB x 1"),
            ("throughput", THROUGHPUT_1MB_LABEL, "throughput 1 MB x 10"),
            ("conn_rate.connections_per_sec", None, "conn_rate"),
            ("latency.p50_us", None, "latency p50"),
            ("latency.p99_us", None, "latency p99"),
            ("dns.qps", None, "DNS QPS"),
            ("dns.p99_us", None, "DNS p99"),
        ]),
        ("rust_proxied", "go_proxied", "proxied: ", [
            ("throughput", THROUGHPUT_LABEL, "throughput 64 MB x 1"),
            ("throughput", THROUGHPUT_1MB_LABEL, "throughput 1 MB x 10"),
            ("conn_rate.connections_per_sec", None, "conn_rate"),
            ("latency.p50_us", None, "latency p50"),
            ("latency.p99_us", None, "latency p99"),
            ("rss_load_bytes", None, "RSS load"),
        ]),
    ]
    for rust_key, prefix in SERVER_INBOUND_LEGS:
        go_key = "go_" + rust_key[len("rust_"):]
        pairs.append(
            (
                rust_key,
                go_key,
                prefix,
                [
                    ("throughput", THROUGHPUT_LABEL, "throughput 64 MB x 1"),
                    ("latency.p50_us", None, "latency p50"),
                    ("latency.p99_us", None, "latency p99"),
                ],
            )
        )

    ratio_rows = []
    for rust_key, go_key, prefix, specs in pairs:
        curr_r = current.get(rust_key)
        curr_g = current.get(go_key)
        if not (isinstance(curr_r, dict) and isinstance(curr_g, dict)):
            continue
        for path, tp_label, label in specs:
            cr = extract_ratio_value(curr_r, path, tp_label)
            cg = extract_ratio_value(curr_g, path, tp_label)
            if cr is None or cg is None:
                continue
            curr_ratio = cr / cg
            base_ratios = []
            for doc in prior_docs:
                br = extract_ratio_value(doc.get(rust_key), path, tp_label)
                bg = extract_ratio_value(doc.get(go_key), path, tp_label)
                if br is not None and bg is not None:
                    base_ratios.append(br / bg)
            if not base_ratios:
                continue
            base_ratio = statistics.median(base_ratios)
            delta = (curr_ratio - base_ratio) / base_ratio * 100.0
            ratio_rows.append((f"{prefix}{label}", base_ratio, curr_ratio, delta))

    if not ratio_rows:
        return

    print("\nVM-normalized Rust/Go ratio (informational — cancels runner CPU SKU drift):")
    print(f"{'Metric (Rust/Go)':<44} {'Base R/G':>10} {'Curr R/G':>10} {'Delta':>8}")
    print("-" * 76)
    for label, base_ratio, curr_ratio, delta in ratio_rows:
        print(f"{label:<44} {base_ratio:>9.2f}x {curr_ratio:>9.2f}x {delta:>+7.1f}%")


def compare(baseline_path, current_path, threshold, anchor_path=None):
    with open(current_path) as f:
        current = json.load(f)

    regressions = []
    rows = []
    prior_docs = load_prior_docs(baseline_path, current_path)
    sku_shift = detect_runner_sku_shift(prior_docs, current)

    # Direct leg + (when measured) the proxied-outbound leg (#558), then
    # the five server-inbound matrix legs in matrix order. Prior runs
    # without a key are ignored for that key inside load_baseline_rust.
    for key, prefix in (("rust", ""), ("rust_proxied", "proxied: "), *SERVER_INBOUND_LEGS):
        base_obj = load_baseline_rust(baseline_path, current_path, key=key)
        curr_obj = current.get(key) or {}
        before = len(rows)
        compare_leg(
            base_obj,
            curr_obj,
            prefix,
            threshold,
            rows,
            regressions,
            metrics=leg_metrics(key),
            sku_shift=sku_shift,
            prior_docs=prior_docs,
            current=current,
            rust_key=key,
        )
        if curr_obj and len(rows) == before:
            print(f"note: '{key}' present in current run but no baseline data — skipped")
        if not curr_obj and base_obj:
            print(f"note: '{key}' present in baseline but missing from current run — skipped")

    compare_sidecar_metrics(baseline_path, current_path, rows, regressions)

    if sku_shift is not None:
        if sku_shift.direction == "slow":
            print(
                f"\nrunner SKU: Go reference slowed {sku_shift.median_slowdown:.2f}x "
                f"({sku_shift.coherent_count}/{sku_shift.total_count} CPU-bound metrics slower) "
                "— gating paired CPU-bound metrics by VM-normalized Rust/Go ratio"
            )
        else:
            print(
                f"\nrunner SKU: Go reference sped up {sku_shift.median_slowdown:.2f}x "
                f"({sku_shift.coherent_count}/{sku_shift.total_count} CPU-bound metrics faster) "
                "— gating paired CPU-bound metrics by VM-normalized Rust/Go ratio"
            )

    print(f"\n{'Metric':<35} {'Baseline':>12} {'Current':>12} {'Delta':>8}  Status")
    print("-" * 80)
    for label, base, curr, pct, flag in rows:
        marker = " <-- REGRESSION" if flag.startswith("REGRESSED") else ""
        print(f"{label:<35} {base:>12.2f} {curr:>12.2f} {pct:>+7.1f}%  {flag}{marker}")

    compare_rust_go_ratios(baseline_path, current_path, current, prior_docs=prior_docs)
    compare_criterion(baseline_path, current_path, threshold)

    print()
    anchor_compared = 0
    if anchor_path is not None:
        anchor_compared = compare_anchor(anchor_path, current, current_path)

    if not rows and anchor_compared == 0:
        print(
            "WARNING: no comparable metrics — nothing was compared",
            file=sys.stderr,
        )
    threshold_description = rolling_threshold_description(threshold)
    if regressions:
        print(f"FAIL: {len(regressions)} regression(s) beyond {threshold_description}:")
        for r in regressions:
            print(f"  - {r}")
        print("::warning::benchmark regression(s) beyond rolling threshold - see compare output")
    else:
        print(f"PASS: no regressions beyond {threshold_description}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="Path to a baseline JSON, or a directory of run artifacts")
    parser.add_argument("current", help="Path to current run JSON")
    parser.add_argument("--threshold", type=float, default=0.05,
                        help="Regression threshold as a fraction (default: 0.05 = 5%%)")
    parser.add_argument("--anchor",
                        help="Optional fixed hosted-runner anchor JSON for informational drift output")
    args = parser.parse_args()
    try:
        compare(args.baseline, args.current, args.threshold, anchor_path=args.anchor)
    except Exception as exc:
        print(
            f"error: benchmark comparison failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
