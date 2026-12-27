#!/usr/bin/env python3
"""Compute the RQ4 replica-level statistics and percentile-bootstrap intervals."""
import argparse
import csv
import json
from pathlib import Path

import numpy as np

PROFILES = ("P2", "P3-A", "P3-B", "P3-C")
RESAMPLES = 100_000
SEED = 2026
LATENCY_KEYS = (
    "encode_median_us", "lookup_decode_median_us",
    "decision_median_us", "context_median_us",
)


def recorded_rows(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def benchmark_rows(directory):
    rows = []
    for path in sorted(directory.glob("*-compiled-evaluator-benchmark.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        profile, replica = report["label"].rsplit("-", 1)
        cfg = report["configuration"]
        if (report["result"] != "PASS" or report["frozen_identity"]["result"] != "PASS"
                or cfg["seed"] != SEED or cfg["warmup_requests"] != 1000
                or cfg["latency_cycles"] != 10 or cfg["latency_samples"] != 9720
                or cfg["throughput_calls"] != 1_000_000 or cfg["state_space_size"] != 972):
            raise ValueError(f"Incompatible benchmark report: {path.name}")
        latency, throughput, environment = (report[k] for k in ("latency", "throughput", "environment"))
        before, after = environment["cgroup_before"], environment["cgroup_after"]
        counters = lambda record: dict((k, int(v)) for k, v in
                                       (line.split() for line in record["cpu_stat"].splitlines()))
        cb, ca = counters(before), counters(after)
        rows.append({
            "profile": profile, "run": replica, "result": report["result"],
            "identity": report["frozen_identity"]["result"],
            "encode_median_us": latency["encode"]["median_us"],
            "lookup_decode_median_us": latency["lookup_decode"]["median_us"],
            "decision_median_us": latency["decision"]["median_us"],
            "context_median_us": latency["normalized_input_to_decision"]["median_us"],
            "decision_max_us": latency["decision"]["max_us"],
            "throughput_calls_s": throughput["calls_per_second"],
            "cpu_util_pct": throughput["process_cpu_utilization_pct"],
            "rss_after_kib": environment["rss_after_kib"],
            "cpu_max": after["cpu_max"], "memory_max": after["memory_max"],
            "memory_swap_max": after["memory_swap_max"],
            "cgroup_periods": ca["nr_periods"] - cb["nr_periods"],
            "cgroup_throttled_periods": ca["nr_throttled"] - cb["nr_throttled"],
        })
    return rows


def analyze(rows):
    if len(rows) != 40:
        raise ValueError("Expected 40 replicas, ten per profile.")
    profiles = {}
    throughputs = {}
    expected_profiles = {
        "P2": ("max 100000", "max", "max"),
        "P3-A": ("100000 100000", "536870912", "0"),
        "P3-B": ("50000 100000", "402653184", "0"),
        "P3-C": ("25000 100000", "268435456", "0"),
    }
    for profile in PROFILES:
        group = sorted((r for r in rows if r["profile"] == profile), key=lambda r: int(r["run"][1:]))
        if (len(group) != 10 or {r["run"] for r in group} != {f"R{i}" for i in range(1, 11)}
                or any(r["result"] != "PASS" or r["identity"] != "PASS"
                       or tuple(r[k] for k in ("cpu_max", "memory_max", "memory_swap_max"))
                       != expected_profiles[profile] for r in group)):
            raise ValueError(f"Invalid replica set or resource configuration: {profile}")
        def values(key):
            return np.array([float(r[key]) for r in group], dtype=float)
        def describe(key):
            a = values(key)
            return {"mean": float(a.mean()), "sample_sd": float(a.std(ddof=1))}
        tp = values("throughput_calls_s")
        throughputs[profile] = tp
        rng = np.random.default_rng(SEED)
        ci = np.percentile(rng.choice(tp, (RESAMPLES, len(tp)), replace=True).mean(axis=1), [2.5, 97.5])
        profiles[profile] = {
            "latency_us": {key: describe(key) for key in LATENCY_KEYS},
            "decision_max_us": float(values("decision_max_us").max()),
            "throughput_calls_s": {**describe("throughput_calls_s"), "bootstrap_ci95": ci.tolist()},
            "cpu_util_pct_mean": float(values("cpu_util_pct").mean()),
            "rss_mib_mean": float(values("rss_after_kib").mean() / 1024),
            "cgroup_periods": sum(int(r["cgroup_periods"]) for r in group),
            "cgroup_throttled_periods": sum(int(r["cgroup_throttled_periods"]) for r in group),
        }
    base = throughputs["P2"]
    control = throughputs["P3-A"]
    for profile, tp in throughputs.items():
        profiles[profile]["throughput_relative_to_P2_pct"] = float(100 * tp.mean() / base.mean())
    rng = np.random.default_rng(SEED)
    a = rng.choice(base, (RESAMPLES, len(base)), replace=True).mean(axis=1)
    b = rng.choice(control, (RESAMPLES, len(control)), replace=True).mean(axis=1)
    relative = 100 * (b - a) / a
    return {
        "replicas_per_profile": 10, "bootstrap_resamples": RESAMPLES, "bootstrap_seed": SEED,
        "profiles": profiles,
        "P3-A_vs_P2": {
            "relative_difference_pct": float(100 * (control.mean() - base.mean()) / base.mean()),
            "bootstrap_relative_difference_ci95_pct": np.percentile(relative, [2.5, 97.5]).tolist(),
            "cliffs_delta": float(np.sign(control[:, None] - base[None, :]).mean()),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports-dir", type=Path, help="Analyze a complete new set of 40 benchmark JSON reports")
    args = parser.parse_args()
    rows = benchmark_rows(args.reports_dir) if args.reports_dir else recorded_rows(Path(__file__).with_name("replica_summary.csv"))
    print(json.dumps(analyze(rows), indent=2))


if __name__ == "__main__":
    main()
