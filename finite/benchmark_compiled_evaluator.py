#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import random
import resource
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from src.compiler.evaluator import CODE_TO_DECISION, CompiledPolicyEvaluator, sha256_file
from src.compiler.state_space import PolicyState, TOTAL_STATES, decode_state, encode_state

BENCHMARK_VERSION = "publication"
FROZEN_TABLE_SHA256 = "aecc973e8b35fff33bba55ac789d0fdb014d3179151aabfcb44f480b2095a873"
PUBLICATION_MANIFEST_SHA256 = "89c1209d3b8e86f267e3fa341dde40285c5afb1200c770500f675834c4e58bba"
FROZEN_ONTOLOGY_SHA256 = "38be902b2ad7250f339acc4e08418d1b29cd2a4a62534bea35152387b0e1483b"


def nearest_rank(values: list[int], percentile: float) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    rank = int((percentile / 100.0) * len(ordered) + 0.999999999)
    rank = max(1, min(len(ordered), rank))
    return ordered[rank - 1]


def summarize_ns(values: list[int]) -> dict:
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "min_ns": min(values),
        "median_ns": statistics.median(values),
        "mean_ns": statistics.mean(values),
        "p95_ns": nearest_rank(values, 95),
        "p99_ns": nearest_rank(values, 99),
        "max_ns": max(values),
        "median_us": statistics.median(values) / 1000.0,
        "p95_us": nearest_rank(values, 95) / 1000.0,
        "p99_us": nearest_rank(values, 99) / 1000.0,
        "max_us": max(values) / 1000.0,
    }


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None


def current_rss_kib() -> int | None:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        pass
    return None


def cgroup_snapshot() -> dict:
    result: dict[str, object] = {"available": False}
    try:
        lines = Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines()
        rel = None
        for line in lines:
            fields = line.split(":", 2)
            if len(fields) == 3 and fields[0] == "0":
                rel = fields[2]
                break
        if rel is None:
            return result
        base = Path("/sys/fs/cgroup") / rel.lstrip("/")
        result.update({"available": True, "relative_path": rel, "absolute_path": str(base)})
        for name in (
            "cpu.max", "cpu.stat", "memory.max", "memory.swap.max",
            "memory.current", "memory.peak", "memory.events",
        ):
            value = read_text(base / name)
            if value is not None:
                result[name.replace(".", "_")] = value
    except OSError:
        pass
    return result


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_frozen_identity(artifact: Path, ontology: Path) -> dict:
    table = artifact / "policy_table.bin"
    manifest = artifact / "policy_manifest.json"
    missing = [str(p) for p in (table, manifest, ontology) if not p.exists()]
    if missing:
        raise FileNotFoundError("missing frozen input(s): " + ", ".join(missing))

    actual = {
        "policy_table_sha256": file_sha256(table),
        "policy_manifest_sha256": file_sha256(manifest),
        "ontology_sha256": file_sha256(ontology),
    }
    expected = {
        "policy_table_sha256": FROZEN_TABLE_SHA256,
        "policy_manifest_sha256": PUBLICATION_MANIFEST_SHA256,
        "ontology_sha256": FROZEN_ONTOLOGY_SHA256,
    }
    mismatches = {
        key: {"expected": expected[key], "actual": actual[key]}
        for key in expected if expected[key] != actual[key]
    }
    if mismatches:
        raise RuntimeError("FROZEN ARTIFACT IDENTITY FAILURE: " + json.dumps(mismatches, sort_keys=True))

    manifest_json = json.loads(manifest.read_text(encoding="utf-8"))
    internal_table_hash = manifest_json["artifacts"]["policy_table.bin"]["sha256"]
    internal_ontology_hash = manifest_json["source_semantics"]["ontology_sha256"]
    if internal_table_hash != FROZEN_TABLE_SHA256:
        raise RuntimeError("manifest internal policy_table.bin hash does not match frozen hash")
    if internal_ontology_hash != FROZEN_ONTOLOGY_SHA256:
        raise RuntimeError("manifest source ontology hash does not match frozen hash")
    return {"expected": expected, "actual": actual, "result": "PASS"}


def deterministic_indices(count: int, seed: int) -> list[int]:
    rng = random.Random(seed)
    result: list[int] = []
    base = list(range(TOTAL_STATES))
    while len(result) < count:
        cycle = base.copy()
        rng.shuffle(cycle)
        result.extend(cycle[: max(0, min(TOTAL_STATES, count - len(result)))])
    return result


def calibrate_timer(samples: int = 20_000) -> dict:
    deltas = []
    for _ in range(samples):
        a = time.perf_counter_ns()
        b = time.perf_counter_ns()
        deltas.append(b - a)
    return summarize_ns(deltas)


def parse_args():
    parser = argparse.ArgumentParser(description="EIoMT-Trust Compiled Evaluator Benchmark")
    parser.add_argument("artifact", nargs="?", default="compiled/policy")
    parser.add_argument("--ontology", default="ontology/eiomt-trust.owl")
    parser.add_argument("--label", default="REPRODUCTION-P2")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--warmup", type=int, default=1000)
    parser.add_argument("--latency-cycles", type=int, default=10,
                        help="number of complete 972-state cycles for per-request latency")
    parser.add_argument("--throughput-calls", type=int, default=1_000_000)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.warmup < 0 or args.latency_cycles < 1 or args.throughput_calls < 1:
        raise SystemExit("invalid benchmark counts")

    artifact = Path(args.artifact)
    ontology = Path(args.ontology)

    identity = verify_frozen_identity(artifact, ontology)
    cgroup_before = cgroup_snapshot()
    rss_before = current_rss_kib()
    maxrss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    timer_overhead = calibrate_timer()

    load_t0 = time.perf_counter_ns()
    evaluator = CompiledPolicyEvaluator(artifact, verify_hash=True)
    load_ns = time.perf_counter_ns() - load_t0

    # Materialize the complete finite state space once. This is outside measured
    # decision latency and avoids conflating benchmark fixture creation with policy execution.
    all_states = [decode_state(i) for i in range(TOTAL_STATES)]

    warm_indices = deterministic_indices(args.warmup, args.seed - 1)
    for idx in warm_indices:
        evaluator.decision(all_states[idx])

    latency_count = args.latency_cycles * TOTAL_STATES
    latency_indices = deterministic_indices(latency_count, args.seed)

    encode_ns: list[int] = []
    lookup_ns: list[int] = []
    decision_ns: list[int] = []
    normalized_e2e_ns: list[int] = []
    decision_counts: Counter[str] = Counter()
    per_decision: dict[str, list[int]] = defaultdict(list)
    rows: list[dict] = []

    for ordinal, idx in enumerate(latency_indices, start=1):
        state = all_states[idx]

        t0 = time.perf_counter_ns()
        encoded = encode_state(state)
        t1 = time.perf_counter_ns()
        code = evaluator.table[encoded]
        decoded_decision = CODE_TO_DECISION[code]
        t2 = time.perf_counter_ns()

        t3 = time.perf_counter_ns()
        full_decision = evaluator.decision(state)
        t4 = time.perf_counter_ns()

        raw = state.to_dict()
        t5 = time.perf_counter_ns()
        normalized_state = PolicyState.from_mapping(raw)
        normalized_decision = evaluator.decision(normalized_state)
        t6 = time.perf_counter_ns()

        if encoded != idx:
            raise AssertionError(f"encoding mismatch: {encoded} != {idx}")
        if not (decoded_decision == full_decision == normalized_decision):
            raise AssertionError("decision-path mismatch")

        e = t1 - t0
        l = t2 - t1
        d = t4 - t3
        n = t6 - t5
        encode_ns.append(e)
        lookup_ns.append(l)
        decision_ns.append(d)
        normalized_e2e_ns.append(n)
        decision_counts[full_decision] += 1
        per_decision[full_decision].append(d)
        rows.append({
            "ordinal": ordinal,
            "state_index": idx,
            "decision": full_decision,
            "complete": int(state.complete),
            "encode_ns": e,
            "lookup_decode_ns": l,
            "decision_ns": d,
            "normalized_input_to_decision_ns": n,
        })

    # Amortized throughput: no per-call timing inside the measured loop.
    throughput_indices = deterministic_indices(min(args.throughput_calls, TOTAL_STATES), args.seed + 1)
    throughput_states = [all_states[i] for i in throughput_indices]
    if not throughput_states:
        raise AssertionError("empty throughput state list")

    wall_t0 = time.perf_counter_ns()
    cpu_t0 = time.process_time_ns()
    checksum = 0
    count = 0
    while count < args.throughput_calls:
        for state in throughput_states:
            decision = evaluator.decision(state)
            checksum += (1 if decision == "PERMIT" else 2 if decision == "DENY" else 3)
            count += 1
            if count >= args.throughput_calls:
                break
    cpu_ns = time.process_time_ns() - cpu_t0
    wall_ns = time.perf_counter_ns() - wall_t0

    rss_after = current_rss_kib()
    maxrss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    cgroup_after = cgroup_snapshot()

    summaries = {
        "encode": summarize_ns(encode_ns),
        "lookup_decode": summarize_ns(lookup_ns),
        "decision": summarize_ns(decision_ns),
        "normalized_input_to_decision": summarize_ns(normalized_e2e_ns),
        "decision_by_class": {name: summarize_ns(values) for name, values in sorted(per_decision.items())},
    }

    throughput = {
        "calls": args.throughput_calls,
        "wall_ns": wall_ns,
        "cpu_ns": cpu_ns,
        "calls_per_second": args.throughput_calls / (wall_ns / 1e9),
        "amortized_wall_ns_per_call": wall_ns / args.throughput_calls,
        "amortized_cpu_ns_per_call": cpu_ns / args.throughput_calls,
        "process_cpu_utilization_pct": (cpu_ns / wall_ns * 100.0) if wall_ns else 0.0,
        "checksum": checksum,
    }

    environment = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": sys.version,
        "pid": os.getpid(),
        "perf_counter_resolution_s": time.get_clock_info("perf_counter").resolution,
        "process_time_resolution_s": time.get_clock_info("process_time").resolution,
        "rss_before_kib": rss_before,
        "rss_after_kib": rss_after,
        "ru_maxrss_before_kib": maxrss_before,
        "ru_maxrss_after_kib": maxrss_after,
        "cgroup_before": cgroup_before,
        "cgroup_after": cgroup_after,
    }

    out_dir = Path("results/compiled_benchmark")
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{args.label}-compiled-evaluator-benchmark"
    json_path = out_dir / f"{stem}.json"
    csv_path = out_dir / f"{stem}-latency.csv"

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    result = {
        "benchmark": "EIoMT-Trust Compiled Evaluator Benchmark",
        "benchmark_version": BENCHMARK_VERSION,
        "label": args.label,
        "artifact": str(artifact),
        "ontology": str(ontology),
        "frozen_identity": identity,
        "configuration": {
            "seed": args.seed,
            "warmup_requests": args.warmup,
            "latency_cycles": args.latency_cycles,
            "latency_samples": latency_count,
            "throughput_calls": args.throughput_calls,
            "state_space_size": TOTAL_STATES,
            "policy_table_bytes": len(evaluator.table),
            "policy_load_once": True,
        },
        "artifact_load_ns": load_ns,
        "timer_overhead": timer_overhead,
        "latency": summaries,
        "latency_decision_counts": dict(sorted(decision_counts.items())),
        "throughput": throughput,
        "environment": environment,
        "latency_csv": str(csv_path),
        "result": "PASS",
    }
    json_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    d = summaries["decision"]
    ne2e = summaries["normalized_input_to_decision"]
    print("EIoMT-Trust Compiled Evaluator Benchmark")
    print("  frozen identity    : PASS")
    print(f"  table SHA-256      : {FROZEN_TABLE_SHA256}")
    print(f"  manifest SHA-256   : {PUBLICATION_MANIFEST_SHA256}")
    print(f"  ontology SHA-256   : {FROZEN_ONTOLOGY_SHA256}")
    print(f"  policy table bytes : {len(evaluator.table)}")
    print(f"  artifact load      : {load_ns / 1e6:.3f} ms")
    print(f"  warmup requests    : {args.warmup}")
    print(f"  latency samples    : {latency_count} ({args.latency_cycles} x {TOTAL_STATES})")
    print(f"  timer median       : {timer_overhead['median_ns']:.1f} ns")
    print("\nPer-request evaluator.decision(state)")
    print(f"  median             : {d['median_us']:.3f} us")
    print(f"  p95                : {d['p95_us']:.3f} us")
    print(f"  p99                : {d['p99_us']:.3f} us")
    print(f"  max                : {d['max_us']:.3f} us")
    print("\nNormalized context -> decision")
    print(f"  median             : {ne2e['median_us']:.3f} us")
    print(f"  p95                : {ne2e['p95_us']:.3f} us")
    print(f"  p99                : {ne2e['p99_us']:.3f} us")
    print("\nAmortized throughput loop")
    print(f"  calls              : {args.throughput_calls}")
    print(f"  calls/s            : {throughput['calls_per_second']:.1f}")
    print(f"  wall ns/call       : {throughput['amortized_wall_ns_per_call']:.1f}")
    print(f"  CPU utilization    : {throughput['process_cpu_utilization_pct']:.1f}%")
    print(f"  decisions latency  : {dict(sorted(decision_counts.items()))}")
    if cgroup_before.get("available"):
        print("\nEffective cgroup")
        print(f"  path               : {cgroup_before.get('relative_path')}")
        print(f"  cpu.max            : {cgroup_before.get('cpu_max', 'n/a')}")
        print(f"  memory.max         : {cgroup_before.get('memory_max', 'n/a')}")
        print(f"  memory.swap.max    : {cgroup_before.get('memory_swap_max', 'n/a')}")
    print("\nCOMPILED EVALUATOR BENCHMARK RESULT: PASS")
    print(f"Result JSON          : {json_path}")
    print(f"Latency CSV          : {csv_path}")


if __name__ == "__main__":
    main()
