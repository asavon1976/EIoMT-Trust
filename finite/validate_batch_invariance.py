#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
import statistics
import time
from collections import defaultdict
from pathlib import Path

from src.compiler.evaluator import CompiledPolicyEvaluator, sha256_file
from src.compiler.oracle import StaticSemanticOracleCompiler
from src.compiler.state_space import PolicyState, encode_state

VALIDATOR_VERSION = "publication"

from src.compiler.invariance import SAMPLE_STATES, CANONICAL_ALIASES


def parse_args():
    p = argparse.ArgumentParser(
        description=(
            "Validate EIoMT-Trust batch invariance by comparing the batched OWL "
            "decision, isolated OWL decision, and compiled-policy decision."
        )
    )
    p.add_argument("--ontology", default="ontology/eiomt-trust.owl")
    p.add_argument("--artifact", default="compiled/policy")
    p.add_argument("--label", default="REPRODUCTION-BATCH")
    p.add_argument("--timeout", type=int, default=120, help="Real consistency timeout per isolated state.")
    return p.parse_args()


def load_batched_oracle(artifact: Path) -> dict[int, dict[str, str]]:
    path = artifact / "oracle_decisions.csv"
    if not path.exists():
        raise FileNotFoundError(path)
    rows: dict[int, dict[str, str]] = {}
    with path.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            rows[int(row["index"])] = row
    return rows


def main():
    args = parse_args()
    ontology = Path(args.ontology)
    artifact = Path(args.artifact)
    if not ontology.exists():
        raise FileNotFoundError(ontology)
    if not artifact.exists():
        raise FileNotFoundError(artifact)

    evaluator = CompiledPolicyEvaluator(artifact)
    batched = load_batched_oracle(artifact)

    # Group labels by state index so duplicate canonical projections do not
    # cause duplicate isolated reasoner initializations.
    labels_by_index: dict[int, list[str]] = defaultdict(list)
    state_by_index: dict[int, PolicyState] = {}
    for label, state in SAMPLE_STATES:
        idx = encode_state(state)
        labels_by_index[idx].append(label)
        state_by_index[idx] = state
    for alias, target in CANONICAL_ALIASES.items():
        target_state = next(state for label, state in SAMPLE_STATES if label == target)
        labels_by_index[encode_state(target_state)].append(alias)

    unique_indices = sorted(state_by_index)
    compiler = StaticSemanticOracleCompiler(
        ontology_path=str(ontology),
        consistency_timeout_seconds=args.timeout,
        batch_size=1,
        checkpoint_dir=None,
        resume=False,
        verbose=False,
    )

    print(f"EIoMT-Trust Batch-Invariance Gate")
    print(f"  ontology          : {ontology}")
    print(f"  artifact          : {artifact}")
    print(f"  unique states     : {len(unique_indices)}")
    print(f"  canonical aliases : {len(CANONICAL_ALIASES)}")
    print(f"  isolated timeout  : {args.timeout}s real/state")
    print("  comparison        : batched OWL == isolated OWL == compiled")

    started = time.perf_counter_ns()
    results = []
    failures = []

    for ordinal, idx in enumerate(unique_indices, start=1):
        state = state_by_index[idx]
        labels = labels_by_index[idx]
        if idx not in batched:
            raise RuntimeError(f"state index {idx} missing from artifact oracle_decisions.csv")
        batched_decision = batched[idx]["decision"]
        compiled_decision = evaluator.decision(state)

        report = compiler.compile_static_subset(
            batch_index=ordinal,
            indexed_states=((idx, state),),
        )
        row = report.rows[0]
        isolated_decision = row.decision
        ok = batched_decision == isolated_decision == compiled_decision

        record = {
            "ordinal": ordinal,
            "state_index": idx,
            "labels": labels,
            "state": state.to_dict(),
            "complete": state.complete,
            "batched_owl_decision": batched_decision,
            "isolated_owl_decision": isolated_decision,
            "compiled_decision": compiled_decision,
            "equivalent": ok,
            "isolated_inferred_request_types": list(row.inferred_request_types),
            "isolated_query_ms": row.query_ms,
            "isolated_batch_timings_ms": report.timings_ms,
        }
        results.append(record)
        if not ok:
            failures.append(record)

        label_text = ",".join(labels)
        print(
            f"  {ordinal:02d}/{len(unique_indices):02d} idx={idx:04d} "
            f"{label_text:36s}: {'PASS' if ok else 'FAIL'} | "
            f"batch={batched_decision:12s} isolated={isolated_decision:12s} "
            f"compiled={compiled_decision:12s} | query={row.query_ms:.3f} ms"
        )

    total_ms = (time.perf_counter_ns() - started) / 1_000_000.0
    isolated_query_times = [r["isolated_query_ms"] for r in results]
    complete_count = sum(1 for r in results if r["complete"])
    partial_count = len(results) - complete_count

    result = "PASS" if not failures else "FAIL"
    payload = {
        "validator": "EIoMT-Trust Batch-Invariance Gate",
        "validator_version": VALIDATOR_VERSION,
        "label": args.label,
        "ontology": str(ontology),
        "ontology_sha256": sha256_file(ontology),
        "artifact": str(artifact),
        "artifact_manifest": str(artifact / "policy_manifest.json"),
        "sample_definition": {
            "unique_states": len(unique_indices),
            "complete_states": complete_count,
            "partial_owa_states": partial_count,
            "canonical_aliases": CANONICAL_ALIASES,
        },
        "criterion": "batched OWL == isolated OWL == compiled",
        "results": results,
        "summary": {
            "passed": len(results) - len(failures),
            "expected": len(results),
            "failures": len(failures),
            "isolated_query_median_ms": statistics.median(isolated_query_times),
            "isolated_query_max_ms": max(isolated_query_times),
            "total_program_ms_before_jvm_shutdown": total_ms,
        },
        "result": result,
    }

    result_dir = Path("results/compiler")
    result_dir.mkdir(parents=True, exist_ok=True)
    result_path = result_dir / f"{args.label}-batch_invariance_report.json"
    result_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print("\nBatch-invariance summary")
    print(f"  triple agreement  : {len(results)-len(failures)}/{len(results)}")
    print(f"  complete sample   : {complete_count}")
    print(f"  partial / OWA     : {partial_count}")
    print(f"  query median ms   : {statistics.median(isolated_query_times):.3f}")
    print(f"  query max ms      : {max(isolated_query_times):.3f}")
    print(f"  result            : {result}")
    print(f"Result JSON         : {result_path}")

    if failures:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
