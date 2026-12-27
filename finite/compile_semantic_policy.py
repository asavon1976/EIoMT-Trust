#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path

from src.compiler.artifacts import write_compiled_artifact
from src.compiler.oracle import (
    COMPILER_VERSION,
    DEFAULT_BATCH_CONSISTENCY_TIMEOUT_SECONDS,
    DEFAULT_BATCH_SIZE,
    StaticSemanticOracleCompiler,
)
from src.compiler.state_space import (
    COMPLETE_STATES,
    PARTIAL_STATES,
    TOTAL_STATES,
    assert_state_space_invariants,
)
from src.compiler.evaluator import sha256_file


def parse_args():
    p = argparse.ArgumentParser(
        description="Compile EIoMT-Trust OWL semantics into a compact executable table."
    )
    p.add_argument("--ontology", default="ontology/eiomt-trust.owl")
    p.add_argument("--output", default="generated/policy")
    p.add_argument("--label", default="REPRODUCTION-COMPILATION")
    p.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=f"Static OWL states per reasoner instance (default: {DEFAULT_BATCH_SIZE}).",
    )
    p.add_argument(
        "--batch-timeout",
        type=int,
        default=DEFAULT_BATCH_CONSISTENCY_TIMEOUT_SECONDS,
        help=(
            "Real consistency timeout in seconds for each static batch "
            f"(default: {DEFAULT_BATCH_CONSISTENCY_TIMEOUT_SECONDS})."
        ),
    )
    p.add_argument(
        "--checkpoint-dir",
        default=None,
        help="Checkpoint directory. Default: results/compiler/checkpoints/<label>-bs<BATCH_SIZE>.",
    )
    p.add_argument(
        "--no-resume",
        action="store_true",
        help="Ignore existing compatible batch checkpoints and recompute all batches.",
    )
    return p.parse_args()


def main():
    args = parse_args()
    if Path(args.output).resolve() == Path("compiled/policy").resolve():
        raise ValueError("Choose a separate output directory for a new compilation.")
    assert_state_space_invariants()
    started = time.perf_counter_ns()

    checkpoint_dir = Path(args.checkpoint_dir) if args.checkpoint_dir else Path(
        "results/compiler/checkpoints"
    ) / f"{args.label}-bs{args.batch_size}"

    print(f"EIoMT-Trust Semantic Policy Compiler")
    print(f"  source ontology  : {args.ontology}")
    print(f"  total states     : {TOTAL_STATES}")
    print(f"  complete states  : {COMPLETE_STATES}")
    print(f"  partial/OWA      : {PARTIAL_STATES}")
    print("  derivation       : batched static OWL oracle -> compiled table")
    print(f"  batch size       : {args.batch_size}")
    print(f"  batch timeout    : {args.batch_timeout}s real")
    print(f"  checkpoint dir   : {checkpoint_dir}")
    print(f"  resume           : {not args.no_resume}")

    oracle = StaticSemanticOracleCompiler(
        args.ontology,
        consistency_timeout_seconds=args.batch_timeout,
        batch_size=args.batch_size,
        checkpoint_dir=checkpoint_dir,
        resume=not args.no_resume,
        verbose=True,
    ).derive()

    artifact = write_compiled_artifact(
        oracle,
        args.output,
        args.ontology,
        args.label,
        standalone_evaluator_source="compiled/policy/standalone_evaluator.py",
    )

    query_times = [row.query_ms for row in oracle.rows]
    counts = artifact["manifest"]["decision_counts"]
    eq = artifact["equivalence"]
    total_ms = (time.perf_counter_ns() - started) / 1_000_000.0

    print("\nOWL oracle")
    print(f"  consistent       : {oracle.consistent}")
    print(f"  batches          : {oracle.batch_count}")
    print(f"  batch size       : {oracle.batch_size}")
    print(f"  max axioms/batch : {oracle.max_batch_axioms_added}")
    print(f"  query median ms  : {statistics.median(query_times):.3f}")
    print(f"  query max ms     : {max(query_times):.3f}")
    print(f"  decision counts  : {counts}")

    print("\nEquivalence gate")
    print(f"  all states       : {eq['equivalent_states']}/{eq['total_states']}")
    print(
        f"  complete         : {eq['complete_equivalence']['passed']}/"
        f"{eq['complete_equivalence']['expected']}"
    )
    print(
        f"  partial / OWA    : {eq['partial_owa_equivalence']['passed']}/"
        f"{eq['partial_owa_equivalence']['expected']}"
    )
    print(f"  result           : {eq['result']}")

    result_dir = Path("results/compiler")
    result_dir.mkdir(parents=True, exist_ok=True)
    result_path = result_dir / f"{args.label}-compilation_report.json"
    result = {
        "compiler_version": COMPILER_VERSION,
        "label": args.label,
        "ontology": args.ontology,
        "ontology_sha256": sha256_file(args.ontology),
        "output": args.output,
        "state_space": {
            "total": TOTAL_STATES,
            "complete": COMPLETE_STATES,
            "partial_owa": PARTIAL_STATES,
        },
        "oracle": {
            "mode": "batched-static",
            "consistent": oracle.consistent,
            "batch_size": oracle.batch_size,
            "batch_count": oracle.batch_count,
            "max_batch_axioms_added": oracle.max_batch_axioms_added,
            "total_axioms_added_across_batches": oracle.total_axioms_added,
            "timings_ms": oracle.timings_ms,
            "query_median_ms": statistics.median(query_times),
            "query_max_ms": max(query_times),
            "decision_counts": counts,
            "batches": [
                {
                    "batch_index": b.batch_index,
                    "first_state_index": b.first_state_index,
                    "last_state_index": b.last_state_index,
                    "state_count": b.state_count,
                    "axioms_added": b.axioms_added,
                    "consistent": b.consistent,
                    "resumed_from_checkpoint": b.resumed_from_checkpoint,
                    "timings_ms": b.timings_ms,
                }
                for b in oracle.batch_reports
            ],
        },
        "equivalence": eq,
        "checkpoint_dir": str(checkpoint_dir),
        "total_program_ms": total_ms,
        "result": "PASS" if eq["result"] == "PASS" else "FAIL",
    }
    result_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"\nCompiled artifact : {args.output}")
    print(f"Result JSON       : {result_path}")
    if eq["result"] != "PASS":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
