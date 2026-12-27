#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from src.compiler.evaluator import CompiledPolicyEvaluator
from src.compiler.state_space import COMPLETE_STATES, DIMENSION_NAMES, PARTIAL_STATES, TOTAL_STATES, PolicyState

SCENARIO_PROJECTIONS = {
    "S1": (PolicyState("TRUE", "AUTHORIZED", "AUTHORIZED", "NORMAL", "STANDARD", "HIGH"), "PERMIT"),
    "S2": (PolicyState("FALSE", "AUTHORIZED", "AUTHORIZED", "NORMAL", "STANDARD", "HIGH"), "DENY"),
    "S3": (PolicyState("TRUE", "UNAUTHORIZED", "AUTHORIZED", "NORMAL", "STANDARD", "HIGH"), "DENY"),
    "S4": (PolicyState("TRUE", "AUTHORIZED", "UNAUTHORIZED", "NORMAL", "STANDARD", "HIGH"), "DENY"),
    "S5": (PolicyState("TRUE", "AUTHORIZED", "AUTHORIZED", "NORMAL", "STANDARD", "LOW"), "DENY"),
    "S6": (PolicyState("TRUE", "AUTHORIZED", "AUTHORIZED", "NORMAL", "CRITICAL", "MEDIUM"), "DENY"),
    "S7": (PolicyState("TRUE", "AUTHORIZED", "UNAUTHORIZED", "EMERGENCY", "STANDARD", "HIGH"), "PERMIT"),
    "S8": (PolicyState("TRUE", "AUTHORIZED", "UNAUTHORIZED", "EMERGENCY", "STANDARD", "LOW"), "DENY"),
    "S9": (PolicyState("TRUE", "AUTHORIZED", "AUTHORIZED", "EMERGENCY", "CRITICAL", "HIGH"), "PERMIT"),
    "S10-A": (PolicyState("TRUE", "AUTHORIZED", "AUTHORIZED", "NORMAL", "STANDARD", "HIGH"), "PERMIT"),
    "S10-B": (PolicyState("TRUE", "AUTHORIZED", "AUTHORIZED", "NORMAL", "STANDARD", "LOW"), "DENY"),
    "OWA-MISSING-AUTH": (PolicyState("UNKNOWN", "AUTHORIZED", "AUTHORIZED", "NORMAL", "STANDARD", "HIGH"), "UNDETERMINED"),
}


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("artifact", nargs="?", default="compiled/policy")
    return p.parse_args()


def main():
    args = parse_args()
    artifact = Path(args.artifact)
    evaluator = CompiledPolicyEvaluator(artifact)
    oracle_path = artifact / "oracle_decisions.csv"
    if not oracle_path.exists():
        raise FileNotFoundError(oracle_path)

    total = complete = partial = 0
    mismatches = []
    with oracle_path.open("r", encoding="utf-8", newline="") as handle:
        for record in csv.DictReader(handle):
            state = PolicyState.from_mapping(record)
            expected = record["decision"]
            actual = evaluator.decision(state)
            total += 1
            if expected != actual:
                mismatches.append({"index": record["index"], "expected": expected, "actual": actual, **state.to_dict()})
            elif state.complete:
                complete += 1
            else:
                partial += 1

    print("Compiled-policy exhaustive validation")
    print(f"  total equivalence : {total-len(mismatches)}/{TOTAL_STATES}")
    print(f"  complete states   : {complete}/{COMPLETE_STATES}")
    print(f"  partial / OWA     : {partial}/{PARTIAL_STATES}")
    if mismatches:
        print(f"  mismatches        : {len(mismatches)}")

    scenario_failures = []
    print("\nCanonical scenario projection")
    for label, (state, expected) in SCENARIO_PROJECTIONS.items():
        actual = evaluator.decision(state)
        ok = actual == expected
        print(f"  {label:16s}: {'PASS' if ok else 'FAIL'} -> {actual}")
        if not ok:
            scenario_failures.append((label, expected, actual))

    result = "PASS" if not mismatches and not scenario_failures else "FAIL"
    print(f"\nCOMPILED POLICY RESULT: {result}")
    if result != "PASS":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
