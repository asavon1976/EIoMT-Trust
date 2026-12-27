#!/usr/bin/env python3
"""Pure-Python structural gate; does not require OWLAPY/JVM."""
from pathlib import Path
import tempfile, json, hashlib

from src.compiler.state_space import (
    COMPLETE_STATES, PARTIAL_STATES, TOTAL_STATES,
    assert_state_space_invariants, decode_state, encode_state, iter_states,
)
from src.compiler.evaluator import CompiledPolicyEvaluator


def main():
    assert_state_space_invariants()
    states = list(iter_states())
    assert len(states) == 972
    assert sum(s.complete for s in states) == 96
    assert TOTAL_STATES == 972 and COMPLETE_STATES == 96 and PARTIAL_STATES == 876

    # Synthetic artifact validates binary indexing/evaluator independently of OWL.
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        table = bytes((i % 3 for i in range(TOTAL_STATES)))
        (d/"policy_table.bin").write_bytes(table)
        digest = hashlib.sha256(table).hexdigest()
        (d/"policy_manifest.json").write_text(json.dumps({
            "state_space": {"total_states": TOTAL_STATES},
            "artifacts": {"policy_table.bin": {"sha256": digest}},
        }), encoding="utf-8")
        evaluator = CompiledPolicyEvaluator(d)
        for i in (0,1,2,10,95,96,500,971):
            code = table[i]
            expected = {0:"UNDETERMINED",1:"PERMIT",2:"DENY"}[code]
            assert evaluator.decision(decode_state(i)) == expected
            assert encode_state(decode_state(i)) == i

    print("Semantic Policy Compiler structural gate: PASS")
    print(f"  total states    : {TOTAL_STATES}")
    print(f"  complete states : {COMPLETE_STATES}")
    print(f"  partial / OWA   : {PARTIAL_STATES}")
    print("  encoding        : bijective")
    default_batch_size = 48
    default_batches = (TOTAL_STATES + default_batch_size - 1) // default_batch_size
    assert default_batches == 21

    print("  evaluator       : synthetic binary PASS")
    print(f"  default batching: {default_batches} batches (48 states; final batch 12)")


if __name__ == "__main__":
    main()
