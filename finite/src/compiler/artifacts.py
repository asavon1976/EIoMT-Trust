from __future__ import annotations

import csv
import hashlib
import json
import shutil
from collections import Counter
from pathlib import Path

from src.compiler.evaluator import DECISION_TO_CODE, CompiledPolicyEvaluator, sha256_file
from src.compiler.state_space import (
    COMPLETE_STATES,
    DIMENSIONS,
    DIMENSION_NAMES,
    PARTIAL_STATES,
    RADICES,
    TOTAL_STATES,
    PolicyState,
)

COMPILER_VERSION = "publication"
ARTIFACT_SCHEMA_VERSION = 1


def _write_csv(rows, path: Path, include_types: bool) -> None:
    fieldnames = ["index", *DIMENSION_NAMES, "complete", "decision"]
    if include_types:
        fieldnames += ["request_name", "query_ms", "inferred_request_types"]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            state = row.state
            record = {
                "index": row.index,
                **state.to_dict(),
                "complete": int(state.complete),
                "decision": row.decision,
            }
            if include_types:
                record.update(
                    request_name=row.request_name,
                    query_ms=f"{row.query_ms:.6f}",
                    inferred_request_types=";".join(row.inferred_request_types),
                )
            writer.writerow(record)


def write_compiled_artifact(
    oracle,
    output_dir: str | Path,
    ontology_path: str | Path,
    label: str,
    standalone_evaluator_source: str | Path | None = None,
) -> dict:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    rows = sorted(oracle.rows, key=lambda row: row.index)
    if len(rows) != TOTAL_STATES:
        raise ValueError(f"oracle row count mismatch: {len(rows)} != {TOTAL_STATES}")
    if [row.index for row in rows] != list(range(TOTAL_STATES)):
        raise ValueError("oracle indexes are not contiguous")

    table_path = output / "policy_table.bin"
    csv_path = output / "policy_table.csv"
    oracle_path = output / "oracle_decisions.csv"
    manifest_path = output / "policy_manifest.json"

    table = bytes(DECISION_TO_CODE[row.decision] for row in rows)
    table_path.write_bytes(table)
    _write_csv(rows, csv_path, include_types=False)
    _write_csv(rows, oracle_path, include_types=True)

    if standalone_evaluator_source is not None:
        src = Path(standalone_evaluator_source)
        if src.exists():
            shutil.copy2(src, output / "standalone_evaluator.py")

    decision_counts = Counter(row.decision for row in rows)
    complete_counts = Counter(row.decision for row in rows if row.state.complete)
    partial_counts = Counter(row.decision for row in rows if not row.state.complete)

    ontology_hash = sha256_file(ontology_path)
    manifest = {
        "compiler": "EIoMT-Trust Semantic Policy Compiler",
        "compiler_version": COMPILER_VERSION,
        "artifact_schema_version": ARTIFACT_SCHEMA_VERSION,
        "label": label,
        "source_semantics": {
            "ontology_path": str(ontology_path),
            "ontology_sha256": ontology_hash,
            "oracle_reasoner": "Openllet via OWLAPY/OWLAPI",
            "derivation_mode": "batched static ABox; every batch populated before reasoner construction; no per-state online mutation",
        },
        "state_space": {
            "dimensions": [
                {"name": name, "values": list(values)} for name, values in DIMENSIONS
            ],
            "radices": list(RADICES),
            "total_states": TOTAL_STATES,
            "complete_states": COMPLETE_STATES,
            "partial_states": PARTIAL_STATES,
            "unknown_semantics": (
                "UNKNOWN is represented in the OWL oracle as missing data values "
                "for authentication/trust or a parent-only semantic individual for "
                "role/location/context/resource; decisions are derived by OWL, not guessed."
            ),
        },
        "decision_encoding": DECISION_TO_CODE,
        "decision_counts": dict(sorted(decision_counts.items())),
        "complete_decision_counts": dict(sorted(complete_counts.items())),
        "partial_decision_counts": dict(sorted(partial_counts.items())),
        "artifacts": {},
    }

    # Manifest hashes intentionally cover deployable payloads, not the manifest itself.
    for filename in ("policy_table.bin", "policy_table.csv", "oracle_decisions.csv"):
        p = output / filename
        manifest["artifacts"][filename] = {
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
        }
    if (output / "standalone_evaluator.py").exists():
        p = output / "standalone_evaluator.py"
        manifest["artifacts"][p.name] = {
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
        }

    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Independent deserialize/index/evaluate pass over every state.
    evaluator = CompiledPolicyEvaluator(output)
    mismatches = []
    complete_ok = 0
    partial_ok = 0
    for row in rows:
        actual = evaluator.decision(row.state)
        if actual != row.decision:
            mismatches.append(
                {"index": row.index, "expected": row.decision, "actual": actual, **row.state.to_dict()}
            )
        elif row.state.complete:
            complete_ok += 1
        else:
            partial_ok += 1

    equivalence = {
        "total_states": TOTAL_STATES,
        "equivalent_states": TOTAL_STATES - len(mismatches),
        "mismatches": mismatches,
        "complete_equivalence": {"passed": complete_ok, "expected": COMPLETE_STATES},
        "partial_owa_equivalence": {"passed": partial_ok, "expected": PARTIAL_STATES},
        "result": "PASS" if not mismatches else "FAIL",
    }
    (output / "equivalence_report.json").write_text(
        json.dumps(equivalence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {"manifest": manifest, "equivalence": equivalence}
