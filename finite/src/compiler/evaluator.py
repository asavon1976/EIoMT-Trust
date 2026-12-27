from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .state_space import PolicyState, TOTAL_STATES, encode_state

DECISION_TO_CODE = {
    "UNDETERMINED": 0,
    "PERMIT": 1,
    "DENY": 2,
    "SEMANTIC_ERROR": 3,
}
CODE_TO_DECISION = {value: key for key, value in DECISION_TO_CODE.items()}


def sha256_file(path: str | Path) -> str:
    p = Path(path)
    digest = hashlib.sha256()
    with p.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class CompiledPolicyEvaluator:
    """Stdlib-only evaluator for a compiled EIoMT-Trust policy table."""

    def __init__(self, artifact_dir: str | Path, verify_hash: bool = True):
        self.artifact_dir = Path(artifact_dir)
        manifest_path = self.artifact_dir / "policy_manifest.json"
        table_path = self.artifact_dir / "policy_table.bin"
        if not manifest_path.exists():
            raise FileNotFoundError(manifest_path)
        if not table_path.exists():
            raise FileNotFoundError(table_path)

        self.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.table = table_path.read_bytes()
        expected_states = int(self.manifest["state_space"]["total_states"])
        if expected_states != TOTAL_STATES:
            raise ValueError(
                f"artifact state-space mismatch: {expected_states} != {TOTAL_STATES}"
            )
        if len(self.table) != TOTAL_STATES:
            raise ValueError(
                f"compiled table length mismatch: {len(self.table)} != {TOTAL_STATES}"
            )
        if verify_hash:
            expected_hash = self.manifest["artifacts"]["policy_table.bin"]["sha256"]
            actual_hash = sha256_file(table_path)
            if actual_hash != expected_hash:
                raise ValueError("policy_table.bin SHA-256 mismatch")

    def decision(self, state: PolicyState) -> str:
        code = self.table[encode_state(state)]
        try:
            return CODE_TO_DECISION[code]
        except KeyError as exc:
            raise ValueError(f"unknown compiled decision code: {code}") from exc
