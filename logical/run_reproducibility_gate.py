#!/usr/bin/env python3
"""Run the complete EIoMT-Trust reproducibility gate."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_json(command: list[str], cwd: Path) -> tuple[int, dict]:
    completed = subprocess.run(command, cwd=cwd, text=True, capture_output=True, check=False)
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        payload = {"status": "FAIL", "error": completed.stderr or completed.stdout}
    return completed.returncode, payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    base = args.artifacts_dir.resolve()
    manifest = json.loads((base / "reproducibility-manifest.json").read_text(encoding="utf-8"))

    integrity = []
    for item in manifest["artifacts"]:
        path = base / item["file"]
        actual = sha256(path) if path.is_file() else None
        integrity.append({
            "file": item["file"], "expected_sha256": item["sha256"],
            "actual_sha256": actual, "status": "PASS" if actual == item["sha256"] else "FAIL"
        })

    semantic_code, semantic = run_json([
        sys.executable, "eiomt_test_harness.py"
    ], base)
    compiled_code, compiled = run_json([
        sys.executable, "eiomt_compiled_verifier.py"
    ], base)

    checks = {
        "manifest_integrity": all(x["status"] == "PASS" for x in integrity),
        "semantic_gate": semantic_code == 0 and semantic.get("status") == "PASS",
        "compiled_gate": compiled_code == 0 and compiled.get("status") == "PASS",
        "semantic_compiled_equivalence": compiled.get("properties", {}).get("semantic_compiled_equivalence") is True,
        "authorization_soundness": compiled.get("properties", {}).get("authorization_soundness") is True,
        "fail_safe_negative_controls": compiled.get("properties", {}).get("fail_safe_negative_controls") is True,
    }
    report = {
        "package": "EIoMT-Trust-Reproducibility-Package",
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "assertions": {
            "semantic": semantic.get("total_assertions", 0),
            "compiled": compiled.get("total_assertions", 0),
            "total": semantic.get("total_assertions", 0) + compiled.get("total_assertions", 0)
        },
        "integrity": integrity,
        "semantic_report": semantic,
        "compiled_report": compiled,
    }
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.report:
        args.report.write_text(rendered + "\n", encoding="utf-8")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
