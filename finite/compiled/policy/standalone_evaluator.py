#!/usr/bin/env python3
"""Standalone stdlib-only EIoMT-Trust compiled-policy evaluator.

Copy this file together with policy_manifest.json and policy_table.bin.
No OWLAPY, JVM, OWLAPI or Openllet dependency is required.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

DIMENSION_ORDER = ("authentication", "role", "location", "context", "resource", "trust")
CODE_TO_DECISION = {0: "UNDETERMINED", 1: "PERMIT", 2: "DENY", 3: "SEMANTIC_ERROR"}


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--artifact", default=".")
    for name in DIMENSION_ORDER:
        p.add_argument(f"--{name}", required=True)
    return p.parse_args()


def main():
    args = parse_args()
    artifact = Path(args.artifact)
    manifest = json.loads((artifact / "policy_manifest.json").read_text(encoding="utf-8"))
    table = (artifact / "policy_table.bin").read_bytes()
    dimensions = manifest["state_space"]["dimensions"]
    index = 0
    for dim in dimensions:
        name = dim["name"]
        values = dim["values"]
        value = getattr(args, name).upper()
        if value not in values:
            raise SystemExit(f"invalid {name}={value}; allowed={values}")
        index = index * len(values) + values.index(value)
    print(CODE_TO_DECISION[table[index]])


if __name__ == "__main__":
    main()
