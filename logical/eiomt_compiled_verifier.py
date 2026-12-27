#!/usr/bin/env python3
"""Verify EIoMT-Trust Compiled Profile P1 against semantic oracles."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


DENY = (0, 0, 0)


@dataclass
class Suite:
    name: str
    passed: int = 0
    failed: int = 0
    failures: list[str] | None = None

    def __post_init__(self) -> None:
        self.failures = [] if self.failures is None else self.failures

    def check(self, condition: bool, message: str) -> None:
        if condition:
            self.passed += 1
        else:
            self.failed += 1
            self.failures.append(message)

    @property
    def total(self) -> int:
        return self.passed + self.failed


class CompiledP1:
    def __init__(self, path: Path):
        self.profile = json.loads(path.read_text(encoding="utf-8"))
        self.enc = self.profile["encoding"]
        self.rev = {name: {code: label for label, code in values.items()}
                    for name, values in self.enc.items() if name != "constraint_bits"}

    def trust(self, current: int, evidence: int) -> int:
        try:
            return self.profile["trust_transition_table"][current][evidence]
        except (IndexError, TypeError):
            return self.enc["trust"]["untrusted"]

    def risk(self, network: int | None, scope: int | None, sensitivity: int | None) -> int:
        if network is None or scope is None or sensitivity is None:
            return self.enc["risk"]["undeterminedRisk"]
        try:
            if any(v not in (0, 1) for v in (network, scope, sensitivity)):
                raise IndexError
            return self.profile["risk_table"][network][scope][sensitivity]
        except (IndexError, TypeError):
            return self.enc["risk"]["undeterminedRisk"]

    def authorization(self, policy: int, trust: int, risk: int) -> tuple[int, int, int]:
        try:
            if policy not in (0, 1) or trust not in range(4) or risk not in range(4):
                raise IndexError
            raw = tuple(self.profile["authorization_tables"][policy][trust][risk])
        except (IndexError, TypeError):
            return DENY
        return self.enforce_output(raw)

    def enforce_output(self, raw: tuple[int, int, int]) -> tuple[int, int, int]:
        """Reject malformed or unsupported compiled outputs without escalation."""
        decision, mask, verification = raw
        supported = self.profile["supported_constraint_mask"]
        if mask & ~supported:
            return DENY
        if decision == self.enc["decision"]["permit"] and (mask or verification):
            return DENY
        if decision == self.enc["decision"]["permitWithRestrictions"]:
            if mask == 0 or verification != self.enc["verification"]["NONE"]:
                return DENY
        elif decision == self.enc["decision"]["requireAdditionalVerification"]:
            if mask != 0 or verification != self.enc["verification"]["STRONGER_AUTHENTICATION"]:
                return DENY
        elif decision == self.enc["decision"]["deny"]:
            if mask or verification:
                return DENY
        elif decision != self.enc["decision"]["permit"]:
            return DENY
        return raw

    def decode_constraints(self, mask: int) -> str:
        names = [name for name, bit in self.enc["constraint_bits"].items() if mask & bit]
        return "|".join(names)


def rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def verify_profile_shape(p1: CompiledP1) -> Suite:
    s = Suite("P1Structure")
    p = p1.profile
    s.check(len(p["trust_transition_table"]) == 4 and all(len(r) == 3 for r in p["trust_transition_table"]),
            "Trust table must be 4x3")
    s.check(len(p["risk_table"]) == 2 and all(len(n) == 2 for n in p["risk_table"]),
            "Risk table must start as 2x2")
    s.check(len(p["authorization_tables"]) == 2, "Two policy tables required")
    s.check(all(len(t) == 4 and all(len(r) == 4 for r in t) for t in p["authorization_tables"]),
            "Authorization tables must be 2x4x4")
    s.check(p["supported_constraint_mask"] == 3, "Only READ_ONLY and NO_FORWARD may be supported")
    return s


def verify_trust(p1: CompiledP1, base: Path) -> Suite:
    s = Suite("TrustEquivalence")
    for row in rows(base / "trust-oracle.csv"):
        actual = p1.trust(p1.enc["trust"][row["current_trust"]], p1.enc["evidence"][row["evidence_category"]])
        expected = p1.enc["trust"][row["next_trust"]]
        s.check(actual == expected, f'{row["case_id"]}: {actual} != {expected}')
    return s


def verify_risk(p1: CompiledP1, base: Path) -> Suite:
    s = Suite("RiskEquivalence")
    codes = {
        "network": {"TRUSTED_NETWORK": 0, "UNTRUSTED_NETWORK": 1},
        "scope": {"SAME_EDGE_DOMAIN": 0, "CROSS_EDGE_DOMAIN": 1},
        "sensitivity": {"moderateSensitivity": 0, "highSensitivity": 1},
    }
    for row in rows(base / "risk-oracle.csv"):
        actual = p1.risk(codes["network"].get(row["network_security"]),
                         codes["scope"].get(row["communication_scope"]),
                         codes["sensitivity"].get(row["resource_sensitivity"]))
        expected = p1.enc["risk"][row["expected_risk"]]
        s.check(actual == expected, f'{row["case_id"]}: {actual} != {expected}')
    return s


def verify_authorization(p1: CompiledP1, base: Path) -> Suite:
    s = Suite("AuthorizationEquivalenceAndSoundness")
    permitting = {p1.enc["decision"]["permit"], p1.enc["decision"]["permitWithRestrictions"]}
    for row in rows(base / "authorization-oracle.csv"):
        raw = p1.authorization(p1.enc["policy"][row["policy"]],
                               p1.enc["trust"][row["trust"]], p1.enc["risk"][row["risk"]])
        decision, mask, verification = raw
        expected_decision = p1.enc["decision"][row["decision"]]
        expected_mask = sum(p1.enc["constraint_bits"][x] for x in row["constraints"].split("|") if x)
        expected_verification = p1.enc["verification"][row["verification_code"] or "NONE"]
        s.check(raw == (expected_decision, expected_mask, expected_verification),
                f'{row["case_id"]}: {raw} != {(expected_decision, expected_mask, expected_verification)}')
        s.check(decision not in permitting or expected_decision in permitting,
                f'{row["case_id"]}: Permit_C without Permit_S')
    return s


def verify_fail_safe(p1: CompiledP1) -> Suite:
    s = Suite("FailSafeNegativeControls")
    tests = {
        "unsupported constraint bit SHORT_SESSION": p1.enforce_output((2, 4, 0)),
        "permit carrying constraints": p1.enforce_output((1, 1, 0)),
        "restricted permit without constraint": p1.enforce_output((2, 0, 0)),
        "unsupported verification code": p1.enforce_output((3, 0, 2)),
        "unknown decision code": p1.enforce_output((9, 0, 0)),
        "unknown policy code": p1.authorization(9, 3, 1),
        "unknown Trust code": p1.authorization(0, 9, 1),
        "unknown Risk code": p1.authorization(0, 3, 9),
    }
    for name, actual in tests.items():
        s.check(actual == DENY, f"{name}: {actual} != {DENY}")
    s.check(p1.trust(9, 0) == p1.enc["trust"]["untrusted"], "Unknown Trust input must degrade")
    s.check(p1.risk(9, 0, 0) == p1.enc["risk"]["undeterminedRisk"], "Unknown Risk input must remain unknown")
    return s


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    p1 = CompiledP1(args.artifacts_dir / "compiled-profile-p1.json")
    suites = [verify_profile_shape(p1), verify_trust(p1, args.artifacts_dir),
              verify_risk(p1, args.artifacts_dir), verify_authorization(p1, args.artifacts_dir),
              verify_fail_safe(p1)]
    report = {
        "profile": "EIoMT-Trust-P1",
        "status": "PASS" if all(s.failed == 0 for s in suites) else "FAIL",
        "total_assertions": sum(s.total for s in suites),
        "passed": sum(s.passed for s in suites), "failed": sum(s.failed for s in suites),
        "properties": {
            "semantic_compiled_equivalence": all(s.failed == 0 for s in suites[1:4]),
            "authorization_soundness": suites[3].failed == 0,
            "fail_safe_negative_controls": suites[4].failed == 0
        },
        "suites": [asdict(s) | {"total": s.total} for s in suites]
    }
    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.report:
        args.report.write_text(rendered + "\n", encoding="utf-8")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
