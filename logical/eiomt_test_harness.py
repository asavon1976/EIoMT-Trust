#!/usr/bin/env python3
"""Executable semantic test harness for EIoMT-Trust MESP."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Iterable


READ_ONLY_NO_FORWARD = "READ_ONLY|NO_FORWARD"
STRONGER_AUTHENTICATION = "STRONGER_AUTHENTICATION"


@dataclass(frozen=True)
class AuthorizationResult:
    decision: str
    constraints: str = ""
    verification_code: str = ""


@dataclass
class SuiteResult:
    name: str
    passed: int = 0
    failed: int = 0
    failures: list[str] | None = None

    def __post_init__(self) -> None:
        if self.failures is None:
            self.failures = []

    @property
    def total(self) -> int:
        return self.passed + self.failed

    def check(self, condition: bool, message: str) -> None:
        if condition:
            self.passed += 1
        else:
            self.failed += 1
            self.failures.append(message)


TRUST_TRANSITIONS = {
    ("undetermined", "POSITIVE"): "conditional",
    ("undetermined", "NEGATIVE_NONCRITICAL"): "untrusted",
    ("undetermined", "CRITICAL_NEGATIVE"): "untrusted",
    ("untrusted", "POSITIVE"): "untrusted",
    ("untrusted", "NEGATIVE_NONCRITICAL"): "untrusted",
    ("untrusted", "CRITICAL_NEGATIVE"): "untrusted",
    ("conditional", "POSITIVE"): "trusted",
    ("conditional", "NEGATIVE_NONCRITICAL"): "undetermined",
    ("conditional", "CRITICAL_NEGATIVE"): "untrusted",
    ("trusted", "POSITIVE"): "trusted",
    ("trusted", "NEGATIVE_NONCRITICAL"): "conditional",
    ("trusted", "CRITICAL_NEGATIVE"): "untrusted",
}


def evaluate_trust(current_trust: str, evidence_category: str) -> str:
    try:
        return TRUST_TRANSITIONS[(current_trust, evidence_category)]
    except KeyError as exc:
        raise ValueError(f"Unsupported Trust input: {exc.args[0]}") from exc


def evaluate_risk(network: str, scope: str, sensitivity: str) -> str:
    if not network or not scope or not sensitivity:
        return "undeterminedRisk"
    allowed = {
        "network": {"TRUSTED_NETWORK", "UNTRUSTED_NETWORK"},
        "scope": {"SAME_EDGE_DOMAIN", "CROSS_EDGE_DOMAIN"},
        "sensitivity": {"moderateSensitivity", "highSensitivity"},
    }
    values = {"network": network, "scope": scope, "sensitivity": sensitivity}
    for dimension, value in values.items():
        if value not in allowed[dimension]:
            raise ValueError(f"Unsupported {dimension}: {value}")
    adverse = sum(
        (
            network == "UNTRUSTED_NETWORK",
            scope == "CROSS_EDGE_DOMAIN",
            sensitivity == "highSensitivity",
        )
    )
    return ("lowRisk", "mediumRisk", "highRisk", "highRisk")[adverse]


def evaluate_authorization(policy: str, trust: str, risk: str) -> AuthorizationResult:
    if policy not in {"NORMAL", "EMERGENCY"}:
        raise ValueError(f"Unsupported policy: {policy}")
    if trust not in {"undetermined", "untrusted", "conditional", "trusted"}:
        raise ValueError(f"Unsupported Trust: {trust}")
    if risk not in {"undeterminedRisk", "lowRisk", "mediumRisk", "highRisk"}:
        raise ValueError(f"Unsupported Risk: {risk}")

    # Dominant fail-safe rules.
    if trust == "untrusted":
        return AuthorizationResult("deny")
    if risk == "undeterminedRisk":
        return AuthorizationResult(
            "requireAdditionalVerification", verification_code=STRONGER_AUTHENTICATION
        )

    if policy == "NORMAL":
        table = {
            ("undetermined", "lowRisk"): AuthorizationResult(
                "requireAdditionalVerification", verification_code=STRONGER_AUTHENTICATION
            ),
            ("undetermined", "mediumRisk"): AuthorizationResult("deny"),
            ("undetermined", "highRisk"): AuthorizationResult("deny"),
            ("conditional", "lowRisk"): AuthorizationResult(
                "permitWithRestrictions", READ_ONLY_NO_FORWARD
            ),
            ("conditional", "mediumRisk"): AuthorizationResult(
                "requireAdditionalVerification", verification_code=STRONGER_AUTHENTICATION
            ),
            ("conditional", "highRisk"): AuthorizationResult("deny"),
            ("trusted", "lowRisk"): AuthorizationResult("permit"),
            ("trusted", "mediumRisk"): AuthorizationResult(
                "permitWithRestrictions", READ_ONLY_NO_FORWARD
            ),
            ("trusted", "highRisk"): AuthorizationResult("deny"),
        }
    else:
        table = {
            ("undetermined", "lowRisk"): AuthorizationResult(
                "requireAdditionalVerification", verification_code=STRONGER_AUTHENTICATION
            ),
            ("undetermined", "mediumRisk"): AuthorizationResult(
                "requireAdditionalVerification", verification_code=STRONGER_AUTHENTICATION
            ),
            ("undetermined", "highRisk"): AuthorizationResult("deny"),
            ("conditional", "lowRisk"): AuthorizationResult(
                "permitWithRestrictions", READ_ONLY_NO_FORWARD
            ),
            ("conditional", "mediumRisk"): AuthorizationResult(
                "permitWithRestrictions", READ_ONLY_NO_FORWARD
            ),
            ("conditional", "highRisk"): AuthorizationResult(
                "requireAdditionalVerification", verification_code=STRONGER_AUTHENTICATION
            ),
            ("trusted", "lowRisk"): AuthorizationResult("permit"),
            ("trusted", "mediumRisk"): AuthorizationResult(
                "permitWithRestrictions", READ_ONLY_NO_FORWARD
            ),
            ("trusted", "highRisk"): AuthorizationResult(
                "permitWithRestrictions", READ_ONLY_NO_FORWARD
            ),
        }
    return table[(trust, risk)]


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def run_trust_oracle(base: Path) -> SuiteResult:
    result = SuiteResult("TrustOracle")
    for row in read_csv(base / "trust-oracle.csv"):
        actual = evaluate_trust(row["current_trust"], row["evidence_category"])
        result.check(actual == row["next_trust"], f'{row["case_id"]}: {actual}')
    result.check(len(TRUST_TRANSITIONS) == 12, "Trust domain is not exhaustive")
    return result


def run_risk_oracle(base: Path) -> SuiteResult:
    result = SuiteResult("RiskOracle")
    rows = read_csv(base / "risk-oracle.csv")
    for row in rows:
        actual = evaluate_risk(
            row["network_security"], row["communication_scope"], row["resource_sensitivity"]
        )
        result.check(actual == row["expected_risk"], f'{row["case_id"]}: {actual}')
    complete = [r for r in rows if all((r["network_security"], r["communication_scope"], r["resource_sensitivity"]))]
    result.check(len(complete) == 8, "Risk complete domain must contain 8 cases")
    return result


def run_authorization_oracle(base: Path) -> SuiteResult:
    result = SuiteResult("AuthorizationOracle")
    rows = read_csv(base / "authorization-oracle.csv")
    seen: set[tuple[str, str, str]] = set()
    for row in rows:
        key = (row["policy"], row["trust"], row["risk"])
        seen.add(key)
        actual = evaluate_authorization(*key)
        expected = AuthorizationResult(
            row["decision"], row["constraints"], row["verification_code"]
        )
        result.check(actual == expected, f'{row["case_id"]}: {actual} != {expected}')
    result.check(len(seen) == 32, "Authorization domain must contain 32 unique cases")
    result.check(
        all(evaluate_authorization(p, "untrusted", r).decision == "deny"
            for p in ("NORMAL", "EMERGENCY")
            for r in ("undeterminedRisk", "lowRisk", "mediumRisk", "highRisk")),
        "Untrusted override violated",
    )
    result.check(
        all(evaluate_authorization(p, t, "undeterminedRisk").decision != "permit"
            for p in ("NORMAL", "EMERGENCY")
            for t in ("undetermined", "untrusted", "conditional", "trusted")),
        "Unknown risk produced permit",
    )
    return result


def execute_trace() -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    trust = "undetermined"
    common = {
        "network": "TRUSTED_NETWORK", "scope": "SAME_EDGE_DOMAIN",
        "clinical": "NORMAL", "risk": "", "policy": "", "decision": "", "constraints": "",
    }
    previous = trust
    trust = evaluate_trust(trust, "POSITIVE")
    rows.append({"step": "ST1", "event": "POSITIVE_EVIDENCE", "previous_trust": previous,
                 "next_trust": trust, **common})
    previous = trust
    trust = evaluate_trust(trust, "POSITIVE")
    rows.append({"step": "ST2", "event": "POSITIVE_EVIDENCE", "previous_trust": previous,
                 "next_trust": trust, **common})

    risk = evaluate_risk("TRUSTED_NETWORK", "SAME_EDGE_DOMAIN", "highSensitivity")
    auth = evaluate_authorization("NORMAL", trust, risk)
    rows.append({"step": "ST3", "event": "MEDICAL_ACCESS", "previous_trust": trust,
                 "next_trust": trust, "network": "TRUSTED_NETWORK", "scope": "SAME_EDGE_DOMAIN",
                 "clinical": "NORMAL", "risk": risk, "policy": "NORMAL",
                 "decision": auth.decision, "constraints": auth.constraints})

    risk = evaluate_risk("UNTRUSTED_NETWORK", "SAME_EDGE_DOMAIN", "highSensitivity")
    auth = evaluate_authorization("NORMAL", trust, risk)
    rows.append({"step": "ST4", "event": "NETWORK_CHANGE", "previous_trust": trust,
                 "next_trust": trust, "network": "UNTRUSTED_NETWORK", "scope": "SAME_EDGE_DOMAIN",
                 "clinical": "NORMAL", "risk": risk, "policy": "NORMAL",
                 "decision": auth.decision, "constraints": auth.constraints})

    auth = evaluate_authorization("EMERGENCY", trust, risk)
    rows.append({"step": "ST5", "event": "EMERGENCY_CONTEXT", "previous_trust": trust,
                 "next_trust": trust, "network": "UNTRUSTED_NETWORK", "scope": "SAME_EDGE_DOMAIN",
                 "clinical": "EMERGENCY", "risk": risk, "policy": "EMERGENCY",
                 "decision": auth.decision, "constraints": auth.constraints})

    previous = trust
    trust = evaluate_trust(trust, "CRITICAL_NEGATIVE")
    auth = evaluate_authorization("EMERGENCY", trust, risk)
    rows.append({"step": "ST6", "event": "CRITICAL_ANOMALY", "previous_trust": previous,
                 "next_trust": trust, "network": "UNTRUSTED_NETWORK", "scope": "SAME_EDGE_DOMAIN",
                 "clinical": "EMERGENCY", "risk": risk, "policy": "EMERGENCY",
                 "decision": auth.decision, "constraints": auth.constraints})
    return rows


def run_trace_oracle(base: Path) -> SuiteResult:
    result = SuiteResult("IntegratedScenarioTrace")
    expected = read_csv(base / "integrated-trace-oracle.csv")
    actual = execute_trace()
    result.check(len(actual) == len(expected) == 6, "Trace must contain six steps")
    fields = list(expected[0].keys())
    for exp, act in zip(expected, actual):
        for field in fields:
            result.check(act[field] == exp[field], f'{exp["step"]}.{field}: {act[field]} != {exp[field]}')
    return result


def run_rdf_validation(base: Path) -> SuiteResult:
    result = SuiteResult("RDF_SHACL")
    try:
        from rdflib import Graph
        from pyshacl import validate
    except ImportError as exc:
        result.check(False, f"Missing RDF dependency: {exc.name}")
        return result
    ontology = Graph().parse(base / "eiomt-core.ttl", format="turtle")
    for triple in Graph().parse(base / "eiomt-experimental.ttl", format="turtle"):
        ontology.add(triple)
    shapes = Graph().parse(base / "eiomt-shapes.ttl", format="turtle")
    data = Graph().parse(base / "eiomt-validation-dataset.ttl", format="turtle")
    conforms, _, report = validate(
        data, shacl_graph=shapes, ont_graph=ontology, inference="rdfs", meta_shacl=True
    )
    result.check(bool(conforms), str(report))
    result.check(len(data) == 183, f"Unexpected dataset size: {len(data)} triples")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--skip-rdf", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    suites = [
        run_trust_oracle(args.artifacts_dir),
        run_risk_oracle(args.artifacts_dir),
        run_authorization_oracle(args.artifacts_dir),
        run_trace_oracle(args.artifacts_dir),
    ]
    if not args.skip_rdf:
        suites.append(run_rdf_validation(args.artifacts_dir))
    payload = {
        "status": "PASS" if all(s.failed == 0 for s in suites) else "FAIL",
        "total_assertions": sum(s.total for s in suites),
        "passed": sum(s.passed for s in suites),
        "failed": sum(s.failed for s in suites),
        "suites": [asdict(s) | {"total": s.total} for s in suites],
    }
    rendered = json.dumps(payload, indent=2)
    print(rendered)
    if args.report:
        args.report.write_text(rendered + "\n", encoding="utf-8")
    return 0 if payload["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
