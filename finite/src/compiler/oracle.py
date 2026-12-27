from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from owlapy.owl_axiom import (
    OWLClassAssertionAxiom,
    OWLDataPropertyAssertionAxiom,
    OWLDeclarationAxiom,
    OWLObjectPropertyAssertionAxiom,
)
from owlapy.owl_individual import OWLNamedIndividual
from owlapy.owl_literal import BooleanOWLDatatype, DoubleOWLDatatype, OWLLiteral
from owlapy.owl_ontology import SyncOntology
from owlapy.owl_reasoner import SyncReasoner

from src.compiler.state_space import (
    PolicyState,
    TRUST_REPRESENTATIVE,
    iter_states,
    state_id,
)
from src.semantic.reasoner_helpers import dispose_reasoner, decision_from_type_names, _named_type_names
from src.semantic.reasoner_compat import has_consistent_ontology
from src.semantic.vocabulary import C, DP, I, OP, iri

COMPILER_VERSION = "publication"
DEFAULT_BATCH_SIZE = 48
DEFAULT_BATCH_CONSISTENCY_TIMEOUT_SECONDS = 120


def _now_ns() -> int:
    return time.perf_counter_ns()


def _elapsed_ms(start_ns: int) -> float:
    return (time.perf_counter_ns() - start_ns) / 1_000_000.0


def _ind(name: str) -> OWLNamedIndividual:
    return OWLNamedIndividual(iri(name))


def _sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True)
class OracleRow:
    index: int
    state: PolicyState
    request_name: str
    decision: str
    inferred_request_types: tuple[str, ...]
    query_ms: float


@dataclass(frozen=True)
class OracleBatchReport:
    batch_index: int
    first_state_index: int
    last_state_index: int
    state_count: int
    axioms_added: int
    consistent: bool
    timings_ms: dict[str, float]
    rows: tuple[OracleRow, ...]
    resumed_from_checkpoint: bool = False


@dataclass(frozen=True)
class OracleCompilation:
    rows: tuple[OracleRow, ...]
    timings_ms: dict[str, float]
    consistent: bool
    total_axioms_added: int
    max_batch_axioms_added: int
    batch_size: int
    batch_count: int
    batch_reports: tuple[OracleBatchReport, ...]


class StaticSemanticOracleCompiler:
    """Derive the finite policy state space through static OWL oracle batches.

    Each static batch is fully populated before reasoner construction, queried
    without ABox mutation, and then disposed. No per-state online ABox mutation
    is performed.
    """

    def __init__(
        self,
        ontology_path: str = "ontology/eiomt-trust.owl",
        reasoner_name: str = "Openllet",
        consistency_timeout_seconds: int = DEFAULT_BATCH_CONSISTENCY_TIMEOUT_SECONDS,
        batch_size: int = DEFAULT_BATCH_SIZE,
        checkpoint_dir: str | Path | None = None,
        resume: bool = True,
        verbose: bool = False,
    ):
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        if consistency_timeout_seconds < 1:
            raise ValueError("consistency_timeout_seconds must be >= 1")
        self.ontology_path = str(ontology_path)
        self.reasoner_name = reasoner_name
        self.consistency_timeout_seconds = int(consistency_timeout_seconds)
        self.batch_size = int(batch_size)
        self.checkpoint_dir = Path(checkpoint_dir) if checkpoint_dir is not None else None
        self.resume = bool(resume)
        self.verbose = bool(verbose)

    def _log(self, message: str) -> None:
        if self.verbose:
            print(message, flush=True)

    @staticmethod
    def _actor_templates() -> dict[str, OWLNamedIndividual]:
        return {
            "UNKNOWN": _ind("CompilerActor_UNKNOWN"),
            "AUTHORIZED": _ind("CompilerActor_AUTHORIZED"),
            "UNAUTHORIZED": _ind("CompilerActor_UNAUTHORIZED"),
        }

    @staticmethod
    def _location_templates() -> dict[str, OWLNamedIndividual]:
        return {
            "UNKNOWN": _ind("CompilerLocation_UNKNOWN"),
            "AUTHORIZED": _ind("CompilerLocation_AUTHORIZED"),
            "UNAUTHORIZED": _ind("CompilerLocation_UNAUTHORIZED"),
        }

    @staticmethod
    def _context_templates() -> dict[str, OWLNamedIndividual]:
        return {
            "UNKNOWN": _ind("CompilerContext_UNKNOWN"),
            "NORMAL": _ind("CompilerContext_NORMAL"),
            "EMERGENCY": _ind("CompilerContext_EMERGENCY"),
        }

    @staticmethod
    def _resource_templates() -> dict[str, OWLNamedIndividual]:
        return {
            "UNKNOWN": _ind("CompilerResource_UNKNOWN"),
            "STANDARD": _ind("CompilerResource_STANDARD"),
            "CRITICAL": _ind("CompilerResource_CRITICAL"),
        }

    @staticmethod
    def _device_templates() -> dict[tuple[str, str], OWLNamedIndividual]:
        templates = {}
        for authentication in ("UNKNOWN", "FALSE", "TRUE"):
            for trust in ("UNKNOWN", "LOW", "MEDIUM", "HIGH"):
                templates[(authentication, trust)] = _ind(
                    f"CompilerDevice_{authentication}_{trust}"
                )
        return templates

    def _template_axioms(self):
        actors = self._actor_templates()
        locations = self._location_templates()
        contexts = self._context_templates()
        resources = self._resource_templates()
        devices = self._device_templates()
        axioms = []

        actor_classes = {
            "UNKNOWN": C["Actor"],
            "AUTHORIZED": C["Physician"],
            "UNAUTHORIZED": C["MaintenanceTechnician"],
        }
        location_classes = {
            "UNKNOWN": C["Location"],
            "AUTHORIZED": C["AuthorizedLocation"],
            "UNAUTHORIZED": C["UnauthorizedLocation"],
        }
        context_classes = {
            "UNKNOWN": C["Context"],
            "NORMAL": C["NormalContext"],
            "EMERGENCY": C["EmergencyContext"],
        }
        resource_classes = {
            "UNKNOWN": C["MedicalResource"],
            "STANDARD": C["StandardMedicalResource"],
            "CRITICAL": C["CriticalMedicalResource"],
        }

        for key, individual in actors.items():
            axioms += [
                OWLDeclarationAxiom(individual),
                OWLClassAssertionAxiom(individual, actor_classes[key]),
            ]
        for key, individual in locations.items():
            axioms += [
                OWLDeclarationAxiom(individual),
                OWLClassAssertionAxiom(individual, location_classes[key]),
            ]
        for key, individual in contexts.items():
            axioms += [
                OWLDeclarationAxiom(individual),
                OWLClassAssertionAxiom(individual, context_classes[key]),
            ]
        for key, individual in resources.items():
            axioms += [
                OWLDeclarationAxiom(individual),
                OWLClassAssertionAxiom(individual, resource_classes[key]),
            ]

        for (authentication, trust), device in devices.items():
            axioms += [
                OWLDeclarationAxiom(device),
                OWLClassAssertionAxiom(device, C["IoMTDevice"]),
            ]
            if authentication != "UNKNOWN":
                axioms.append(
                    OWLDataPropertyAssertionAxiom(
                        device,
                        DP["authenticationStatus"],
                        OWLLiteral(authentication == "TRUE", BooleanOWLDatatype),
                    )
                )
            if trust != "UNKNOWN":
                axioms.append(
                    OWLDataPropertyAssertionAxiom(
                        device,
                        DP["trustScore"],
                        OWLLiteral(float(TRUST_REPRESENTATIVE[trust]), DoubleOWLDatatype),
                    )
                )
        return actors, locations, contexts, resources, devices, axioms

    def _request_axioms(self, indexed_states: Iterable[tuple[int, PolicyState]]):
        actors, locations, contexts, resources, devices, axioms = self._template_axioms()
        request_by_index: dict[int, OWLNamedIndividual] = {}

        for index, state in indexed_states:
            request_name = state_id(state)
            request = _ind(request_name)
            request_by_index[index] = request
            axioms += [
                OWLDeclarationAxiom(request),
                OWLClassAssertionAxiom(request, C["AccessRequest"]),
                OWLObjectPropertyAssertionAxiom(request, OP["requestedBy"], actors[state.role]),
                OWLObjectPropertyAssertionAxiom(request, OP["usesDevice"], devices[(state.authentication, state.trust)]),
                OWLObjectPropertyAssertionAxiom(request, OP["targetsResource"], resources[state.resource]),
                OWLObjectPropertyAssertionAxiom(request, OP["requestsAction"], I["Read_A"]),
                OWLObjectPropertyAssertionAxiom(request, OP["occursAt"], locations[state.location]),
                OWLObjectPropertyAssertionAxiom(request, OP["hasContext"], contexts[state.context]),
            ]
        return axioms, request_by_index

    @staticmethod
    def _partition(indexed_states: tuple[tuple[int, PolicyState], ...], batch_size: int):
        for start in range(0, len(indexed_states), batch_size):
            yield indexed_states[start : start + batch_size]

    def _checkpoint_path(self, batch_index: int, first_index: int, last_index: int) -> Path | None:
        if self.checkpoint_dir is None:
            return None
        return self.checkpoint_dir / (
            f"batch-{batch_index:03d}-states-{first_index:04d}-{last_index:04d}.json"
        )

    def _row_to_json(self, row: OracleRow) -> dict:
        return {
            "index": row.index,
            "state": row.state.to_dict(),
            "request_name": row.request_name,
            "decision": row.decision,
            "inferred_request_types": list(row.inferred_request_types),
            "query_ms": row.query_ms,
        }

    def _row_from_json(self, record: dict) -> OracleRow:
        return OracleRow(
            index=int(record["index"]),
            state=PolicyState.from_mapping(record["state"]),
            request_name=str(record["request_name"]),
            decision=str(record["decision"]),
            inferred_request_types=tuple(record["inferred_request_types"]),
            query_ms=float(record["query_ms"]),
        )

    def _load_checkpoint(
        self,
        path: Path,
        ontology_sha256: str,
        batch_index: int,
        expected_indices: list[int],
    ) -> OracleBatchReport:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("compiler_version") != COMPILER_VERSION:
            raise RuntimeError(f"checkpoint compiler version mismatch: {path}")
        if data.get("ontology_sha256") != ontology_sha256:
            raise RuntimeError(f"checkpoint ontology hash mismatch: {path}")
        if int(data.get("batch_size", -1)) != self.batch_size:
            raise RuntimeError(f"checkpoint batch-size mismatch: {path}")
        if int(data.get("batch_index", -1)) != batch_index:
            raise RuntimeError(f"checkpoint batch-index mismatch: {path}")
        rows = tuple(self._row_from_json(r) for r in data["rows"])
        indices = [row.index for row in rows]
        if indices != expected_indices:
            raise RuntimeError(f"checkpoint state-index mismatch: {path}")
        return OracleBatchReport(
            batch_index=batch_index,
            first_state_index=indices[0],
            last_state_index=indices[-1],
            state_count=len(rows),
            axioms_added=int(data["axioms_added"]),
            consistent=bool(data["consistent"]),
            timings_ms={k: float(v) for k, v in data["timings_ms"].items()},
            rows=rows,
            resumed_from_checkpoint=True,
        )

    def _write_checkpoint(
        self,
        path: Path,
        ontology_sha256: str,
        report: OracleBatchReport,
    ) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "compiler_version": COMPILER_VERSION,
            "ontology_sha256": ontology_sha256,
            "batch_size": self.batch_size,
            "batch_index": report.batch_index,
            "first_state_index": report.first_state_index,
            "last_state_index": report.last_state_index,
            "axioms_added": report.axioms_added,
            "consistent": report.consistent,
            "timings_ms": report.timings_ms,
            "rows": [self._row_to_json(row) for row in report.rows],
        }
        path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def _compile_batch(
        self,
        batch_index: int,
        indexed_states: tuple[tuple[int, PolicyState], ...],
    ) -> OracleBatchReport:
        first_index = indexed_states[0][0]
        last_index = indexed_states[-1][0]
        timings: dict[str, float] = {}
        batch_total_start = _now_ns()

        start = _now_ns()
        ontology = SyncOntology(self.ontology_path)
        timings["ontology_load_ms"] = _elapsed_ms(start)

        start = _now_ns()
        axioms, request_by_index = self._request_axioms(indexed_states)
        timings["static_axiom_build_ms"] = _elapsed_ms(start)

        start = _now_ns()
        ontology.add_axiom(list(axioms))
        timings["static_axiom_add_ms"] = _elapsed_ms(start)

        reasoner = None
        try:
            start = _now_ns()
            reasoner = SyncReasoner(ontology, reasoner=self.reasoner_name)
            timings["reasoner_init_ms"] = _elapsed_ms(start)

            start = _now_ns()
            try:
                consistent = has_consistent_ontology(
                    reasoner,
                    timeout_seconds=self.consistency_timeout_seconds,
                )
            except TimeoutError as exc:
                raise RuntimeError(
                    f"Compiler batch {batch_index} ({first_index}-{last_index}) exceeded "
                    f"the real {self.consistency_timeout_seconds}s consistency timeout. "
                    f"Retry with a smaller --batch-size (for example {max(1, self.batch_size // 2)}). "
                    "Completed checkpoints from this batch size are preserved."
                ) from exc
            timings["consistency_ms"] = _elapsed_ms(start)
            if not consistent:
                raise RuntimeError(
                    f"compiler oracle batch {batch_index} ({first_index}-{last_index}) is inconsistent"
                )

            # The first request forces deferred classification for this static batch.
            start = _now_ns()
            set(reasoner.types(request_by_index[first_index], direct=False))
            timings["oracle_warmup_types_ms"] = _elapsed_ms(start)

            rows: list[OracleRow] = []
            query_times: list[float] = []
            scan_start = _now_ns()
            state_by_index = dict(indexed_states)
            for index, _state in indexed_states:
                request = request_by_index[index]
                qstart = _now_ns()
                type_names = _named_type_names(reasoner.types(request, direct=False))
                query_ms = _elapsed_ms(qstart)
                query_times.append(query_ms)
                decision = decision_from_type_names(type_names)
                rows.append(
                    OracleRow(
                        index=index,
                        state=state_by_index[index],
                        request_name=state_id(state_by_index[index]),
                        decision=decision,
                        inferred_request_types=tuple(sorted(type_names)),
                        query_ms=query_ms,
                    )
                )
            timings["oracle_scan_ms"] = _elapsed_ms(scan_start)
            if query_times:
                ordered = sorted(query_times)
                timings["oracle_query_min_ms"] = ordered[0]
                timings["oracle_query_median_ms"] = ordered[len(ordered) // 2]
                timings["oracle_query_max_ms"] = ordered[-1]
            timings["batch_total_ms"] = _elapsed_ms(batch_total_start)

            return OracleBatchReport(
                batch_index=batch_index,
                first_state_index=first_index,
                last_state_index=last_index,
                state_count=len(indexed_states),
                axioms_added=len(axioms),
                consistent=True,
                timings_ms=timings,
                rows=tuple(rows),
            )
        finally:
            dispose_reasoner(reasoner)

    def compile_static_subset(
        self,
        indexed_states: tuple[tuple[int, PolicyState], ...],
        batch_index: int = 1,
    ) -> OracleBatchReport:
        """Compile a caller-supplied static subset using one fresh reasoner.

        This public validation helper preserves the same semantics as a normal
        compiler batch but does not enumerate the full state space.  It is used
        by the batch-invariance gate to evaluate selected states in isolation.
        """
        if not indexed_states:
            raise ValueError("indexed_states must not be empty")
        return self._compile_batch(batch_index=batch_index, indexed_states=indexed_states)

    def derive(self) -> OracleCompilation:
        path = Path(self.ontology_path)
        if not path.exists():
            raise FileNotFoundError(path)

        states = tuple(iter_states())
        indexed_states = tuple(enumerate(states))
        ontology_sha256 = _sha256_file(path)
        total_start = _now_ns()

        batches = tuple(self._partition(indexed_states, self.batch_size))
        self._log(
            f"Static OWL oracle batches: {len(batches)} batch(es), "
            f"batch_size={self.batch_size}, per-batch consistency timeout="
            f"{self.consistency_timeout_seconds}s real"
        )
        if self.checkpoint_dir is not None:
            self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
            self._log(f"Checkpoint directory: {self.checkpoint_dir}")

        reports: list[OracleBatchReport] = []
        all_rows: list[OracleRow] = []

        for batch_index, batch in enumerate(batches, start=1):
            first_index = batch[0][0]
            last_index = batch[-1][0]
            expected_indices = [idx for idx, _ in batch]
            checkpoint = self._checkpoint_path(batch_index, first_index, last_index)

            if self.resume and checkpoint is not None and checkpoint.exists():
                report = self._load_checkpoint(
                    checkpoint,
                    ontology_sha256,
                    batch_index,
                    expected_indices,
                )
                self._log(
                    f"  batch {batch_index:02d}/{len(batches):02d} states "
                    f"{first_index:04d}-{last_index:04d}: RESUMED ({len(report.rows)} states)"
                )
            else:
                self._log(
                    f"  batch {batch_index:02d}/{len(batches):02d} states "
                    f"{first_index:04d}-{last_index:04d}: running..."
                )
                report = self._compile_batch(batch_index, batch)
                if checkpoint is not None:
                    self._write_checkpoint(checkpoint, ontology_sha256, report)
                self._log(
                    f"  batch {batch_index:02d}/{len(batches):02d}: PASS | "
                    f"consistency={report.timings_ms['consistency_ms']:.1f} ms | "
                    f"warmup={report.timings_ms['oracle_warmup_types_ms']:.1f} ms | "
                    f"scan={report.timings_ms['oracle_scan_ms']:.1f} ms"
                )

            reports.append(report)
            all_rows.extend(report.rows)

        rows = sorted(all_rows, key=lambda row: row.index)
        if len(rows) != len(states):
            raise RuntimeError(f"oracle row count mismatch after batching: {len(rows)} != {len(states)}")
        if [row.index for row in rows] != list(range(len(states))):
            raise RuntimeError("oracle state indexes are not contiguous after batching")

        query_times = [row.query_ms for row in rows]
        timings: dict[str, float] = {
            "compiler_total_ms": _elapsed_ms(total_start),
            "batch_count": float(len(reports)),
            "batch_size": float(self.batch_size),
        }
        phase_names = (
            "ontology_load_ms",
            "static_axiom_build_ms",
            "static_axiom_add_ms",
            "reasoner_init_ms",
            "consistency_ms",
            "oracle_warmup_types_ms",
            "oracle_scan_ms",
            "batch_total_ms",
        )
        for phase in phase_names:
            timings[f"sum_{phase}"] = sum(r.timings_ms.get(phase, 0.0) for r in reports)
        if query_times:
            ordered = sorted(query_times)
            timings["oracle_query_min_ms"] = ordered[0]
            timings["oracle_query_median_ms"] = ordered[len(ordered) // 2]
            timings["oracle_query_max_ms"] = ordered[-1]

        return OracleCompilation(
            rows=tuple(rows),
            timings_ms=timings,
            consistent=all(r.consistent for r in reports),
            total_axioms_added=sum(r.axioms_added for r in reports),
            max_batch_axioms_added=max(r.axioms_added for r in reports),
            batch_size=self.batch_size,
            batch_count=len(reports),
            batch_reports=tuple(reports),
        )
