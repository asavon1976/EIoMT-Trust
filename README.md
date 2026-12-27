# EIoMT-Trust

Research artifact accompanying *EIoMT-Trust: An Adaptive Semantic Model for Trust, Risk, and Authorization with Security-Preserving Compiled Execution for Edge/IoMT* by Asday Savón-Berenguer, Edel Abreu-Hernández, and Sorin-Aurel Moraru.

## Contents

- `logical/`: semantic ontology, SHACL shapes, validation dataset, independent Trust, Risk, Authorization and ST1–ST6 decision specifications, semantic harness, Logical Compiled Profile (P1), verifier and recorded results.
- `finite/`: OWL ontology, semantic scenario controls, compiler, finite evaluator, benchmark, compiled policy table, all 972 batched OWL decisions and the 24-case isolated-state verification report.
- `rq4/`: the 40 replica-level performance summaries, reproduction instructions and statistical analysis.
- `results_summary.json`: reported results; `SHA256SUMS`: distribution checksums; `verify_recorded_evidence.py`: read-only verification of the supplied records.

The logical profile preserves structured authorization outputs; the finite projection preserves decision labels. Neither the finite projection nor the benchmark evaluates enforcement of mandatory constraints or verification requirements. The ten fail-safe controls apply only to the logical profile.

## Inspect the reported evidence (no experimental execution)

From the repository root, using Python 3.11 or later:

```sh
python3 verify_recorded_evidence.py
```

This standard-library check validates the distributed checksums, 972 recorded decisions, 24 sampled triple-agreement cases and the descriptive statistics of 40 replica summaries. It does not invoke OWL reasoning or measure performance. The table and ontology SHA-256 values are:

| Artifact | SHA-256 |
|---|---|
| `finite/compiled/policy/policy_table.bin` | `aecc973e8b35fff33bba55ac789d0fdb014d3179151aabfcb44f480b2095a873` |
| `finite/ontology/eiomt-trust.owl` | `38be902b2ad7250f339acc4e08418d1b29cd2a4a62534bea35152387b0e1483b` |

The benchmark validates the ontology, policy table and manifest identities. Keep new outputs separate from the supplied verification records.

## Reproduction procedures

The following procedures are optional for inspecting the recorded evidence, and execute new validation or measurements if run. Use separate virtual environments for each scope.

### Semantic model and logical compilation (RQ1–RQ3, Gate 1)

Follow [the logical verification instructions](logical/README-reproducibility-package.md). They specify the pinned RDF dependencies and the semantic and compiled verification procedures.

### OWL semantic controls and finite compilation (RQ1, RQ3, Gates 2–3)

Use Python 3.11 and Java 17 with the pinned semantic dependencies. From `finite/`, in an activated virtual environment:

```sh
python -m pip install -r requirements.txt
python validate_semantics.py
```

The semantic suite covers base consistency, S1–S9 scenarios, the S10 ABox update, trust thresholds, the incomplete-evidence OWA case and explicit contradiction of `PermittedRequest` and `DeniedRequest`. These are semantic controls, not performance measurements.

See [semantic compilation](finite/SEMANTIC_POLICY_COMPILER_README.md) and [batch-invariance verification](finite/BATCH_INVARIANCE_README.md) for the exhaustive finite projection and the sampled isolated-state comparison. New compilations use a separate output directory. Gate 4 artifact identity is checked before every benchmark.

### Resource-constrained execution (RQ4)

The finite evaluator and benchmark require only the Python standard library. From `finite/` on Linux:

```sh
python3 benchmark_compiled_evaluator.py compiled/policy --ontology ontology/eiomt-trust.owl --label P2-R1 --seed 2026 --warmup 1000 --latency-cycles 10 --throughput-calls 1000000
```

Apply the hardware and resource profiles specified in the article. Run each profile with ten distinct replica labels. Follow the [RQ4 reproduction and analysis instructions](rq4/README.md) for the resource-control commands, replication procedure and statistical analysis. The distributed table contains the 40 replica-level summaries, not the individual per-call latency traces or full raw benchmark reports. New timing measurements depend on the execution environment.

## License

The repository software is distributed under the [MIT License](LICENSE). Third-party dependencies retain their respective licenses.
