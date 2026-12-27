# Logical verification package

This directory contains the semantic vocabulary, SHACL shapes, validation dataset, independent CSV decision specifications, semantic test harness, restricted Logical Compiled Profile (P1), verification code and recorded reports.

From this directory, create an isolated Python environment and install the pinned dependencies:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-test-harness.txt
mkdir -p generated
python run_reproducibility_gate.py --report generated/final-gate-report.json
```

This optional execution checks manifest integrity, semantic behavior, compiled equivalence, authorization soundness and the logical profile's fail-safe controls. The distributed reports remain separate from any new output. See the other two README files for individual verification steps.
