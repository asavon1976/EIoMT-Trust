# Semantic test harness

The harness implements the Trust, Risk, Authorization and integrated trace checks against independently specified decision CSVs. It validates the RDF/Turtle dataset and SHACL shapes separately from semantic decision checks.

With the dependencies installed as described in README-reproducibility-package.md, run from this directory:

```sh
mkdir -p generated
python eiomt_test_harness.py --report generated/test-harness-report.json
```

The distributed test-harness-report.json records the verification outcomes, including the ST1–ST6 trace assertions.
