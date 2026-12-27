# Logical Compiled Profile (P1)

The numeric profile represents the restricted Trust transition, Risk and structured Authorization tables. Its verification checks decision preservation, authorization soundness and ten fail-safe negative controls. These controls apply to this logical profile, not to the finite evaluator used in the performance benchmark.

With the dependencies installed, run from this directory:

```sh
mkdir -p generated
python eiomt_compiled_verifier.py --report generated/compiled-profile-p1-report.json
```

The distributed compiled-profile-p1-report.json records 103/103 passed assertions.
