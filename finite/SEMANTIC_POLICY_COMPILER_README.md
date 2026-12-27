# Semantic policy compiler

The compiler derives a 972-byte table from the OWL ontology using Openllet through OWLAPY/OWLAPI. The finite domain comprises 96 complete and 876 incomplete states. Static batches of 48 states are populated before reasoner construction; no per-state ABox mutation is used. Each batch is checked for consistency and queried for the authorization decision. The table stores one decision code per mixed-radix state index.

From the finite directory, use Python 3 and Java 17 with the pinned semantic dependencies:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python compile_semantic_policy.py --ontology ontology/eiomt-trust.owl --output generated/policy --label REPRODUCTION-COMPILATION --batch-size 48 --batch-timeout 120 --no-resume
python validate_compiled_policy.py generated/policy
cmp generated/policy/policy_table.bin compiled/policy/policy_table.bin
```

The supplied reports and table are in results/compiler and compiled/policy. A new compilation writes to a separate path. Its timing values may differ; compare decision labels and policy table bytes. The domain-bounded equivalence claim does not extend to arbitrary OWL models.
