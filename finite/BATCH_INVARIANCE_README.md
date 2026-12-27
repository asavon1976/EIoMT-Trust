# Batch-invariance verification

For 24 unique stratified states (14 complete, 10 incomplete), compare the batched OWL decision, an isolated one-state OWL decision, and the compiled decision. The aliases S10-A and S10-B duplicate S1 and S5. This is a sampled verification, not an isolated reasoning run over all 972 states.

With the semantic dependencies installed, from the finite directory:

```sh
python validate_batch_invariance.py --ontology ontology/eiomt-trust.owl --artifact compiled/policy --label REPRODUCTION-BATCH --timeout 120
```

The distributed results/compiler/batch_invariance_report.json records the three decisions and inputs for all 24 cases. New output is written separately under the requested label.
