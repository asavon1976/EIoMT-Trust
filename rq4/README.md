# RQ4 replica-level results

The table `replica_summary.csv` contains the measured summary values for all 40 replicas (ten per profile), including the CPU-quota configuration and the differences between the cgroup period and throttled-period counters before and after each benchmark. All fields are populated. The file is not a per-call latency trace.

For latency, each replica summarizes 9720 individual elapsed-time samples with the median (and descriptive tail statistics). The manuscript's latency table reports the arithmetic mean and sample standard deviation of the ten replica medians per profile. No observations are pooled across replicas. The decision path is `evaluator.decision(state)`; the context-to-decision path also includes normalization of the supplied mapping. The initial mapping construction and other external acquisition steps are outside the timed interval. The `encode_median_us` and `lookup_decode_median_us` columns give the recorded per-replica medians for mixed-radix state encoding and byte lookup plus label decoding, respectively. Their separate elapsed-time intervals are not additive components of the independently timed decision call. Normalization is not timed alone. No component-level CPU or RSS measurements were collected.

The timer is `perf_counter_ns`, not CPU time. If scheduling or quota throttling delays an individual timed interval, that elapsed time is retained. The benchmark neither filters such observations nor assigns a per-call throttling label. The median can remain stable while occasional large observations occur. The separate throughput loop measures the entire elapsed duration of one million calls and therefore also includes delays outside any individual decision. Resource utilization and cgroup counters are distinct measurements.

From the repository root, run `python3 verify_recorded_evidence.py` to check the file hashes and reproduce the reported descriptive means and sample SDs from the existing 40 rows, without executing the benchmark. The raw per-call timestamp traces are not included in this file.

## Reproduce the benchmark

Use the physical environment specified in the article: Raspberry Pi 3 Model B Plus Rev 1.3, aarch64, 1.4 GHz, Raspberry Pi OS Bookworm 64-bit, kernel 6.12.96+rpt-rpi-v8, systemd 252 and Python 3.11.2. Set the performance governor and verify the effective frequency and `vcgencmd get_throttled` before and after each replica. The benchmark requires only the Python standard library. Run sequentially, with ten independent processes per profile and the same workload configuration.

From the `finite/` directory, define the common arguments in Bash:

```bash
args=(compiled/policy --ontology ontology/eiomt-trust.owl
      --seed 2026 --warmup 1000 --latency-cycles 10 --throughput-calls 1000000)
```

For P2 (an unrestricted CPU and memory session), execute:

```bash
for r in {1..10}; do
    vcgencmd get_throttled
    python3 benchmark_compiled_evaluator.py "${args[@]}" --label "P2-R$r" || break
    vcgencmd get_throttled
done
```

For the restricted profiles, use a separate cgroup v2 scope per replica. CPU quotas have a 100 ms period and do not pin the process to a core. The following commands require permission to create systemd scopes:

```bash
for spec in "P3-A 100% 512M" "P3-B 50% 384M" "P3-C 25% 256M"; do
    read -r profile quota memory <<< "$spec"
    for r in {1..10}; do
        vcgencmd get_throttled
        sudo systemd-run --scope -p CPUQuota="$quota" -p CPUQuotaPeriodSec=100ms \
            -p MemoryMax="$memory" -p MemorySwapMax=0 -- \
            python3 benchmark_compiled_evaluator.py "${args[@]}" --label "$profile-R$r" || exit 1
        vcgencmd get_throttled
    done
done
```

Retain the JSON reports and per-call CSVs in `finite/results/compiled_benchmark/`. Verify the resource configuration, successful artifact identity checks and absence of firmware thermal throttling in each accepted replica. Scoped outputs may be owned by the account used to start the scope. New measurements should not overwrite the supplied replica summary.

## Statistical analysis

From the repository root, install NumPy in an isolated Python environment:

```bash
python3 -m pip install numpy==2.4.6
python3 rq4/analyze_replicas.py
```

This reproduces the reported RQ4 statistics, including the percentile-bootstrap 95% confidence intervals (100,000 replica-level resamples, seed 2026), relative throughput, P3-A versus P2 relative difference and Cliff's delta. To analyze the complete set of 40 new benchmark reports instead:

```bash
python3 rq4/analyze_replicas.py --reports-dir finite/results/compiled_benchmark
```

The analysis does not execute the benchmark.
