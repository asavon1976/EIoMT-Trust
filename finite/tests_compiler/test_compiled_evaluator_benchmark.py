from benchmark_compiled_evaluator import deterministic_indices, summarize_ns
from src.compiler.state_space import TOTAL_STATES


def test_deterministic_full_cycle_is_permutation():
    indexes = deterministic_indices(TOTAL_STATES, 2026)
    assert len(indexes) == TOTAL_STATES
    assert set(indexes) == set(range(TOTAL_STATES))
    assert indexes == deterministic_indices(TOTAL_STATES, 2026)


def test_deterministic_multiple_cycles_cover_every_state_each_cycle():
    indexes = deterministic_indices(TOTAL_STATES * 2, 2026)
    assert set(indexes[:TOTAL_STATES]) == set(range(TOTAL_STATES))
    assert set(indexes[TOTAL_STATES:]) == set(range(TOTAL_STATES))


def test_summary_contains_percentiles_and_units():
    summary = summarize_ns([1000, 2000, 3000, 4000])
    assert summary["n"] == 4
    assert summary["median_ns"] == 2500
    assert summary["median_us"] == 2.5
    assert summary["p95_ns"] == 4000
