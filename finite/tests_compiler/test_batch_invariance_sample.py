from src.compiler.invariance import SAMPLE_STATES, CANONICAL_ALIASES
from src.compiler.state_space import encode_state


def test_batch_invariance_sample_is_unique_and_stratified():
    indices = [encode_state(state) for _, state in SAMPLE_STATES]
    assert len(indices) == len(set(indices))
    assert len(indices) >= 20
    assert any(state.complete for _, state in SAMPLE_STATES)
    assert any(not state.complete for _, state in SAMPLE_STATES)
    labels = {label for label, _ in SAMPLE_STATES}
    assert {"S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9", "OWA-MISSING-AUTH"} <= labels
    assert CANONICAL_ALIASES == {"S10-A": "S1", "S10-B": "S5"}
