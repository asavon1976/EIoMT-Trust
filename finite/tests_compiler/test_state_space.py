from src.compiler.state_space import (
    COMPLETE_STATES, PARTIAL_STATES, TOTAL_STATES,
    decode_state, encode_state, iter_states,
)


def test_state_space_cardinality_and_bijection():
    states = list(iter_states())
    assert len(states) == TOTAL_STATES == 972
    assert sum(state.complete for state in states) == COMPLETE_STATES == 96
    assert PARTIAL_STATES == 876
    for state in states:
        assert decode_state(encode_state(state)) == state
