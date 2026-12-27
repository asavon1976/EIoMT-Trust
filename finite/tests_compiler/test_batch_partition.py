from src.compiler.state_space import TOTAL_STATES, iter_states


def _partition(indexed_states, batch_size):
    for start in range(0, len(indexed_states), batch_size):
        yield indexed_states[start:start + batch_size]


def test_default_48_state_partition_is_complete_and_ordered():
    indexed = tuple(enumerate(iter_states()))
    batches = tuple(_partition(indexed, 48))
    assert len(batches) == 21
    assert len(batches[0]) == 48
    assert len(batches[-1]) == 12
    flattened = [idx for batch in batches for idx, _ in batch]
    assert flattened == list(range(TOTAL_STATES))
