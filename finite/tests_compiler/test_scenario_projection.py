from src.compiler.state_space import PolicyState


def test_key_scenario_states_are_well_formed():
    assert PolicyState("TRUE", "AUTHORIZED", "AUTHORIZED", "NORMAL", "STANDARD", "HIGH").complete
    assert not PolicyState("UNKNOWN", "AUTHORIZED", "AUTHORIZED", "NORMAL", "STANDARD", "HIGH").complete
