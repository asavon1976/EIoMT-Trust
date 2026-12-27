import pytest
from src.semantic.scenarios import STATIC_SCENARIOS
from src.semantic.semantic_engine import SemanticEngine

@pytest.mark.parametrize("scenario", STATIC_SCENARIOS, ids=lambda s: s.id)
def test_static_semantic_scenario(scenario):
    engine = SemanticEngine()
    result = engine.evaluate(scenario.facts, request_name=f"Request_{scenario.id}")
    assert result.consistent is True
    assert result.decision == scenario.expected_decision
    assert scenario.expected_inferences.issubset(result.inferences)
