from dataclasses import replace
import pytest
from src.semantic.scenarios import BASELINE
from src.semantic.semantic_engine import SemanticEngine

@pytest.mark.parametrize(
    "score,expected_class,forbidden_classes",
    [
        (0.69,"LowTrustDevice",{"MediumTrustDevice","HighTrustDevice"}),
        (0.70,"MediumTrustDevice",{"LowTrustDevice","HighTrustDevice"}),
        (0.84,"MediumTrustDevice",{"LowTrustDevice","HighTrustDevice"}),
        (0.85,"HighTrustDevice",{"LowTrustDevice","MediumTrustDevice"}),
        (1.00,"HighTrustDevice",{"LowTrustDevice","MediumTrustDevice"}),
    ],
)
def test_trust_boundary(score, expected_class, forbidden_classes):
    engine = SemanticEngine()
    facts = replace(BASELINE, trust_score=score)
    label = str(score).replace(".", "_")
    result = engine.evaluate(facts, request_name=f"Request_Trust_{label}")
    assert result.consistent is True
    assert expected_class in result.inferences
    assert forbidden_classes.isdisjoint(result.inferences)
