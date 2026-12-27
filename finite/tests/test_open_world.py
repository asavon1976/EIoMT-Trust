from dataclasses import replace
from src.semantic.scenarios import BASELINE
from src.semantic.semantic_engine import SemanticEngine

def test_missing_authentication_is_undetermined():
    engine = SemanticEngine()
    facts = replace(BASELINE, authenticated=None)
    result = engine.evaluate(facts, request_name="Request_OWA")
    assert result.consistent is True
    assert result.decision == "UNDETERMINED"
    assert "PermittedRequest" not in result.inferences
    assert "DeniedRequest" not in result.inferences
    assert "AuthenticatedRequest" not in result.inferences
    assert "UnauthenticatedRequest" not in result.inferences
