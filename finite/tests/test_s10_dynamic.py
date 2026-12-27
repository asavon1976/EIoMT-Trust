from src.semantic.scenarios import S10_HIGH, S10_LOW
from src.semantic.semantic_engine import SemanticEngine

def test_s10_dynamic_trust_change():
    engine = SemanticEngine()

    ontology, mapped = engine.prepare(S10_HIGH.facts, request_name="Request_S10")
    first = engine.classify(ontology, mapped.request, S10_HIGH.facts.device)

    assert first.consistent is True
    assert first.decision == "PERMIT"
    assert S10_HIGH.expected_inferences.issubset(first.inferences)
    assert mapped.trust_axiom is not None

    ontology.remove_axiom(mapped.trust_axiom)

    low_trust_axiom = engine.mapper.make_trust_axiom(
        device_name=S10_LOW.facts.device,
        score=S10_LOW.facts.trust_score,
    )
    ontology.add_axiom(low_trust_axiom)

    second = engine.classify(ontology, mapped.request, S10_LOW.facts.device)

    assert second.consistent is True
    assert second.decision == "DENY"
    assert S10_LOW.expected_inferences.issubset(second.inferences)
    assert "HighTrustDevice" not in second.inferences
    assert "HighTrustRequest" not in second.inferences
