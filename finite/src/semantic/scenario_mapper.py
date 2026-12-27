from dataclasses import dataclass
from typing import Optional
from owlapy.owl_axiom import (
    OWLClassAssertionAxiom, OWLDataPropertyAssertionAxiom,
    OWLDeclarationAxiom, OWLObjectPropertyAssertionAxiom,
)
from owlapy.owl_individual import OWLNamedIndividual
from owlapy.owl_literal import BooleanOWLDatatype, DoubleOWLDatatype, OWLLiteral
from src.semantic.models import AccessFacts
from src.semantic.vocabulary import C, DP, I, OP, iri

@dataclass(frozen=True)
class MappedScenario:
    request: OWLNamedIndividual
    axioms: tuple
    authentication_axiom: Optional[OWLDataPropertyAssertionAxiom]
    trust_axiom: Optional[OWLDataPropertyAssertionAxiom]

class ScenarioMapper:
    def map(self, facts: AccessFacts, request_name: str) -> MappedScenario:
        facts.validate()
        request = OWLNamedIndividual(iri(request_name))
        axioms = [
            OWLDeclarationAxiom(request),
            OWLClassAssertionAxiom(request, C["AccessRequest"]),
            OWLObjectPropertyAssertionAxiom(request, OP["requestedBy"], I[facts.actor]),
            OWLObjectPropertyAssertionAxiom(request, OP["usesDevice"], I[facts.device]),
            OWLObjectPropertyAssertionAxiom(request, OP["targetsResource"], I[facts.resource]),
            OWLObjectPropertyAssertionAxiom(request, OP["requestsAction"], I[facts.action]),
            OWLObjectPropertyAssertionAxiom(request, OP["occursAt"], I[facts.location]),
            OWLObjectPropertyAssertionAxiom(request, OP["hasContext"], I[facts.context]),
        ]
        authentication_axiom = None
        if facts.authenticated is not None:
            authentication_axiom = OWLDataPropertyAssertionAxiom(
                I[facts.device], DP["authenticationStatus"],
                OWLLiteral(facts.authenticated, BooleanOWLDatatype)
            )
            axioms.append(authentication_axiom)

        trust_axiom = None
        if facts.trust_score is not None:
            trust_axiom = self.make_trust_axiom(facts.device, facts.trust_score)
            axioms.append(trust_axiom)

        return MappedScenario(request, tuple(axioms), authentication_axiom, trust_axiom)

    @staticmethod
    def make_trust_axiom(device_name: str, score: float) -> OWLDataPropertyAssertionAxiom:
        if not 0.0 <= score <= 1.0:
            raise ValueError("trust score must be between 0.0 and 1.0")
        return OWLDataPropertyAssertionAxiom(
            I[device_name], DP["trustScore"], OWLLiteral(float(score), DoubleOWLDatatype)
        )
