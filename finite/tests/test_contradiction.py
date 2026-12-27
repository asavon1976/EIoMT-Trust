from owlapy.owl_axiom import OWLClassAssertionAxiom, OWLDeclarationAxiom
from owlapy.owl_individual import OWLNamedIndividual
from owlapy.owl_ontology import SyncOntology
from owlapy.owl_reasoner import SyncReasoner
from src.semantic.reasoner_compat import has_consistent_ontology
from src.semantic.vocabulary import C, iri

def test_explicit_permit_deny_contradiction_is_detected():
    ontology = SyncOntology("ontology/eiomt-trust.owl")
    request = OWLNamedIndividual(iri("Request_Contradiction"))
    ontology.add_axiom([
        OWLDeclarationAxiom(request),
        OWLClassAssertionAxiom(request, C["AccessRequest"]),
        OWLClassAssertionAxiom(request, C["PermittedRequest"]),
        OWLClassAssertionAxiom(request, C["DeniedRequest"]),
    ])
    reasoner = SyncReasoner(ontology, reasoner="Openllet")
    assert has_consistent_ontology(reasoner) is False
