from owlapy.owl_ontology import SyncOntology
from owlapy.owl_reasoner import SyncReasoner

from src.semantic.reasoner_compat import has_consistent_ontology

def test_base_ontology_is_consistent():
    ontology = SyncOntology("ontology/eiomt-trust.owl")
    reasoner = SyncReasoner(ontology, reasoner="Openllet")
    assert has_consistent_ontology(reasoner)
