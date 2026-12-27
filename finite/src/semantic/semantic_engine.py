from owlapy.owl_ontology import SyncOntology
from owlapy.owl_reasoner import SyncReasoner

from src.semantic.models import AccessFacts, SemanticResult
from src.semantic.scenario_mapper import ScenarioMapper
from src.semantic.reasoner_compat import has_consistent_ontology
from src.semantic.vocabulary import C, I

DEVICE_PROBES = (
    "AuthenticatedDevice", "UnauthenticatedDevice",
    "LowTrustDevice", "MediumTrustDevice", "HighTrustDevice",
)
REQUEST_PROBES = (
    "AuthenticatedRequest", "UnauthenticatedRequest",
    "LowTrustRequest", "MediumTrustRequest", "HighTrustRequest",
    "RoleAuthorizedRequest", "UnauthorizedRoleRequest",
    "ValidLocationRequest", "InvalidLocationRequest",
    "NormalRequest", "EmergencyRequest",
    "StandardResourceRequest", "CriticalResourceRequest",
    "NormalInvalidLocationRequest",
    "StandardTrustSatisfiedRequest", "CriticalTrustSatisfiedRequest", "TrustSatisfiedRequest",
    "CriticalMediumTrustRequest", "EmergencyInsufficientTrustRequest",
    "NormalPermittedRequest", "EmergencyPermittedRequest",
    "PermittedRequest", "DeniedRequest",
)


class SemanticEngine:
    """One-shot semantic engine used by the semantic correctness suite.

    Each evaluation constructs a reasoner over its populated ontology and
    queries individual types to derive the authorization decision.
    """

    def __init__(self, ontology_path="ontology/eiomt-trust.owl", reasoner_name="Openllet"):
        self.ontology_path = ontology_path
        self.reasoner_name = reasoner_name
        self.mapper = ScenarioMapper()

    def prepare(self, facts: AccessFacts, request_name: str):
        ontology = SyncOntology(self.ontology_path)
        mapped = self.mapper.map(facts, request_name)
        ontology.add_axiom(list(mapped.axioms))
        return ontology, mapped

    def evaluate(self, facts: AccessFacts, request_name: str) -> SemanticResult:
        ontology, mapped = self.prepare(facts, request_name)
        return self.classify(ontology, mapped.request, facts.device)

    def classify(self, ontology, request, device_name: str) -> SemanticResult:
        reasoner = SyncReasoner(ontology, reasoner=self.reasoner_name)
        consistent = has_consistent_ontology(reasoner)
        if not consistent:
            return SemanticResult("SEMANTIC_ERROR", False, frozenset())

        inferred = set()
        device = I[device_name]

        device_types = set(reasoner.types(device, direct=False))
        request_types = set(reasoner.types(request, direct=False))

        for class_name in DEVICE_PROBES:
            if C[class_name] in device_types:
                inferred.add(class_name)

        for class_name in REQUEST_PROBES:
            if C[class_name] in request_types:
                inferred.add(class_name)

        permit = "PermittedRequest" in inferred
        deny = "DeniedRequest" in inferred

        if permit and not deny:
            decision = "PERMIT"
        elif deny and not permit:
            decision = "DENY"
        elif not permit and not deny:
            decision = "UNDETERMINED"
        else:
            decision = "SEMANTIC_ERROR"

        return SemanticResult(decision, True, frozenset(inferred))
