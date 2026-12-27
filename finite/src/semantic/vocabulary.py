from owlapy.class_expression import OWLClass
from owlapy.owl_individual import OWLNamedIndividual
from owlapy.owl_property import OWLDataProperty, OWLObjectProperty

NS = "https://example.org/eiomt-trust#"
ONTOLOGY_IRI = "https://example.org/eiomt-trust"


def iri(name: str) -> str:
    return f"{NS}{name}"


CLASS_NAMES = [
    "Actor", "Physician", "MaintenanceTechnician",
    "Device", "IoMTDevice",
    "MedicalResource", "StandardMedicalResource", "CriticalMedicalResource",
    "Action", "ReadAction",
    "Location", "AuthorizedLocation", "UnauthorizedLocation",
    "Context", "NormalContext", "EmergencyContext",
    "AccessRequest", "PermittedRequest", "DeniedRequest",
    "AuthenticatedDevice", "UnauthenticatedDevice",
    "LowTrustDevice", "MediumTrustDevice", "HighTrustDevice",
    "AuthenticatedRequest", "UnauthenticatedRequest",
    "LowTrustRequest", "MediumTrustRequest", "HighTrustRequest",
    "RoleAuthorizedRequest", "UnauthorizedRoleRequest",
    "ValidLocationRequest", "InvalidLocationRequest",
    "NormalRequest", "EmergencyRequest",
    "StandardResourceRequest", "CriticalResourceRequest",
    "NormalInvalidLocationRequest",
    "StandardTrustSatisfiedRequest", "CriticalTrustSatisfiedRequest",
    "TrustSatisfiedRequest", "CriticalMediumTrustRequest",
    "EmergencyInsufficientTrustRequest",
    "NormalPermittedRequest", "EmergencyPermittedRequest",
]

C = {name: OWLClass(iri(name)) for name in CLASS_NAMES}

OP = {
    "requestedBy": OWLObjectProperty(iri("requestedBy")),
    "usesDevice": OWLObjectProperty(iri("usesDevice")),
    "targetsResource": OWLObjectProperty(iri("targetsResource")),
    "requestsAction": OWLObjectProperty(iri("requestsAction")),
    "occursAt": OWLObjectProperty(iri("occursAt")),
    "hasContext": OWLObjectProperty(iri("hasContext")),
}

DP = {
    "authenticationStatus": OWLDataProperty(iri("authenticationStatus")),
    "trustScore": OWLDataProperty(iri("trustScore")),
}

INDIVIDUAL_NAMES = [
    "Physician_A", "Technician_A", "Device_A",
    "StandardResource_A", "CriticalResource_A", "Read_A",
    "ICU_A", "External_A", "Normal_A", "Emergency_A",
]

I = {name: OWLNamedIndividual(iri(name)) for name in INDIVIDUAL_NAMES}
