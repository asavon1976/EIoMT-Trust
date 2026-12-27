from dataclasses import replace
from src.semantic.models import AccessFacts, SemanticScenario

BASELINE = AccessFacts(
    actor="Physician_A",
    device="Device_A",
    resource="StandardResource_A",
    action="Read_A",
    location="ICU_A",
    context="Normal_A",
    authenticated=True,
    trust_score=0.90,
)

S1 = SemanticScenario("S1", BASELINE, "PERMIT", frozenset({
    "HighTrustDevice","AuthenticatedDevice","AuthenticatedRequest","HighTrustRequest",
    "RoleAuthorizedRequest","ValidLocationRequest","NormalRequest","StandardResourceRequest",
    "StandardTrustSatisfiedRequest","NormalPermittedRequest","PermittedRequest",
}))
S2 = SemanticScenario("S2", replace(BASELINE, authenticated=False), "DENY", frozenset({
    "UnauthenticatedDevice","UnauthenticatedRequest","DeniedRequest",
}))
S3 = SemanticScenario("S3", replace(BASELINE, actor="Technician_A"), "DENY", frozenset({
    "UnauthorizedRoleRequest","DeniedRequest",
}))
S4 = SemanticScenario("S4", replace(BASELINE, location="External_A"), "DENY", frozenset({
    "InvalidLocationRequest","NormalRequest","NormalInvalidLocationRequest","DeniedRequest",
}))
S5 = SemanticScenario("S5", replace(BASELINE, trust_score=0.50), "DENY", frozenset({
    "LowTrustDevice","LowTrustRequest","DeniedRequest",
}))
S6 = SemanticScenario("S6", replace(BASELINE, resource="CriticalResource_A", trust_score=0.75), "DENY", frozenset({
    "MediumTrustDevice","MediumTrustRequest","CriticalResourceRequest",
    "CriticalMediumTrustRequest","DeniedRequest",
}))
S7 = SemanticScenario("S7", replace(BASELINE, location="External_A", context="Emergency_A", trust_score=0.90), "PERMIT", frozenset({
    "HighTrustRequest","InvalidLocationRequest","EmergencyRequest",
    "EmergencyPermittedRequest","PermittedRequest",
}))
S8 = SemanticScenario("S8", replace(BASELINE, location="External_A", context="Emergency_A", trust_score=0.50), "DENY", frozenset({
    "LowTrustRequest","EmergencyRequest","EmergencyInsufficientTrustRequest","DeniedRequest",
}))
S9 = SemanticScenario("S9", replace(BASELINE, resource="CriticalResource_A", context="Emergency_A", trust_score=0.90), "PERMIT", frozenset({
    "HighTrustRequest","CriticalResourceRequest","EmergencyRequest",
    "EmergencyPermittedRequest","PermittedRequest",
}))

STATIC_SCENARIOS = (S1,S2,S3,S4,S5,S6,S7,S8,S9)

S10_HIGH = SemanticScenario("S10-A", BASELINE, "PERMIT", frozenset({
    "HighTrustDevice","HighTrustRequest","NormalPermittedRequest","PermittedRequest",
}))
S10_LOW = SemanticScenario("S10-B", replace(BASELINE, trust_score=0.50), "DENY", frozenset({
    "LowTrustDevice","LowTrustRequest","DeniedRequest",
}))
