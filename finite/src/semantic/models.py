from dataclasses import dataclass
from typing import Optional

@dataclass(frozen=True)
class AccessFacts:
    actor: str
    device: str
    resource: str
    action: str
    location: str
    context: str
    authenticated: Optional[bool]
    trust_score: Optional[float]

    def validate(self) -> None:
        if self.trust_score is not None and not 0.0 <= self.trust_score <= 1.0:
            raise ValueError("trust_score must be between 0.0 and 1.0")

@dataclass(frozen=True)
class SemanticScenario:
    id: str
    facts: AccessFacts
    expected_decision: str
    expected_inferences: frozenset[str]

@dataclass(frozen=True)
class SemanticResult:
    decision: str
    consistent: bool
    inferences: frozenset[str]
