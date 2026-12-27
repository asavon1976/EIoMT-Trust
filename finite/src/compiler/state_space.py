from __future__ import annotations

from dataclasses import asdict, dataclass
from itertools import product
from typing import Iterable, Mapping

# IMPORTANT: ordering is part of the compiled-policy ABI.  Changing the order
# requires a new artifact schema/version.
DIMENSIONS = (
    ("authentication", ("UNKNOWN", "FALSE", "TRUE")),
    ("role", ("UNKNOWN", "AUTHORIZED", "UNAUTHORIZED")),
    ("location", ("UNKNOWN", "AUTHORIZED", "UNAUTHORIZED")),
    ("context", ("UNKNOWN", "NORMAL", "EMERGENCY")),
    ("resource", ("UNKNOWN", "STANDARD", "CRITICAL")),
    ("trust", ("UNKNOWN", "LOW", "MEDIUM", "HIGH")),
)

DIMENSION_NAMES = tuple(name for name, _ in DIMENSIONS)
DIMENSION_VALUES = {name: tuple(values) for name, values in DIMENSIONS}
RADICES = tuple(len(values) for _, values in DIMENSIONS)
TOTAL_STATES = 3 * 3 * 3 * 3 * 3 * 4
COMPLETE_STATES = 2 * 2 * 2 * 2 * 2 * 3
PARTIAL_STATES = TOTAL_STATES - COMPLETE_STATES

TRUST_REPRESENTATIVE = {
    "LOW": 0.50,
    "MEDIUM": 0.75,
    "HIGH": 0.90,
}


@dataclass(frozen=True)
class PolicyState:
    authentication: str
    role: str
    location: str
    context: str
    resource: str
    trust: str

    def __post_init__(self) -> None:
        for name in DIMENSION_NAMES:
            value = getattr(self, name)
            if value not in DIMENSION_VALUES[name]:
                raise ValueError(
                    f"invalid {name}={value!r}; expected one of {DIMENSION_VALUES[name]}"
                )

    @property
    def complete(self) -> bool:
        return all(getattr(self, name) != "UNKNOWN" for name in DIMENSION_NAMES)

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

    @classmethod
    def from_mapping(cls, values: Mapping[str, str]) -> "PolicyState":
        return cls(**{name: str(values[name]).upper() for name in DIMENSION_NAMES})


def iter_states() -> Iterable[PolicyState]:
    names = DIMENSION_NAMES
    value_lists = [DIMENSION_VALUES[name] for name in names]
    for values in product(*value_lists):
        yield PolicyState(**dict(zip(names, values)))


def iter_complete_states() -> Iterable[PolicyState]:
    for state in iter_states():
        if state.complete:
            yield state


def encode_state(state: PolicyState) -> int:
    """Mixed-radix deterministic encoding in [0, TOTAL_STATES)."""
    index = 0
    for name, radix in zip(DIMENSION_NAMES, RADICES):
        index *= radix
        index += DIMENSION_VALUES[name].index(getattr(state, name))
    return index


def decode_state(index: int) -> PolicyState:
    if not 0 <= index < TOTAL_STATES:
        raise ValueError(f"state index out of range: {index}")
    digits = [0] * len(RADICES)
    remainder = int(index)
    for pos in range(len(RADICES) - 1, -1, -1):
        radix = RADICES[pos]
        digits[pos] = remainder % radix
        remainder //= radix
    values = {
        name: DIMENSION_VALUES[name][digit]
        for name, digit in zip(DIMENSION_NAMES, digits)
    }
    return PolicyState(**values)


def state_id(state: PolicyState) -> str:
    return f"CSTATE_{encode_state(state):04d}"


def assert_state_space_invariants() -> None:
    states = list(iter_states())
    if len(states) != TOTAL_STATES:
        raise AssertionError((len(states), TOTAL_STATES))
    if len({encode_state(s) for s in states}) != TOTAL_STATES:
        raise AssertionError("state encoding is not bijective")
    if sum(1 for s in states if s.complete) != COMPLETE_STATES:
        raise AssertionError("complete-state count mismatch")
    for state in states:
        if decode_state(encode_state(state)) != state:
            raise AssertionError(f"encode/decode mismatch for {state}")
