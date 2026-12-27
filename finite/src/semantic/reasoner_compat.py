from importlib.metadata import version


OWLAPY_VERSION = version("owlapy")
SEMANTIC_VALIDATION_TIMEOUT_SECONDS = 120


def _consistency_timeout_argument(timeout_seconds: int) -> int:
    """Return the timeout argument expected by the installed OWLAPY.

    OWLAPY 1.6.5 documents the consistency timeout in seconds but
    internally applies it as milliseconds. For this pinned version,
    convert the intended real timeout from seconds to milliseconds.
    Later fixed versions receive the value in seconds.
    """
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    if OWLAPY_VERSION == "1.6.5":
        return timeout_seconds * 1000
    return timeout_seconds


def has_consistent_ontology(
    reasoner,
    timeout_seconds: int = SEMANTIC_VALIDATION_TIMEOUT_SECONDS,
) -> bool:
    """Run an ontology consistency check with a real wall-clock timeout."""
    return bool(
        reasoner.has_consistent_ontology(
            timeout=_consistency_timeout_argument(timeout_seconds)
        )
    )


def timeout_diagnostics(
    timeout_seconds: int = SEMANTIC_VALIDATION_TIMEOUT_SECONDS,
) -> str:
    return (
        f"OWLAPY={OWLAPY_VERSION}; "
        f"semantic_timeout_real={timeout_seconds}s; "
        f"consistency_timeout_argument={_consistency_timeout_argument(timeout_seconds)}"
    )
