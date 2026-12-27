"""OWL decision extraction and reasoner disposal used by the static compiler."""

from typing import Iterable


def _named_type_names(types: Iterable) -> frozenset[str]:
    """Return ontology-local class names for named types in the EIoMT namespace."""
    names = set()
    for owl_class in types:
        remainder = getattr(owl_class, "remainder", None)
        if remainder:
            names.add(str(remainder))
            continue
        iri = getattr(owl_class, "str", None)
        if iri and "#" in str(iri):
            names.add(str(iri).rsplit("#", 1)[-1])
    return frozenset(names)


def decision_from_type_names(type_names: frozenset[str]) -> str:
    permit = "PermittedRequest" in type_names
    deny = "DeniedRequest" in type_names
    if permit and not deny:
        return "PERMIT"
    if deny and not permit:
        return "DENY"
    if not permit and not deny:
        return "UNDETERMINED"
    return "SEMANTIC_ERROR"


def _java_reasoner(reasoner):
    java_reasoner = getattr(reasoner, "_owlapi_reasoner", None)
    if java_reasoner is None:
        raise RuntimeError(
            "SyncReasoner does not expose its wrapped OWLAPI reasoner."
        )
    return java_reasoner


def dispose_reasoner(reasoner) -> None:
    """Dispose the wrapped Java reasoner if supported; does not stop the JVM."""
    if reasoner is None:
        return
    try:
        java_reasoner = _java_reasoner(reasoner)
        dispose = getattr(java_reasoner, "dispose", None)
        if callable(dispose):
            dispose()
    except Exception:
        # Disposal is best-effort only. Correctness does not depend on it.
        pass
