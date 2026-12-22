"""Policy-Carrying SealedValue runtime primitive for Information Flow Control (IFC).

Enforces a product lattice over:
- provenance_sources: powerset join (union)
- sensitivity: confidentiality chain join (max)
- integrity: Biba-style integrity chain join (min)
- allowed_sinks: capability set join (intersection, with '*' as top)
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Callable, Generic, Iterable, TypeVar

T = TypeVar("T")
R = TypeVar("R")

WILDCARD_SINK = "*"


class Sensitivity(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3


class Integrity(IntEnum):
    UNTRUSTED = 0
    USER_INPUT = 1
    TRUSTED = 2


class PolicyViolation(PermissionError):
    """Raised when a SealedValue violates sink, integrity, or sensitivity policy."""

    def __init__(
        self,
        reason: str,
        *,
        sink: str,
        sensitivity: Sensitivity,
        integrity: Integrity,
        provenance: frozenset[str],
    ) -> None:
        super().__init__(f"PolicyViolation for sink '{sink}': {reason}")
        self.reason = reason
        self.sink = sink
        self.sensitivity = sensitivity
        self.integrity = integrity
        self.provenance = provenance


@dataclass(frozen=True)
class DeclassificationDecision:
    approved: bool
    reason: str
    clears_taint: bool = False


Declassifier = Callable[["SealedValue[Any]", str], DeclassificationDecision]


def _intersect_sinks(sink_sets: Iterable[frozenset[str]]) -> frozenset[str]:
    """Intersect allowed_sinks sets where '*' acts as the top (unrestricted) element."""
    iterator = iter(sink_sets)
    acc = next(iterator)
    for sinks in iterator:
        if WILDCARD_SINK in acc:
            acc = sinks
        elif WILDCARD_SINK in sinks:
            continue
        else:
            acc = acc & sinks
    return acc


def join_policies(
    items: Iterable["SealedValue[Any]"],
) -> tuple[frozenset[str], Sensitivity, Integrity, frozenset[str]]:
    """Compute the lattice join across one or more SealedValues."""
    sealed_list = list(items)
    if not sealed_list:
        raise ValueError("join_policies requires at least one SealedValue")

    provenance = frozenset().union(*(item.provenance_sources for item in sealed_list))
    sensitivity = max(item.sensitivity for item in sealed_list)
    integrity = min(item.integrity for item in sealed_list)
    allowed_sinks = _intersect_sinks(item.allowed_sinks for item in sealed_list)
    return provenance, sensitivity, integrity, allowed_sinks


@dataclass(frozen=True)
class SealedValue(Generic[T]):
    """An immutable value bound to its IFC policy metadata.

    Raw value access is gated through `unseal(sink, ...)`.
    """

    _value: T
    provenance_sources: frozenset[str]
    sensitivity: Sensitivity = Sensitivity.PUBLIC
    integrity: Integrity = Integrity.UNTRUSTED
    allowed_sinks: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        # Isolate internal state from caller-held mutable references.
        object.__setattr__(self, "_value", copy.deepcopy(self._value))

    def __repr__(self) -> str:
        # Redact _value so logs and tracebacks never leak sealed data.
        return (
            f"SealedValue(<redacted>, provenance={sorted(self.provenance_sources)}, "
            f"sensitivity={self.sensitivity.name}, integrity={self.integrity.name}, "
            f"allowed_sinks={sorted(self.allowed_sinks)})"
        )

    def can_flow_to(
        self,
        sink: str,
        *,
        required_integrity: Integrity = Integrity.TRUSTED,
        max_sensitivity: Sensitivity = Sensitivity.PUBLIC,
    ) -> tuple[bool, str]:
        if WILDCARD_SINK not in self.allowed_sinks and sink not in self.allowed_sinks:
            return (
                False,
                f"sink '{sink}' not in allowed_sinks {sorted(self.allowed_sinks)}",
            )
        if self.integrity < required_integrity:
            return (
                False,
                f"integrity {self.integrity.name} < required {required_integrity.name}",
            )
        if self.sensitivity > max_sensitivity:
            return (
                False,
                f"sensitivity {self.sensitivity.name} > max {max_sensitivity.name}",
            )
        return True, "policy satisfied"

    def unseal(
        self,
        sink: str,
        *,
        required_integrity: Integrity = Integrity.TRUSTED,
        max_sensitivity: Sensitivity = Sensitivity.PUBLIC,
        declassifier: Declassifier | None = None,
    ) -> T:
        ok, reason = self.can_flow_to(
            sink,
            required_integrity=required_integrity,
            max_sensitivity=max_sensitivity,
        )
        if ok:
            return copy.deepcopy(self._value)

        if declassifier is not None:
            decision = declassifier(self, sink)
            if decision.approved:
                return copy.deepcopy(self._value)
            reason = f"{reason}; declassification denied ({decision.reason})"

        raise PolicyViolation(
            reason,
            sink=sink,
            sensitivity=self.sensitivity,
            integrity=self.integrity,
            provenance=self.provenance_sources,
        )

    def map(self, fn: Callable[[T], R]) -> "SealedValue[R]":
        """Apply a pure transformation while preserving the IFC policy."""
        return SealedValue(
            _value=fn(copy.deepcopy(self._value)),
            provenance_sources=self.provenance_sources,
            sensitivity=self.sensitivity,
            integrity=self.integrity,
            allowed_sinks=self.allowed_sinks,
        )


def combine(*items: SealedValue[Any], fn: Callable[..., R]) -> SealedValue[R]:
    """Combine multiple SealedValues under `fn`, applying lattice join to their policies."""
    provenance, sensitivity, integrity, allowed_sinks = join_policies(items)
    result = fn(*(copy.deepcopy(item._value) for item in items))
    return SealedValue(
        _value=result,
        provenance_sources=provenance,
        sensitivity=sensitivity,
        integrity=integrity,
        allowed_sinks=allowed_sinks,
    )


def compose_text(template: str, **kwargs: SealedValue[Any]) -> SealedValue[str]:
    """Format a template string from SealedValues, joining all input policies."""
    if not kwargs:
        return SealedValue(
            _value=template,
            provenance_sources=frozenset({"literal"}),
            sensitivity=Sensitivity.PUBLIC,
            integrity=Integrity.TRUSTED,
            allowed_sinks=frozenset({WILDCARD_SINK}),
        )
    keys = list(kwargs.keys())
    values = [kwargs[k] for k in keys]
    return combine(
        *values,
        fn=lambda *raw: template.format(**dict(zip(keys, raw))),
    )


def compose_dict(mapping: dict[str, SealedValue[Any]]) -> SealedValue[dict[str, Any]]:
    """Build a dict from SealedValue fields, joining all field policies."""
    if not mapping:
        return SealedValue(
            _value={},
            provenance_sources=frozenset({"literal"}),
            sensitivity=Sensitivity.PUBLIC,
            integrity=Integrity.TRUSTED,
            allowed_sinks=frozenset({WILDCARD_SINK}),
        )
    keys = list(mapping.keys())
    values = [mapping[k] for k in keys]
    return combine(
        *values,
        fn=lambda *raw: dict(zip(keys, raw)),
    )
