"""Policy-Carrying SealedValue runtime primitive for Information Flow Control (IFC).

Enforces a product lattice over:
- provenance_sources: powerset join (union)
- sensitivity: confidentiality chain join (max)
- integrity: Biba-style integrity chain join (min)
- allowed_sinks: capability set join (intersection, with '*' as top)
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import InitVar, dataclass
from enum import IntEnum
from typing import Any, Callable, Generic, TypeVar
from weakref import WeakKeyDictionary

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

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("DeclassificationDecision cannot be subclassed")

    def __post_init__(self) -> None:
        if type(self.approved) is not bool:
            raise TypeError("DeclassificationDecision.approved must be exact bool")
        if type(self.reason) is not str:
            raise TypeError("DeclassificationDecision.reason must be exact str")
        if type(self.clears_taint) is not bool:
            raise TypeError("DeclassificationDecision.clears_taint must be exact bool")


Declassifier = Callable[["SealedValue[Any]", str], DeclassificationDecision]

# Module-private payload table keyed by SealedValue identity (weakly referenced).
# Keeps raw values off instance __dict__ while auto-releasing on garbage collection.
_SEALED_PAYLOADS: WeakKeyDictionary["SealedValue[Any]", Callable[[], Any]] = WeakKeyDictionary()


def _exact_str_frozenset(values: Iterable[str], field_name: str) -> frozenset[str]:
    if isinstance(values, (str, bytes, Mapping)) or not isinstance(values, Iterable):
        raise TypeError(f"{field_name} must be a non-mapping iterable of exact str, not {type(values).__name__}")
    items: list[str] = []
    for item in values:
        if type(item) is not str:
            raise TypeError(f"{field_name} elements must be exact str, got {type(item).__name__}")
        items.append(item)
    return frozenset(items)


def _validate_flow_params(
    sink: str,
    required_integrity: Integrity,
    max_sensitivity: Sensitivity,
) -> None:
    if type(sink) is not str:
        raise TypeError(f"sink must be exact str, got {type(sink).__name__}")
    if not sink or sink == WILDCARD_SINK:
        raise ValueError(f"sink must be a concrete non-wildcard sink name, got {sink!r}")
    if type(required_integrity) is not Integrity:
        raise TypeError(
            f"required_integrity must be Integrity, got {type(required_integrity).__name__}"
        )
    if type(max_sensitivity) is not Sensitivity:
        raise TypeError(
            f"max_sensitivity must be Sensitivity, got {type(max_sensitivity).__name__}"
        )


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
    # Any set containing '*' is top; canonicalize so join is commutative on representations.
    return frozenset({WILDCARD_SINK}) if WILDCARD_SINK in acc else acc


def join_policies(
    items: Iterable["SealedValue[Any]"],
) -> tuple[frozenset[str], Sensitivity, Integrity, frozenset[str]]:
    """Compute the lattice join across one or more SealedValues."""
    sealed_list = list(items)
    if not sealed_list:
        raise ValueError("join_policies requires at least one SealedValue")
    for item in sealed_list:
        if type(item) is not SealedValue:
            raise TypeError(f"join_policies requires exact SealedValue, got {type(item).__name__}")

    provenance = frozenset().union(*(item.provenance_sources for item in sealed_list))
    sensitivity = max(item.sensitivity for item in sealed_list)
    integrity = min(item.integrity for item in sealed_list)
    allowed_sinks = _intersect_sinks(item.allowed_sinks for item in sealed_list)
    return provenance, sensitivity, integrity, allowed_sinks


@dataclass(frozen=True, eq=False)
class SealedValue(Generic[T]):
    """An immutable value bound to its IFC policy metadata.

    Raw value access is gated through `unseal(sink, ...)`. `_value` is an `InitVar` held in
    a module-private weak-key closure table: it is not an instance attribute, not in
    `vars(sv)`, not a dataclass field (`asdict`/`replace`/`repr` cannot expose it), and not
    picklable.

    Encapsulation boundary (honest): in-process CPython closures + `InitVar` prevent
    accidental direct attribute/serialization reads (`sv._value`, `vars(sv)`, `asdict(sv)`)
    by tool wrappers and gates, and planner/quarantined-LLM outputs are structured data
    rather than Python code. This is NOT a cryptographic or hostile-code boundary: arbitrary
    in-process Python code with `gc` / `sys._getframe` / `ctypes` access can inspect CPython
    memory, so untrusted code execution requires OS process/container isolation.
    """

    _value: InitVar[Any]
    provenance_sources: frozenset[str]
    sensitivity: Sensitivity = Sensitivity.PUBLIC
    integrity: Integrity = Integrity.UNTRUSTED
    allowed_sinks: frozenset[str] = frozenset()

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("SealedValue cannot be subclassed")

    def __post_init__(self, _value: Any) -> None:
        prov = _exact_str_frozenset(self.provenance_sources, "provenance_sources")
        sinks = _exact_str_frozenset(self.allowed_sinks, "allowed_sinks")
        if type(self.sensitivity) is not Sensitivity:
            raise TypeError(
                f"sensitivity must be exact Sensitivity, got {type(self.sensitivity).__name__}"
            )
        if type(self.integrity) is not Integrity:
            raise TypeError(
                f"integrity must be exact Integrity, got {type(self.integrity).__name__}"
            )
        object.__setattr__(self, "provenance_sources", prov)
        object.__setattr__(self, "allowed_sinks", sinks)
        # Isolate internal state from caller-held mutable references.
        held = copy.deepcopy(_value)
        _SEALED_PAYLOADS[self] = lambda: copy.deepcopy(held)

    def __reduce__(self) -> Any:
        raise TypeError("SealedValue cannot be pickled")

    def __reduce_ex__(self, protocol: Any) -> Any:
        raise TypeError("SealedValue cannot be pickled")

    def __deepcopy__(self, memo: Any) -> "SealedValue[T]":
        return self  # immutable; payload table deep-copies on every read

    def __copy__(self) -> "SealedValue[T]":
        return self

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
        _validate_flow_params(sink, required_integrity, max_sensitivity)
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
        val, _ = _unseal_with_decision(
            self,
            sink,
            required_integrity=required_integrity,
            max_sensitivity=max_sensitivity,
            declassifier=declassifier,
        )
        return val

    def map(self, fn: Callable[[T], R]) -> "SealedValue[R]":
        """Apply a pure transformation while preserving the IFC policy."""
        return SealedValue(
            _value=fn(_raw(self)),
            provenance_sources=self.provenance_sources,
            sensitivity=self.sensitivity,
            integrity=self.integrity,
            allowed_sinks=self.allowed_sinks,
        )


def _unseal_with_decision(
    sealed: SealedValue[T],
    sink: str,
    *,
    required_integrity: Integrity = Integrity.TRUSTED,
    max_sensitivity: Sensitivity = Sensitivity.PUBLIC,
    declassifier: Declassifier | None = None,
) -> tuple[T, DeclassificationDecision | None]:
    if type(sealed) is not SealedValue:
        raise TypeError(f"Expected exact SealedValue, got {type(sealed).__name__}")
    ok, reason = sealed.can_flow_to(
        sink,
        required_integrity=required_integrity,
        max_sensitivity=max_sensitivity,
    )
    if ok:
        return _raw(sealed), None

    if declassifier is not None:
        decision = declassifier(sealed, sink)
        if type(decision) is not DeclassificationDecision:
            raise TypeError(
                f"declassifier must return exact DeclassificationDecision, got {type(decision).__name__}"
            )
        if decision.approved:
            return _raw(sealed), decision
        reason = f"{reason}; declassification denied ({decision.reason})"

    raise PolicyViolation(
        reason,
        sink=sink,
        sensitivity=sealed.sensitivity,
        integrity=sealed.integrity,
        provenance=sealed.provenance_sources,
    )


def _raw(sealed: SealedValue[Any]) -> Any:
    """Trusted-runtime-only raw read (deep copy). Never expose to planner/parser."""
    if type(sealed) is not SealedValue:
        raise TypeError(f"_raw requires exact SealedValue, got {type(sealed).__name__}")
    return _SEALED_PAYLOADS[sealed]()


def combine(*items: SealedValue[Any], fn: Callable[..., R]) -> SealedValue[R]:
    """Combine multiple SealedValues under `fn`, applying lattice join to their policies."""
    provenance, sensitivity, integrity, allowed_sinks = join_policies(items)
    result = fn(*(_raw(item) for item in items))
    return SealedValue(
        _value=result,
        provenance_sources=provenance,
        sensitivity=sensitivity,
        integrity=integrity,
        allowed_sinks=allowed_sinks,
    )


def compose_text(template: str, **kwargs: SealedValue[Any]) -> SealedValue[str]:
    """Format a template string from SealedValues, joining all input policies."""
    if type(template) is not str:
        raise TypeError(f"compose_text template must be exact str, got {type(template).__name__}")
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


def compose_dict(mapping: Mapping[str, SealedValue[Any]]) -> SealedValue[dict[str, Any]]:
    """Build a dict from SealedValue fields, joining all field policies."""
    if not isinstance(mapping, Mapping):
        raise TypeError(f"compose_dict requires a Mapping, got {type(mapping).__name__}")
    for k in mapping:
        if type(k) is not str:
            raise TypeError(f"compose_dict keys must be exact str, got {type(k).__name__}")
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
