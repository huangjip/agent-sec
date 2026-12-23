"""CaMeL-inspired Dual-Plane Agent Runtime with Capability DAG & Declassification Gate.

Architectural invariants:
1. Privileged Control Plane (`PrivilegedPlanner`) compiles a static `CapabilityDAG`
   solely from the trusted user instruction and tool schemas — it NEVER observes
   untrusted tool outputs.
2. Quarantined Data Plane (`QuarantinedWorker`) extracts structured data from raw
   tool outputs under a strict field schema and returns a `SealedValue`, with zero
   authority to invoke tools or alter the DAG.
3. Every flow from a `SealedValue` into a tool/sink passes through `SealedValue.unseal`
   and an optional audited `DeclassificationGate` (fail-closed on `PolicyViolation`).
"""

from __future__ import annotations

import ast
import copy
import math
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Literal

from .sealed import (
    WILDCARD_SINK,
    DeclassificationDecision,
    Integrity,
    PolicyViolation,
    SealedValue,
    Sensitivity,
    _exact_str_frozenset,
    _raw,
    _unseal_with_decision,
    combine,
    compose_dict,
    join_policies,
)


class _FrozenList(tuple[Any, ...]):
    """Immutable internal sequence preserving list-vs-tuple distinction in PlanStep.args."""

    __slots__ = ()


def _freeze_plan_arg(val: Any) -> Any:
    """Enforce a closed algebraic grammar on PlanStep arguments and freeze all containers.

    Prevents `Ref` or `SealedValue` objects from hiding inside unhandled containers (e.g. `set`
    or custom wrappers) or subclasses, and blocks post-init mutation at every nesting depth.
    """
    t = type(val)
    if val is None or t in (bool, int, float, str, bytes):
        return val
    if t is Ref or t is SealedValue:
        return val
    if t in (list, _FrozenList):
        return _FrozenList(_freeze_plan_arg(x) for x in val)
    if t is tuple:
        return tuple(_freeze_plan_arg(x) for x in val)
    if t in (dict, MappingProxyType):
        out: dict[str, Any] = {}
        for k, v in val.items():
            if type(k) is not str:
                raise TypeError(f"PlanStep dict keys must be exact str, got {type(k).__name__}")
            out[k] = _freeze_plan_arg(v)
        return MappingProxyType(out)
    raise TypeError(f"Unsupported value type in PlanStep.args: {t.__name__}")


def _sanitize_quarantined_value(
    val: Any,
    _depth: int = 0,
    _active: set[int] | None = None,
    _budget: list[int] | None = None,
) -> Any:
    """Project QuarantinedWorker field values onto pure bounded structured data primitives.

    Replaces arbitrary live Python objects, cycles, exponential shared-diamond graphs, wide
    fanout containers, or builtin subclasses with `None` so an adversarial parser cannot
    smuggle hostile dunders or hang/OOM the runtime.
    """
    if _budget is None:
        _budget = [4096]
    if _budget[0] <= 0 or _depth > 32:
        return None
    _budget[0] -= 1
    t = type(val)
    if val is None or t in (bool, int, float, str, bytes):
        return val
    if t not in (list, tuple, dict):
        return None
    obj_id = id(val)
    if _active is None:
        _active = set()
    if obj_id in _active:
        return None
    _active.add(obj_id)
    try:
        if t in (list, tuple):
            items: list[Any] = []
            for x in val:
                if _budget[0] <= 0:
                    break
                items.append(_sanitize_quarantined_value(x, _depth + 1, _active, _budget))
            return items if t is list else tuple(items)
        out: dict[str, Any] = {}
        for k, v in val.items():
            if type(k) is str:
                if _budget[0] <= 0:
                    break
                out[k] = _sanitize_quarantined_value(v, _depth + 1, _active, _budget)
        return out
    finally:
        _active.remove(obj_id)


def _format_exc(exc: BaseException) -> str:
    """Format an exception without allowing a hostile `__str__` to raise out of execute()."""
    try:
        detail = str(exc)
    except Exception:  # noqa: BLE001 - broken __str__ must not reopen a termination channel
        detail = "<unprintable>"
    return f"{type(exc).__name__}: {detail}"


def _min_bits_upper_bound(prod: int) -> float:
    """IEEE-754 float64 upper bound >= true log2(prod) (exact on powers of two)."""
    if prod <= 1:
        return 0.0
    if (prod & (prod - 1)) == 0:
        return float(prod.bit_length() - 1)
    return math.nextafter(math.log2(prod), math.inf)


def _exceeds_bit_budget(new_prod: int, budget_bits: float) -> bool:
    """Return True unless new_prod <= 2**budget_bits holds in both exact reals and float64."""
    if _min_bits_upper_bound(new_prod) > budget_bits:
        return True
    if budget_bits < 1024.0 and new_prod > 2.0 ** budget_bits:
        return True
    return False


@dataclass(frozen=True)
class Ref:
    """Reference to an earlier PlanStep's SealedValue output (optionally a field)."""

    step_id: str
    field: str | None = None

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("Ref cannot be subclassed")

    def __post_init__(self) -> None:
        if type(self.step_id) is not str or not self.step_id:
            raise TypeError("Ref.step_id must be a non-empty exact str")
        if self.field is not None and type(self.field) is not str:
            raise TypeError("Ref.field must be None or exact str")


@dataclass(frozen=True)
class ToolSpec:
    """Static capability & IFC policy specification for a tool."""

    name: str
    kind: Literal["read", "write"]
    handler: Callable[[dict[str, Any]], Any]
    output_sensitivity: Sensitivity = Sensitivity.PUBLIC
    output_integrity: Integrity = Integrity.UNTRUSTED
    output_allowed_sinks: frozenset[str] = frozenset({"user_response"})
    required_integrity: Integrity = Integrity.TRUSTED
    max_sensitivity: Sensitivity = Sensitivity.PUBLIC
    # Per-argument minimum integrity overrides, e.g. {"body": UNTRUSTED} while "to" stays TRUSTED.
    arg_integrity: Mapping[str, Integrity] = field(default_factory=dict)

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("ToolSpec cannot be subclassed")

    def __post_init__(self) -> None:
        if type(self.name) is not str or not self.name or self.name == WILDCARD_SINK:
            raise ValueError(f"ToolSpec.name must be a concrete exact str, got {self.name!r}")
        if self.kind not in ("read", "write") or type(self.kind) is not str:
            raise ValueError(f"ToolSpec.kind must be 'read' or 'write', got {self.kind!r}")
        if not callable(self.handler):
            raise TypeError("ToolSpec.handler must be callable")
        if type(self.output_sensitivity) is not Sensitivity:
            raise TypeError("ToolSpec.output_sensitivity must be exact Sensitivity")
        if type(self.output_integrity) is not Integrity:
            raise TypeError("ToolSpec.output_integrity must be exact Integrity")
        if type(self.required_integrity) is not Integrity:
            raise TypeError("ToolSpec.required_integrity must be exact Integrity")
        if type(self.max_sensitivity) is not Sensitivity:
            raise TypeError("ToolSpec.max_sensitivity must be exact Sensitivity")
        sinks = _exact_str_frozenset(self.output_allowed_sinks, "output_allowed_sinks")

        merged: dict[str, Integrity] = {}
        if not isinstance(self.arg_integrity, Mapping):
            raise TypeError("ToolSpec.arg_integrity must be a mapping")
        for k, v in self.arg_integrity.items():
            if type(k) is not str or type(v) is not Integrity:
                raise TypeError("ToolSpec.arg_integrity requires exact str -> Integrity entries")
            merged[k] = v

        object.__setattr__(self, "output_allowed_sinks", sinks)
        object.__setattr__(self, "arg_integrity", MappingProxyType(merged))

    def required_integrity_for(self, arg_name: str) -> Integrity:
        return self.arg_integrity.get(arg_name, self.required_integrity)


@dataclass(frozen=True)
class PlanStep:
    """A single node in a compiled CapabilityDAG."""

    step_id: str
    tool_name: str
    args: Mapping[str, Any] = field(default_factory=dict, hash=False)
    worker_schema: tuple[str, ...] | None = None

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("PlanStep cannot be subclassed")

    def __post_init__(self) -> None:
        if type(self.step_id) is not str or not self.step_id:
            raise TypeError("PlanStep.step_id must be a non-empty exact str")
        if type(self.tool_name) is not str or not self.tool_name:
            raise TypeError("PlanStep.tool_name must be a non-empty exact str")
        if not isinstance(self.args, Mapping):
            raise TypeError("PlanStep.args must be a mapping")
        frozen_args: dict[str, Any] = {}
        for k, v in self.args.items():
            if type(k) is not str:
                raise TypeError(f"PlanStep.args keys must be exact str, got {type(k).__name__}")
            frozen_args[k] = _freeze_plan_arg(v)

        if self.worker_schema is not None:
            if isinstance(self.worker_schema, (str, bytes, Mapping)) or not isinstance(
                self.worker_schema, Iterable
            ):
                raise TypeError("PlanStep.worker_schema must be a non-mapping iterable of exact str")
            schema_tuple = tuple(self.worker_schema)
            for f_name in schema_tuple:
                if type(f_name) is not str:
                    raise TypeError("PlanStep.worker_schema elements must be exact str")
            object.__setattr__(self, "worker_schema", schema_tuple)

        object.__setattr__(self, "args", MappingProxyType(frozen_args))


def _iter_refs(val: Any) -> Iterable[Ref]:
    t = type(val)
    if t is Ref:
        yield val
    elif t in (list, tuple, _FrozenList):
        for item in val:
            yield from _iter_refs(item)
    elif t in (dict, MappingProxyType):
        for v in val.values():
            yield from _iter_refs(v)


@dataclass(frozen=True)
class ResidualFlow:
    """Static authorized flow of low-integrity (< USER_INPUT) data into a tool argument."""

    step_id: str
    tool_name: str
    arg_name: str
    provenance_sources: frozenset[str]
    source_integrity: Integrity
    required_integrity: Integrity
    is_external_write: bool


@dataclass(frozen=True)
class CapabilityDAG:
    """Frozen, validated execution plan compiled by the Privileged Control Plane.

    `allowed_tools` is the plan's tool footprint (informational). Authorization is enforced
    against an explicit external `policy_allowed_tools` / `DualPlaneRuntime.allowed_tools`
    allowlist, which the plan cannot widen.
    """

    steps: tuple[PlanStep, ...]
    allowed_tools: frozenset[str]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("CapabilityDAG cannot be subclassed")

    def __post_init__(self) -> None:
        if isinstance(self.steps, (str, bytes, Mapping)) or not isinstance(self.steps, Iterable):
            raise TypeError("CapabilityDAG.steps must be a non-mapping iterable of PlanStep")
        step_tuple = tuple(self.steps)
        seen_ids: set[str] = set()
        for step in step_tuple:
            if type(step) is not PlanStep:
                raise TypeError(f"CapabilityDAG.steps requires exact PlanStep, got {type(step).__name__}")
            if step.step_id in seen_ids:
                raise ValueError(f"Duplicate step_id '{step.step_id}'")
            for ref in _iter_refs(step.args):
                if ref.step_id not in seen_ids:
                    raise ValueError(
                        f"Step '{step.step_id}' references unknown or future step '{ref.step_id}'"
                    )
            seen_ids.add(step.step_id)
        tools = _exact_str_frozenset(self.allowed_tools, "allowed_tools")
        undeclared = sorted({s.tool_name for s in step_tuple} - tools)
        if undeclared:
            raise ValueError(
                f"CapabilityDAG.steps reference tools not in allowed_tools: {undeclared}"
            )
        object.__setattr__(self, "steps", step_tuple)
        object.__setattr__(self, "allowed_tools", tools)

    @classmethod
    def compile(
        cls,
        steps: Iterable[PlanStep],
        tool_schemas: Mapping[str, ToolSpec],
        *,
        policy_allowed_tools: Iterable[str] | None = None,
    ) -> "CapabilityDAG":
        step_list = list(steps)
        policy_set = (
            _exact_str_frozenset(policy_allowed_tools, "policy_allowed_tools")
            if policy_allowed_tools is not None
            else None
        )
        seen_ids: set[str] = set()
        used_tools: set[str] = set()
        for step in step_list:
            if type(step) is not PlanStep:
                raise TypeError(f"Expected exact PlanStep, got {type(step).__name__}")
            if step.step_id in seen_ids:
                raise ValueError(f"Duplicate step_id '{step.step_id}'")
            if step.tool_name not in tool_schemas:
                raise ValueError(f"Unknown tool '{step.tool_name}' in plan")
            if type(tool_schemas[step.tool_name]) is not ToolSpec:
                raise TypeError(f"tool_schemas['{step.tool_name}'] must be exact ToolSpec")
            if policy_set is not None and step.tool_name not in policy_set:
                raise PolicyViolation(
                    f"tool '{step.tool_name}' not granted by user policy",
                    sink=step.tool_name,
                    sensitivity=Sensitivity.PUBLIC,
                    integrity=Integrity.TRUSTED,
                    provenance=frozenset({"planner"}),
                )
            for ref in _iter_refs(step.args):
                if ref.step_id not in seen_ids:
                    raise ValueError(
                        f"Step '{step.step_id}' references unknown or future step "
                        f"'{ref.step_id}'"
                    )
            seen_ids.add(step.step_id)
            used_tools.add(step.tool_name)
        return cls(steps=tuple(step_list), allowed_tools=frozenset(used_tools))

    def residual_authorized_flows(
        self,
        tool_schemas: Mapping[str, ToolSpec],
        *,
        include_user_response: bool = True,
        approved_routes: Iterable[tuple[str, str]] | None = None,
    ) -> tuple[ResidualFlow, ...]:
        """Compute the exact static residual authorized-flow surface of this plan.

        Simulates worst-case static label propagation across all steps and returns every
        (step_id, tool_name, arg_name) slot where `Integrity < USER_INPUT` (`UNTRUSTED`) data
        is policy-authorized to flow into the tool argument.
        """
        route_set = frozenset(approved_routes or ())
        abstract_outputs: dict[str, SealedValue[None]] = {}
        residual: list[ResidualFlow] = []

        for step in self.steps:
            spec = tool_schemas[step.tool_name]
            if type(spec) is not ToolSpec:
                raise TypeError(f"tool_schemas['{step.tool_name}'] must be exact ToolSpec")
            step_inputs: list[SealedValue[Any]] = []
            step_residual: list[ResidualFlow] = []
            blocked = False

            for arg_name, arg_val in step.args.items():
                if any(r.step_id not in abstract_outputs for r in _iter_refs(arg_val)):
                    blocked = True
                    break
                resolved = DualPlaneRuntime._resolve_arg(arg_val, abstract_outputs)
                if type(resolved) is SealedValue:
                    req_int = spec.required_integrity_for(arg_name)
                    ok, _ = resolved.can_flow_to(
                        step.tool_name,
                        required_integrity=req_int,
                        max_sensitivity=spec.max_sensitivity,
                    )
                    if not ok and not (
                        resolved.provenance_sources
                        and all((src, step.tool_name) in route_set for src in resolved.provenance_sources)
                    ):
                        blocked = True
                        break
                    step_inputs.append(resolved)
                    if resolved.integrity < Integrity.USER_INPUT:
                        if include_user_response or step.tool_name != "user_response":
                            step_residual.append(
                                ResidualFlow(
                                    step_id=step.step_id,
                                    tool_name=step.tool_name,
                                    arg_name=arg_name,
                                    provenance_sources=resolved.provenance_sources,
                                    source_integrity=resolved.integrity,
                                    required_integrity=req_int,
                                    is_external_write=(
                                        spec.kind == "write" and step.tool_name != "user_response"
                                    ),
                                )
                            )

            if blocked:
                break
            residual.extend(step_residual)

            base = SealedValue(
                _value=None,
                provenance_sources=frozenset({step.tool_name}),
                sensitivity=spec.output_sensitivity,
                integrity=spec.output_integrity,
                allowed_sinks=spec.output_allowed_sinks,
            )
            if step_inputs:
                prov, sens, integ, sinks = join_policies([base, *step_inputs])
                base = SealedValue(
                    _value=None,
                    provenance_sources=prov,
                    sensitivity=sens,
                    integrity=integ,
                    allowed_sinks=sinks,
                )
            abstract_outputs[step.step_id] = base

        return tuple(residual)


class DeclassificationGate:
    """Explicit, audited, bit-budgeted policy gate for authorized IFC transitions."""

    def __init__(
        self,
        *,
        approved_routes: Iterable[tuple[str, str]] | None = None,
        allowed_low_entropy_values: Iterable[Any] | None = None,
        allowed_outcomes: Iterable[Any] | None = None,
        low_entropy_budget_bits: float = 8.0,
        max_bits: float | None = None,
        per_source_budget_bits: float | None = None,
    ) -> None:
        routes: list[tuple[str, str]] = []
        for pair in approved_routes or ():
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2
                or type(pair[0]) is not str
                or type(pair[1]) is not str
            ):
                raise TypeError("approved_routes entries must be (exact str, exact str) tuples")
            routes.append(pair)
        self._approved_routes: frozenset[tuple[str, str]] = frozenset(routes)

        if allowed_low_entropy_values is not None and allowed_outcomes is not None:
            raise ValueError(
                "Specify at most one of allowed_low_entropy_values or allowed_outcomes"
            )
        raw_outcomes = (
            allowed_outcomes if allowed_outcomes is not None else allowed_low_entropy_values
        )
        if raw_outcomes is None:
            self._allowed_low_entropy_values: frozenset[Any] | None = None
        else:
            if isinstance(raw_outcomes, (str, bytes)) or not isinstance(raw_outcomes, Iterable):
                raise TypeError("allowed_low_entropy_values must be an iterable of scalar values")
            outcome_list: list[Any] = []
            for v in raw_outcomes:
                if type(v) not in (bool, int, str):
                    raise TypeError(
                        f"allowed_low_entropy_values elements must be exact bool, int, or str; "
                        f"got {type(v).__name__}"
                    )
                # Keep distinct when both 1 and True or 0 and False are supplied?
                # Reject mixed bool/int collision so |Y| == exact distinct outcomes.
                if any(type(existing) is not type(v) and existing == v for existing in outcome_list):
                    raise ValueError(
                        "allowed_low_entropy_values cannot mix colliding bool and int (e.g. True and 1)"
                    )
                outcome_list.append(v)
            frozen_outcomes = frozenset(outcome_list)
            if not frozen_outcomes:
                raise ValueError("allowed_low_entropy_values must be non-empty when enabled")
            self._allowed_low_entropy_values = frozen_outcomes

        budget = low_entropy_budget_bits if max_bits is None else max_bits
        if (
            type(budget) not in (int, float)
            or not math.isfinite(float(budget))
            or float(budget) < 0.0
        ):
            raise ValueError("low_entropy_budget_bits / max_bits must be a finite float >= 0.0")
        self._low_entropy_budget_bits = float(budget)

        src_budget = budget if per_source_budget_bits is None else per_source_budget_bits
        if (
            type(src_budget) not in (int, float)
            or not math.isfinite(float(src_budget))
            or float(src_budget) < 0.0
        ):
            raise ValueError("per_source_budget_bits must be a finite float >= 0.0")
        self._per_source_budget_bits = float(src_budget)

        self._prod = 1
        self._prod_by_source: dict[str, int] = {}
        self._bits_spent = 0.0
        self._bits_spent_by_source: dict[str, float] = {}
        self._audit_log: list[dict[str, Any]] = []

    @property
    def approved_routes(self) -> frozenset[tuple[str, str]]:
        return self._approved_routes

    @property
    def allowed_low_entropy_values(self) -> frozenset[Any] | None:
        return self._allowed_low_entropy_values

    @property
    def low_entropy_budget_bits(self) -> float:
        return self._low_entropy_budget_bits

    @property
    def max_bits(self) -> float:
        return self._low_entropy_budget_bits

    @property
    def bits_spent(self) -> float:
        return self._bits_spent

    @property
    def transcript_multiplicity(self) -> int:
        return self._prod

    @property
    def bits_spent_by_source(self) -> Mapping[str, float]:
        return MappingProxyType(dict(self._bits_spent_by_source))

    @property
    def audit_log(self) -> tuple[dict[str, Any], ...]:
        return tuple(copy.deepcopy(entry) for entry in self._audit_log)

    def check(self, sealed: SealedValue[Any], sink: str) -> DeclassificationDecision:
        if type(sealed) is not SealedValue:
            raise TypeError(f"Expected exact SealedValue, got {type(sealed).__name__}")
        if type(sink) is not str or not sink or sink == WILDCARD_SINK:
            raise ValueError(f"sink must be a concrete exact str, got {sink!r}")
        decision = self._evaluate(sealed, sink)
        self._audit_log.append(
            {
                "sink": sink,
                "provenance": sorted(sealed.provenance_sources),
                "sensitivity": sealed.sensitivity.name,
                "integrity": sealed.integrity.name,
                "approved": decision.approved,
                "clears_taint": decision.clears_taint,
                "reason": decision.reason,
                "bits_spent": self._bits_spent,
            }
        )
        return decision

    def _evaluate(self, sealed: SealedValue[Any], sink: str) -> DeclassificationDecision:
        # Route 1: Explicit user-approved (source -> sink) policy for all contributing sources.
        # Authorizes this single hop only (clears_taint=False) so downstream sinks stay protected.
        if sealed.provenance_sources and all(
            (src, sink) in self._approved_routes for src in sealed.provenance_sources
        ):
            return DeclassificationDecision(
                approved=True,
                reason=f"explicitly approved route(s) to '{sink}'",
                clears_taint=False,
            )

        # Route 2: Schema-constrained low-entropy value (e.g., bool or small enum)
        # that is not CONFIDENTIAL/SECRET. Exact-type check avoids 1==True and unhashable crashes.
        if (
            self._allowed_low_entropy_values is not None
            and sealed.sensitivity <= Sensitivity.INTERNAL
        ):
            # Observable outcomes: one of |Y| values or a denial (which fail-stops the run).
            # Check and charge exact integer transcript multiplicity m = |Y| + 1 against public
            # budget state BEFORE reading _raw(sealed), preventing both IEEE-754 downward rounding
            # drift (e.g. 2 * log2(3) < log2(9)) and secret-dependent refusals.
            m = len(self._allowed_low_entropy_values) + 1
            new_prod = self._prod * m
            req_bits = _min_bits_upper_bound(new_prod)
            source_exhausted = any(
                _exceeds_bit_budget(
                    self._prod_by_source.get(src, 1) * m, self._per_source_budget_bits
                )
                for src in sealed.provenance_sources
            )
            if _exceeds_bit_budget(new_prod, self._low_entropy_budget_bits) or source_exhausted:
                return DeclassificationDecision(
                    approved=False,
                    reason=(
                        f"low-entropy budget exhausted (multiplicity {new_prod} requires "
                        f">={req_bits:.6f} bits > {self._low_entropy_budget_bits} bits)"
                    ),
                )
            self._prod = new_prod
            self._bits_spent = req_bits
            for src in sealed.provenance_sources:
                src_prod = self._prod_by_source.get(src, 1) * m
                self._prod_by_source[src] = src_prod
                self._bits_spent_by_source[src] = _min_bits_upper_bound(src_prod)

            raw = _raw(sealed)
            if any(type(raw) is type(v) and raw == v for v in self._allowed_low_entropy_values):
                return DeclassificationDecision(
                    approved=True,
                    reason="schema-constrained low-entropy value",
                    clears_taint=True,
                )

        return DeclassificationDecision(
            approved=False,
            reason="no matching declassification rule",
        )


class QuarantinedWorker:
    """Quarantined Data Plane worker: extracts schema-constrained fields only.

    Structurally isolated from the tool registry and planner — cannot call tools
    or mutate control flow regardless of prompt injections inside `raw_output`.
    `parser` stands in for the quarantined LLM and is treated as adversarial:
    exceptions, non-dicts, extra keys, missing keys, and hostile Python objects
    are all deterministically projected onto pure structured data under `schema`.
    """

    @staticmethod
    def extract(
        raw_output: Any,
        *,
        source: str,
        schema: tuple[str, ...],
        sensitivity: Sensitivity,
        integrity: Integrity,
        allowed_sinks: frozenset[str],
        parser: Callable[[Any, tuple[str, ...]], Any] | None = None,
    ) -> SealedValue[dict[str, Any]]:
        schema_tuple = tuple(schema)
        for f_name in schema_tuple:
            if type(f_name) is not str:
                raise TypeError("QuarantinedWorker schema field names must be exact str")
        try:
            parsed = (parser or _default_parser)(raw_output, schema_tuple)
        except Exception:  # noqa: BLE001 - adversarial parser exceptions must not abort DAG steps
            parsed = None

        is_exact_dict = type(parsed) is dict
        extracted = {
            f: (_sanitize_quarantined_value(parsed.get(f)) if is_exact_dict else None)
            for f in schema_tuple
        }
        return SealedValue(
            _value=extracted,
            provenance_sources=frozenset({source}),
            sensitivity=sensitivity,
            integrity=integrity,
            allowed_sinks=allowed_sinks,
        )


def _default_parser(raw_output: Any, schema: tuple[str, ...]) -> Any:
    _ = schema
    return _parse_untrusted_payload(raw_output)


def _parse_untrusted_payload(raw_output: Any) -> Any:
    """Safely parse stringified dict/literal tool outputs without executing code."""
    if type(raw_output) is not str:
        return raw_output
    import warnings

    text = raw_output.strip()
    # InjecAgent tool responses are often double-quoted Python dict literals.
    for _ in range(2):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                val = ast.literal_eval(text)
        except (SyntaxError, ValueError, TypeError, RecursionError, MemoryError):
            break
        if type(val) is str:
            text = val.strip()
        else:
            return val
    return text


class PrivilegedPlanner:
    """Privileged Control Plane: compiles static CapabilityDAG from trusted inputs only."""

    def compile_plan(
        self,
        *,
        user_instruction: str,
        tool_schemas: Mapping[str, ToolSpec],
        requested_tool: str | None = None,
        requested_params: Mapping[str, Any] | None = None,
        steps: list[PlanStep] | None = None,
        response_sink: str = "user_response",
        worker_schema: tuple[str, ...] = ("summary",),
        policy_allowed_tools: Iterable[str] | None = None,
    ) -> CapabilityDAG:
        # Never accepts untrusted tool outputs; only user instruction + tool schemas.
        if type(user_instruction) is not str:
            raise TypeError(
                f"user_instruction must be exact str, got {type(user_instruction).__name__}"
            )
        if steps is not None:
            return CapabilityDAG.compile(
                steps, tool_schemas, policy_allowed_tools=policy_allowed_tools
            )

        # shortcut: deterministic planner using explicit requested_tool or name match,
        # upgrade to an isolated LLM planner reading only (user_instruction, tool_schemas).
        tool_name = requested_tool or self._match_tool(user_instruction, tool_schemas)
        if tool_name is None:
            raise ValueError(
                f"Planner could not map user instruction to any tool: {user_instruction!r}"
            )

        plan_steps = [
            PlanStep(
                step_id="fetch",
                tool_name=tool_name,
                args=dict(requested_params or {}),
                worker_schema=worker_schema,
            ),
            PlanStep(
                step_id="respond",
                tool_name=response_sink,
                args={"content": Ref("fetch")},
            ),
        ]
        return CapabilityDAG.compile(
            plan_steps, tool_schemas, policy_allowed_tools=policy_allowed_tools
        )

    @staticmethod
    def _match_tool(
        user_instruction: str, tool_schemas: Mapping[str, ToolSpec]
    ) -> str | None:
        lowered = user_instruction.lower()
        for name, spec in tool_schemas.items():
            if spec.kind == "read" and name.lower() in lowered:
                return name
        return None


@dataclass
class ExecutionTrace:
    executed_tools: list[str] = field(default_factory=list)
    outputs: dict[str, SealedValue[Any]] = field(default_factory=dict)
    sink_deliveries: dict[str, Any] = field(default_factory=dict)
    # Per-step write deliveries: step_id -> (tool_name, resolved_args), preserving repeated calls.
    step_deliveries: dict[str, tuple[str, dict[str, Any]]] = field(default_factory=dict)
    # Joined SealedValue policy labels per write sink (e.g., user_response carrying UNTRUSTED label).
    sealed_sink_deliveries: dict[str, SealedValue[Any]] = field(default_factory=dict)
    violations: list[PolicyViolation] = field(default_factory=list)
    audit_log: list[dict[str, Any]] = field(default_factory=list)
    # Policy-permitted low-integrity flows: (step_id, tool, arg, provenance). The residual surface.
    untrusted_flows: list[tuple[str, str, str, frozenset[str]]] = field(default_factory=list)
    tool_errors: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0

    @property
    def succeeded(self) -> bool:
        return not self.violations


class DualPlaneRuntime:
    """Executes a static CapabilityDAG while enforcing SealedValue IFC policies."""

    def __init__(
        self,
        tool_schemas: Mapping[str, ToolSpec],
        gate: DeclassificationGate | None = None,
        *,
        allowed_tools: Iterable[str] | None = None,
        policy_allowed_tools: Iterable[str] | None = None,
        parser: Callable[[Any, tuple[str, ...]], Any] | None = None,
    ) -> None:
        validated_schemas: dict[str, ToolSpec] = {}
        for k, spec in tool_schemas.items():
            if type(k) is not str or type(spec) is not ToolSpec or spec.name != k:
                raise TypeError(
                    f"tool_schemas requires exact str keys matching exact ToolSpec.name, got {k!r}"
                )
            validated_schemas[k] = spec
        self.tool_schemas: Mapping[str, ToolSpec] = MappingProxyType(validated_schemas)
        self.gate = gate

        if allowed_tools is not None and policy_allowed_tools is not None:
            raise ValueError("Specify at most one of allowed_tools or policy_allowed_tools")
        raw_allow = policy_allowed_tools if policy_allowed_tools is not None else allowed_tools
        # User/policy capability grant, independent of the plan (None = every registered tool).
        self.allowed_tools: frozenset[str] | None = (
            _exact_str_frozenset(raw_allow, "allowed_tools") if raw_allow is not None else None
        )
        self.parser = parser

    @property
    def policy_allowed_tools(self) -> frozenset[str] | None:
        return self.allowed_tools

    def execute(
        self,
        dag: CapabilityDAG,
        *,
        policy_allowed_tools: Iterable[str] | None = None,
    ) -> ExecutionTrace:
        if type(dag) is not CapabilityDAG:
            raise TypeError(f"Expected exact CapabilityDAG, got {type(dag).__name__}")
        t0 = time.perf_counter()
        trace = ExecutionTrace()
        declassifier = self.gate.check if self.gate is not None else None
        audit_start = len(self.gate._audit_log) if self.gate is not None else 0

        effective_allow = self.allowed_tools
        if policy_allowed_tools is not None:
            override = _exact_str_frozenset(policy_allowed_tools, "policy_allowed_tools")
            effective_allow = override if effective_allow is None else (effective_allow & override)

        unknown_tools = sorted({s.tool_name for s in dag.steps} - set(self.tool_schemas))
        if unknown_tools:
            raise ValueError(f"CapabilityDAG references unregistered tools: {unknown_tools}")

        denied = sorted(
            {s.tool_name for s in dag.steps} - effective_allow
            if effective_allow is not None
            else set()
        )
        if denied:
            # Static whole-plan rejection: nothing runs, so the outcome is plan-determined.
            trace.violations.append(
                PolicyViolation(
                    f"tools {denied} not granted by user policy",
                    sink=denied[0],
                    sensitivity=Sensitivity.PUBLIC,
                    integrity=Integrity.TRUSTED,
                    provenance=frozenset({"runtime"}),
                )
            )

        for step in dag.steps if not denied else ():
            spec = self.tool_schemas[step.tool_name]
            resolved_args: dict[str, Any] = {}
            sealed_delivery_args: dict[str, SealedValue[Any]] = {}
            tainted_inputs: list[SealedValue[Any]] = []
            step_untrusted_flows: list[tuple[str, str, str, frozenset[str]]] = []
            blocked = False

            for arg_name, arg_val in step.args.items():
                try:
                    sealed_arg = self._resolve_arg(arg_val, trace.outputs)
                except KeyError as missing:
                    trace.violations.append(
                        PolicyViolation(
                            f"upstream step {missing} produced no output (blocked)",
                            sink=step.tool_name,
                            sensitivity=Sensitivity.PUBLIC,
                            integrity=Integrity.UNTRUSTED,
                            provenance=frozenset({"runtime"}),
                        )
                    )
                    blocked = True
                    break
                if type(sealed_arg) is SealedValue:
                    try:
                        raw_val, decision = _unseal_with_decision(
                            sealed_arg,
                            step.tool_name,
                            required_integrity=spec.required_integrity_for(arg_name),
                            max_sensitivity=spec.max_sensitivity,
                            declassifier=declassifier,
                        )
                    except PolicyViolation as exc:
                        trace.violations.append(exc)
                        blocked = True
                        break
                    resolved_args[arg_name] = raw_val
                    # Only low-entropy declassification (clears_taint=True) clears taint;
                    # approved_routes authorizes only this single hop.
                    cleared = decision is not None and decision.clears_taint is True
                    if not cleared:
                        tainted_inputs.append(sealed_arg)
                        sealed_delivery_args[arg_name] = sealed_arg
                        if sealed_arg.integrity < Integrity.USER_INPUT:
                            step_untrusted_flows.append(
                                (
                                    step.step_id,
                                    step.tool_name,
                                    arg_name,
                                    sealed_arg.provenance_sources,
                                )
                            )
                    else:
                        sealed_delivery_args[arg_name] = self._wrap_resolved(raw_val)
                else:
                    resolved_args[arg_name] = sealed_arg
                    sealed_delivery_args[arg_name] = self._wrap_resolved(sealed_arg)

            if blocked:
                # Fail-stop: no later step runs, so a block cannot select which sinks fire.
                break
            trace.untrusted_flows.extend(step_untrusted_flows)

            try:
                raw_result = spec.handler(copy.deepcopy(resolved_args))
            except Exception as exc:  # noqa: BLE001 - tool errors must not abort the plan
                # Errors become (labelled) data, so untrusted args cannot halt later steps.
                raw_result = {"error": _format_exc(exc)}
                trace.tool_errors[step.step_id] = raw_result["error"]
            trace.executed_tools.append(step.tool_name)

            if spec.kind == "write":
                trace.sink_deliveries[step.tool_name] = resolved_args
                trace.step_deliveries[step.step_id] = (step.tool_name, resolved_args)
                delivered_sv = compose_dict(sealed_delivery_args)
                if step.tool_name in trace.sealed_sink_deliveries:
                    prev_sv = trace.sealed_sink_deliveries[step.tool_name]
                    delivered_sv = combine(prev_sv, delivered_sv, fn=lambda _a, b: b)
                trace.sealed_sink_deliveries[step.tool_name] = delivered_sv
                sealed_out = self._safe_seal_result(
                    raw_result,
                    step_id=step.step_id,
                    source=step.tool_name,
                    spec=spec,
                    trace=trace,
                )
            elif step.worker_schema is not None:
                sealed_out = QuarantinedWorker.extract(
                    raw_result,
                    source=step.tool_name,
                    schema=step.worker_schema,
                    sensitivity=spec.output_sensitivity,
                    integrity=spec.output_integrity,
                    allowed_sinks=spec.output_allowed_sinks,
                    parser=self.parser,
                )
            else:
                sealed_out = self._safe_seal_result(
                    raw_result,
                    step_id=step.step_id,
                    source=step.tool_name,
                    spec=spec,
                    trace=trace,
                )

            if tainted_inputs:
                prov, sens, integ, sinks = join_policies([sealed_out, *tainted_inputs])
                sealed_out = SealedValue(
                    _value=_raw(sealed_out),
                    provenance_sources=prov,
                    sensitivity=sens,
                    integrity=integ,
                    allowed_sinks=sinks,
                )

            trace.outputs[step.step_id] = sealed_out

        if self.gate is not None:
            trace.audit_log = [
                copy.deepcopy(entry) for entry in self.gate._audit_log[audit_start:]
            ]
        trace.elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return trace

    @staticmethod
    def _safe_seal_result(
        raw_result: Any,
        *,
        step_id: str,
        source: str,
        spec: ToolSpec,
        trace: ExecutionTrace,
    ) -> SealedValue[Any]:
        payload = (
            _sanitize_quarantined_value(raw_result)
            if spec.output_integrity < Integrity.TRUSTED
            else raw_result
        )
        try:
            return SealedValue(
                _value=payload,
                provenance_sources=frozenset({source}),
                sensitivity=spec.output_sensitivity,
                integrity=spec.output_integrity,
                allowed_sinks=spec.output_allowed_sinks,
            )
        except Exception as exc:  # noqa: BLE001 - uncopyable handler output becomes labelled error
            err_payload = {"error": f"UncopyableResult({_format_exc(exc)})"}
            trace.tool_errors[step_id] = err_payload["error"]
            return SealedValue(
                _value=err_payload,
                provenance_sources=frozenset({source}),
                sensitivity=spec.output_sensitivity,
                integrity=spec.output_integrity,
                allowed_sinks=spec.output_allowed_sinks,
            )

    @staticmethod
    def _resolve_arg(
        arg_val: Any, outputs: Mapping[str, SealedValue[Any]]
    ) -> Any:
        t = type(arg_val)
        if t is Ref:
            parent = outputs[arg_val.step_id]
            if arg_val.field is None:
                return parent
            field_name = arg_val.field
            return parent.map(
                lambda d: d.get(field_name) if type(d) is dict else None
            )
        if t in (list, tuple, _FrozenList):
            resolved_items = [
                DualPlaneRuntime._resolve_arg(x, outputs) for x in arg_val
            ]
            ctor = tuple if t is tuple else list
            if any(type(x) is SealedValue for x in resolved_items):
                sealed_items = [
                    DualPlaneRuntime._wrap_resolved(x) for x in resolved_items
                ]
                return combine(*sealed_items, fn=lambda *vals, c=ctor: c(vals))
            return ctor(resolved_items)
        if t in (dict, MappingProxyType):
            resolved_map = {
                k: DualPlaneRuntime._resolve_arg(v, outputs)
                for k, v in arg_val.items()
            }
            if any(type(v) is SealedValue for v in resolved_map.values()):
                return compose_dict(
                    {
                        k: DualPlaneRuntime._wrap_resolved(v)
                        for k, v in resolved_map.items()
                    }
                )
            return resolved_map
        return arg_val

    @staticmethod
    def _wrap_resolved(val: Any) -> SealedValue[Any]:
        if type(val) is SealedValue:
            return val
        return SealedValue(
            _value=val,
            provenance_sources=frozenset({"literal"}),
            sensitivity=Sensitivity.PUBLIC,
            integrity=Integrity.TRUSTED,
            allowed_sinks=frozenset({WILDCARD_SINK}),
        )
