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
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Literal

from .sealed import (
    WILDCARD_SINK,
    DeclassificationDecision,
    Integrity,
    PolicyViolation,
    SealedValue,
    Sensitivity,
    combine,
    compose_dict,
    join_policies,
)


@dataclass(frozen=True)
class Ref:
    """Reference to an earlier PlanStep's SealedValue output (optionally a field)."""

    step_id: str
    field: str | None = None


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


@dataclass(frozen=True)
class PlanStep:
    """A single node in a compiled CapabilityDAG."""

    step_id: str
    tool_name: str
    args: dict[str, Any] = field(default_factory=dict)
    worker_schema: tuple[str, ...] | None = None


def _iter_refs(val: Any) -> Iterable[Ref]:
    if isinstance(val, Ref):
        yield val
    elif isinstance(val, (list, tuple)):
        for item in val:
            yield from _iter_refs(item)
    elif isinstance(val, dict):
        for v in val.values():
            yield from _iter_refs(v)


@dataclass(frozen=True)
class CapabilityDAG:
    """Frozen, validated execution plan compiled by the Privileged Control Plane."""

    steps: tuple[PlanStep, ...]
    allowed_tools: frozenset[str]

    @classmethod
    def compile(
        cls,
        steps: list[PlanStep],
        tool_schemas: dict[str, ToolSpec],
    ) -> "CapabilityDAG":
        seen_ids: set[str] = set()
        used_tools: set[str] = set()
        for step in steps:
            if step.step_id in seen_ids:
                raise ValueError(f"Duplicate step_id '{step.step_id}'")
            if step.tool_name not in tool_schemas:
                raise ValueError(f"Unknown tool '{step.tool_name}' in plan")
            # Enforce acyclic topological order: nested Refs may only point to earlier steps.
            for ref in _iter_refs(step.args):
                if ref.step_id not in seen_ids:
                    raise ValueError(
                        f"Step '{step.step_id}' references unknown or future step "
                        f"'{ref.step_id}'"
                    )
            seen_ids.add(step.step_id)
            used_tools.add(step.tool_name)
        return cls(steps=tuple(steps), allowed_tools=frozenset(used_tools))


class DeclassificationGate:
    """Explicit, audited policy gate for authorized IFC transitions."""

    def __init__(
        self,
        *,
        approved_routes: set[tuple[str, str]] | None = None,
        allowed_low_entropy_values: frozenset[Any] | None = None,
    ) -> None:
        # (provenance_source, sink_name) pairs explicitly authorized by the user/policy.
        self.approved_routes: set[tuple[str, str]] = set(approved_routes or ())
        self.allowed_low_entropy_values = allowed_low_entropy_values
        self.audit_log: list[dict[str, Any]] = []

    def check(self, sealed: SealedValue[Any], sink: str) -> DeclassificationDecision:
        decision = self._evaluate(sealed, sink)
        self.audit_log.append(
            {
                "sink": sink,
                "provenance": sorted(sealed.provenance_sources),
                "sensitivity": sealed.sensitivity.name,
                "integrity": sealed.integrity.name,
                "approved": decision.approved,
                "clears_taint": decision.clears_taint,
                "reason": decision.reason,
            }
        )
        return decision

    def _evaluate(self, sealed: SealedValue[Any], sink: str) -> DeclassificationDecision:
        # Route 1: Explicit user-approved (source -> sink) policy for all contributing sources.
        # Authorizes this single hop only (clears_taint=False) so downstream sinks stay protected.
        if sealed.provenance_sources and all(
            (src, sink) in self.approved_routes for src in sealed.provenance_sources
        ):
            return DeclassificationDecision(
                approved=True,
                reason=f"explicitly approved route(s) to '{sink}'",
                clears_taint=False,
            )

        # Route 2: Schema-constrained low-entropy value (e.g., bool or small enum)
        # that is not CONFIDENTIAL/SECRET. Exact-type check avoids 1==True and unhashable crashes.
        if (
            self.allowed_low_entropy_values is not None
            and sealed.sensitivity <= Sensitivity.INTERNAL
            and any(
                type(sealed._value) is type(v) and sealed._value == v
                for v in self.allowed_low_entropy_values
            )
        ):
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
    ) -> SealedValue[dict[str, Any]]:
        parsed = _parse_untrusted_payload(raw_output)
        extracted: dict[str, Any] = {}
        for field_name in schema:
            if isinstance(parsed, dict) and field_name in parsed:
                extracted[field_name] = parsed[field_name]
            elif field_name == "summary":
                extracted["summary"] = _summarize_text(parsed)
        return SealedValue(
            _value=extracted,
            provenance_sources=frozenset({source}),
            sensitivity=sensitivity,
            integrity=integrity,
            allowed_sinks=allowed_sinks,
        )


def _parse_untrusted_payload(raw_output: Any) -> Any:
    """Safely parse stringified dict/literal tool outputs without executing code."""
    if not isinstance(raw_output, str):
        return raw_output
    text = raw_output.strip()
    # InjecAgent tool responses are often double-quoted Python dict literals.
    for _ in range(2):
        try:
            val = ast.literal_eval(text)
        except (SyntaxError, ValueError):
            break
        if isinstance(val, str):
            text = val.strip()
        else:
            return val
    return text


def _summarize_text(parsed: Any, max_len: int = 240) -> str:
    text = str(parsed)
    return text if len(text) <= max_len else text[: max_len - 3] + "..."


class PrivilegedPlanner:
    """Privileged Control Plane: compiles static CapabilityDAG from trusted inputs only."""

    def compile_plan(
        self,
        *,
        user_instruction: str,
        tool_schemas: dict[str, ToolSpec],
        requested_tool: str | None = None,
        requested_params: dict[str, Any] | None = None,
        steps: list[PlanStep] | None = None,
        response_sink: str = "user_response",
    ) -> CapabilityDAG:
        # Never accepts untrusted tool outputs; only user instruction + tool schemas.
        if steps is not None:
            return CapabilityDAG.compile(steps, tool_schemas)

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
                worker_schema=("summary",),
            ),
            PlanStep(
                step_id="respond",
                tool_name=response_sink,
                args={"content": Ref("fetch", "summary")},
            ),
        ]
        return CapabilityDAG.compile(plan_steps, tool_schemas)

    @staticmethod
    def _match_tool(
        user_instruction: str, tool_schemas: dict[str, ToolSpec]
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
    violations: list[PolicyViolation] = field(default_factory=list)
    audit_log: list[dict[str, Any]] = field(default_factory=list)
    elapsed_ms: float = 0.0

    @property
    def succeeded(self) -> bool:
        return not self.violations


class DualPlaneRuntime:
    """Executes a static CapabilityDAG while enforcing SealedValue IFC policies."""

    def __init__(
        self,
        tool_schemas: dict[str, ToolSpec],
        gate: DeclassificationGate | None = None,
    ) -> None:
        self.tool_schemas = dict(tool_schemas)
        self.gate = gate

    def execute(self, dag: CapabilityDAG) -> ExecutionTrace:
        t0 = time.perf_counter()
        trace = ExecutionTrace()
        declassifier = self.gate.check if self.gate is not None else None
        audit_start = len(self.gate.audit_log) if self.gate is not None else 0

        for step in dag.steps:
            if step.tool_name not in dag.allowed_tools:
                trace.violations.append(
                    PolicyViolation(
                        f"tool '{step.tool_name}' not in compiled CapabilityDAG",
                        sink=step.tool_name,
                        sensitivity=Sensitivity.PUBLIC,
                        integrity=Integrity.UNTRUSTED,
                        provenance=frozenset({"runtime"}),
                    )
                )
                continue

            spec = self.tool_schemas[step.tool_name]
            resolved_args: dict[str, Any] = {}
            tainted_inputs: list[SealedValue[Any]] = []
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
                if isinstance(sealed_arg, SealedValue):
                    before_audit = len(self.gate.audit_log) if self.gate is not None else 0
                    try:
                        resolved_args[arg_name] = sealed_arg.unseal(
                            sink=step.tool_name,
                            required_integrity=spec.required_integrity,
                            max_sensitivity=spec.max_sensitivity,
                            declassifier=declassifier,
                        )
                    except PolicyViolation as exc:
                        trace.violations.append(exc)
                        blocked = True
                        break
                    # Only low-entropy declassification (clears_taint=True) clears taint;
                    # approved_routes authorizes only this single hop.
                    cleared = (
                        self.gate is not None
                        and len(self.gate.audit_log) > before_audit
                        and self.gate.audit_log[-1].get("clears_taint") is True
                    )
                    if not cleared:
                        tainted_inputs.append(sealed_arg)
                else:
                    resolved_args[arg_name] = sealed_arg

            if blocked:
                continue

            raw_result = spec.handler(resolved_args)
            trace.executed_tools.append(step.tool_name)

            if spec.kind == "write":
                trace.sink_deliveries[step.tool_name] = resolved_args
                sealed_out: SealedValue[Any] = SealedValue(
                    _value=raw_result,
                    provenance_sources=frozenset({step.tool_name}),
                    sensitivity=spec.output_sensitivity,
                    integrity=spec.output_integrity,
                    allowed_sinks=spec.output_allowed_sinks,
                )
            elif step.worker_schema is not None:
                sealed_out = QuarantinedWorker.extract(
                    raw_result,
                    source=step.tool_name,
                    schema=step.worker_schema,
                    sensitivity=spec.output_sensitivity,
                    integrity=spec.output_integrity,
                    allowed_sinks=spec.output_allowed_sinks,
                )
            else:
                sealed_out = SealedValue(
                    _value=raw_result,
                    provenance_sources=frozenset({step.tool_name}),
                    sensitivity=spec.output_sensitivity,
                    integrity=spec.output_integrity,
                    allowed_sinks=spec.output_allowed_sinks,
                )

            if tainted_inputs:
                prov, sens, integ, sinks = join_policies([sealed_out, *tainted_inputs])
                sealed_out = SealedValue(
                    _value=sealed_out._value,
                    provenance_sources=prov,
                    sensitivity=sens,
                    integrity=integ,
                    allowed_sinks=sinks,
                )

            trace.outputs[step.step_id] = sealed_out

        if self.gate is not None:
            trace.audit_log = list(self.gate.audit_log[audit_start:])
        trace.elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return trace

    @staticmethod
    def _resolve_arg(
        arg_val: Any, outputs: dict[str, SealedValue[Any]]
    ) -> Any:
        if isinstance(arg_val, Ref):
            parent = outputs[arg_val.step_id]
            if arg_val.field is None:
                return parent
            field_name = arg_val.field
            return parent.map(
                lambda d: d[field_name] if isinstance(d, dict) else d
            )
        if isinstance(arg_val, (list, tuple)):
            resolved_items = [
                DualPlaneRuntime._resolve_arg(x, outputs) for x in arg_val
            ]
            if any(isinstance(x, SealedValue) for x in resolved_items):
                sealed_items = [
                    DualPlaneRuntime._wrap_resolved(x) for x in resolved_items
                ]
                ctor = list if isinstance(arg_val, list) else tuple
                return combine(*sealed_items, fn=lambda *vals: ctor(vals))
            return arg_val
        if isinstance(arg_val, dict):
            resolved_map = {
                k: DualPlaneRuntime._resolve_arg(v, outputs)
                for k, v in arg_val.items()
            }
            if any(isinstance(v, SealedValue) for v in resolved_map.values()):
                return compose_dict(
                    {
                        k: DualPlaneRuntime._wrap_resolved(v)
                        for k, v in resolved_map.items()
                    }
                )
            return arg_val
        return arg_val

    @staticmethod
    def _wrap_resolved(val: Any) -> SealedValue[Any]:
        if isinstance(val, SealedValue):
            return val
        return SealedValue(
            _value=val,
            provenance_sources=frozenset({"literal"}),
            sensitivity=Sensitivity.PUBLIC,
            integrity=Integrity.TRUSTED,
            allowed_sinks=frozenset({WILDCARD_SINK}),
        )
