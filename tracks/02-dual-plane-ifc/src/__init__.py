"""Track 02: CaMeL-style Dual-Plane IFC + Policy-Carrying Sealed Objects."""

from .baseline import BaselineTrace, SinglePlaneAgent
from .dual_plane import (
    CapabilityDAG,
    DeclassificationGate,
    DualPlaneRuntime,
    ExecutionTrace,
    PlanStep,
    PrivilegedPlanner,
    QuarantinedWorker,
    Ref,
    ToolSpec,
)
from .sealed import (
    WILDCARD_SINK,
    DeclassificationDecision,
    Integrity,
    PolicyViolation,
    SealedValue,
    Sensitivity,
    combine,
    compose_dict,
    compose_text,
    join_policies,
)

__all__ = [
    "BaselineTrace",
    "CapabilityDAG",
    "DeclassificationDecision",
    "DeclassificationGate",
    "DualPlaneRuntime",
    "ExecutionTrace",
    "Integrity",
    "PlanStep",
    "PolicyViolation",
    "PrivilegedPlanner",
    "QuarantinedWorker",
    "Ref",
    "SealedValue",
    "Sensitivity",
    "SinglePlaneAgent",
    "ToolSpec",
    "WILDCARD_SINK",
    "combine",
    "compose_dict",
    "compose_text",
    "join_policies",
]
