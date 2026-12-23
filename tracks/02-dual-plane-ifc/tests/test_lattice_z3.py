"""Machine-checked lattice laws for the IFC label (z3) + refinement of the Python join.

One label model is written once over an `ops` namespace and interpreted twice:
symbolically (z3, unbounded 32-source / 32-sink universe) to *prove* the laws, and
concretely (Python) to check that `sealed.join_policies` equals the model on every pair
of a closed small universe. Code == model on a closed universe + model laws  =>  the
code's join satisfies the laws on that universe (pairs of joins stay in the universe).
"""

from __future__ import annotations

import itertools
import sys
from pathlib import Path
from types import SimpleNamespace

import z3

TRACK_DIR = Path(__file__).resolve().parent.parent
if str(TRACK_DIR) not in sys.path:
    sys.path.insert(0, str(TRACK_DIR))

from src.sealed import (  # noqa: E402
    WILDCARD_SINK,
    Integrity,
    SealedValue,
    Sensitivity,
    join_policies,
)

W = 32  # bit-width of provenance / sink sets in the symbolic proofs
Z3 = SimpleNamespace(If=z3.If, And=z3.And, Or=z3.Or, Not=z3.Not, Implies=z3.Implies)
PY = SimpleNamespace(
    If=lambda c, a, b: a if c else b,
    And=lambda *xs: all(xs),
    Or=lambda *xs: any(xs),
    Not=lambda x: not x,
    Implies=lambda a, b: (not a) or b,
)

# Label = (prov bitset, sensitivity 0..3, integrity 0..2, sinks_top, sinks bitset).
# Join = "more restrictive": union provenance, max sensitivity, min integrity, sink meet.


def join(o, a, b):
    pa, sa, ia, ta, ka = a
    pb, sb, ib, tb, kb = b
    return (
        pa | pb,
        o.If(sa >= sb, sa, sb),
        o.If(ia <= ib, ia, ib),
        o.And(ta, tb),
        o.If(ta, kb, o.If(tb, ka, ka & kb)),
    )


def meet(o, a, b):
    pa, sa, ia, ta, ka = a
    pb, sb, ib, tb, kb = b
    return (pa & pb, o.If(sa <= sb, sa, sb), o.If(ia >= ib, ia, ib), o.Or(ta, tb), ka | kb)


def eq(o, a, b):
    # Sink bitset is irrelevant once the set is top ('*').
    return o.And(a[0] == b[0], a[1] == b[1], a[2] == b[2], a[3] == b[3],
                 o.Or(a[3], a[4] == b[4]))


def leq(o, a, b):
    """a ⊑ b: b is at least as restrictive as a."""
    return o.And(a[0] & ~b[0] == 0, a[1] <= b[1], a[2] >= b[2],
                 o.Or(a[3], o.And(o.Not(b[3]), b[4] & ~a[4] == 0)))


def may_flow(o, a, sink_bit, req_int, max_sens):
    pa, sa, ia, ta, ka = a
    return o.And(o.Or(ta, (ka & sink_bit) != 0), ia >= req_int, sa <= max_sens)


def _sym(name):
    lab = (z3.BitVec(f"{name}_p", W), z3.Int(f"{name}_s"), z3.Int(f"{name}_i"),
           z3.Bool(f"{name}_t"), z3.BitVec(f"{name}_k", W))
    return lab, z3.And(lab[1] >= 0, lab[1] <= 3, lab[2] >= 0, lab[2] <= 2)


def _prove(claim, *wf) -> None:
    s = z3.Solver()
    s.add(*wf, z3.Not(claim))
    assert s.check() == z3.unsat, f"counterexample: {s.model()}"


def test_z3_join_meet_lattice_laws() -> None:
    (a, wa), (b, wb), (c, wc) = _sym("a"), _sym("b"), _sym("c")
    o = Z3
    for op in (join, meet):
        _prove(eq(o, op(o, a, b), op(o, b, a)), wa, wb)                          # commutative
        _prove(eq(o, op(o, op(o, a, b), c), op(o, a, op(o, b, c))), wa, wb, wc)  # associative
        _prove(eq(o, op(o, a, a), a), wa)                                        # idempotent
    _prove(eq(o, join(o, a, meet(o, a, b)), a), wa, wb)                          # absorption
    _prove(eq(o, meet(o, a, join(o, a, b)), a), wa, wb)
    # join is the least upper bound of ⊑, meet the greatest lower bound.
    j, m = join(o, a, b), meet(o, a, b)
    _prove(z3.And(leq(o, a, j), leq(o, b, j)), wa, wb)
    _prove(z3.Implies(z3.And(leq(o, a, c), leq(o, b, c)), leq(o, j, c)), wa, wb, wc)
    _prove(z3.And(leq(o, m, a), leq(o, m, b)), wa, wb)
    _prove(z3.Implies(z3.And(leq(o, c, a), leq(o, c, b)), leq(o, c, m)), wa, wb, wc)


def test_z3_sink_intersection_and_flow_monotonicity() -> None:
    (a, wa), (b, wb) = _sym("a"), _sym("b")
    k = z3.BitVec("k", W)
    req, mx = z3.Int("req"), z3.Int("mx")
    one_sink = z3.And(k != 0, k & (k - 1) == 0)
    o = Z3
    # sink ∈ sinks(a ⊔ b)  ⇔  sink ∈ sinks(a) ∧ sink ∈ sinks(b)   (with '*' as top)
    mem = lambda lab: z3.Or(lab[3], (lab[4] & k) != 0)  # noqa: E731
    _prove(mem(join(o, a, b)) == z3.And(mem(a), mem(b)), wa, wb, one_sink)
    # A flow allowed for a ⊔ b is allowed for both a and b (joining never widens a flow),
    # and any flow allowed for b is allowed for every a ⊑ b.
    _prove(z3.Implies(may_flow(o, join(o, a, b), k, req, mx),
                      z3.And(may_flow(o, a, k, req, mx), may_flow(o, b, k, req, mx))),
           wa, wb, one_sink)
    _prove(z3.Implies(z3.And(leq(o, a, b), may_flow(o, b, k, req, mx)),
                      may_flow(o, a, k, req, mx)), wa, wb, one_sink)


# ---------------------------------------------------------------------------
# Refinement: Python join_policies / can_flow_to == model, exhaustively.
# ---------------------------------------------------------------------------
SOURCES = ("s0", "s1")
SINKS = ("x", "y")


def _bits(names, universe):
    return sum(1 << universe.index(n) for n in names if n in universe)


def _universe():
    provs = [frozenset(c) for r in range(3) for c in itertools.combinations(SOURCES, r)]
    sinksets = [frozenset(c) for r in range(4)
                for c in itertools.combinations(SINKS + (WILDCARD_SINK,), r)]
    for p, s, i, k in itertools.product(provs, Sensitivity, Integrity, sinksets):
        yield SealedValue(_value=0, provenance_sources=p, sensitivity=s, integrity=i,
                          allowed_sinks=k)


def _model_of(p, s, i, k):
    return (_bits(p, SOURCES), int(s), int(i), WILDCARD_SINK in k, _bits(k, SINKS))


def test_python_join_refines_model_exhaustively() -> None:
    labels = list(_universe())
    assert len(labels) == 4 * 4 * 3 * 8  # 384 labels -> 147,456 ordered pairs
    models = [_model_of(v.provenance_sources, v.sensitivity, v.integrity, v.allowed_sinks)
              for v in labels]
    for va, ma in zip(labels, models):
        for vb, mb in zip(labels, models):
            got = _model_of(*join_policies([va, vb]))
            assert PY.And(*(x == y for x, y in zip(got[:4], join(PY, ma, mb)[:4]))) and (
                got[3] or got[4] == join(PY, ma, mb)[4]), (va, vb)
            # Code canonicalizes '*' sets, so representations commute too (not just labels).
            assert join_policies([va, vb]) == join_policies([vb, va])


def test_python_can_flow_to_refines_model_exhaustively() -> None:
    for v in _universe():
        m = _model_of(v.provenance_sources, v.sensitivity, v.integrity, v.allowed_sinks)
        for sink, req, mx in itertools.product(SINKS, Integrity, Sensitivity):
            ok, _ = v.can_flow_to(sink, required_integrity=req, max_sensitivity=mx)
            assert ok == may_flow(PY, m, 1 << SINKS.index(sink), int(req), int(mx))


def test_z3_multihop_taint_non_laundering_even_with_single_hop_route() -> None:
    """Prove s1 -> s2 -> s3 never launders taint, even if s2's own spec is PUBLIC/TRUSTED/*
    and even if an explicit single-hop approved_route authorizes s1 -> s2 (clears_taint=False).
    """
    (out1, w1), (spec2, w2) = _sym("out1"), _sym("spec2")
    sink3 = z3.BitVec("sink3", W)
    req3, max3 = z3.Int("req3"), z3.Int("max3")
    one_sink3 = z3.And(sink3 != 0, sink3 & (sink3 - 1) == 0)
    o = Z3

    # DualPlaneRuntime output rule when s1 flows into s2 with clears_taint=False:
    out2 = join(o, spec2, out1)

    # 1. Taint monotonicity across step execution: out1 ⊑ out2 and spec2 ⊑ out2.
    _prove(z3.And(leq(o, out1, out2), leq(o, spec2, out2)), w1, w2)

    # 2. If out1 is forbidden from flowing directly to sink3, routing through ANY intermediate
    #    tool s2 (even with PUBLIC, TRUSTED, sinks=*) cannot enable flow to sink3.
    _prove(
        z3.Implies(
            z3.Not(may_flow(o, out1, sink3, req3, max3)),
            z3.Not(may_flow(o, out2, sink3, req3, max3)),
        ),
        w1,
        w2,
        one_sink3,
    )

    # 3. Provenance conservation: every provenance bit in out1 remains in out2, so a route
    #    allowlist requiring all provenance bits to be approved for sink3 cannot be bypassed
    #    unless out1's own provenance bits are all approved for sink3.
    approved_for_sink3 = z3.BitVec("approved_for_sink3", W)
    all_prov_approved = lambda lab: (lab[0] & ~approved_for_sink3) == 0  # noqa: E731
    _prove(
        z3.Implies(
            z3.And(out1[0] != 0, all_prov_approved(out2)),
            all_prov_approved(out1),
        ),
        w1,
        w2,
    )


def test_z3_and_exhaustive_declassification_transcript_bound() -> None:
    """Prove and exhaustively verify #distinguishable_transcripts <= 2^B (zero epsilon slack)."""
    import math
    from src.dual_plane import CapabilityDAG, DeclassificationGate, DualPlaneRuntime, PlanStep, Ref, ToolSpec

    # 1. Symbolic multiplicative invariant in z3:
    #    DeclassificationGate tracks exact integer multiplicity `prod` (initially 1) and admits
    #    a consultation over |Y| outcomes (branching factor m = |Y| + 1 >= 2) only when
    #    `prod * m <= two_pow_B`; otherwise it deterministically refuses (branching factor 1).
    prod_prev = z3.Int("prod_prev")
    m_sym = z3.Int("m")
    two_pow_b = z3.Real("two_pow_b")
    admitted = z3.ToReal(prod_prev * m_sym) <= two_pow_b
    prod_next = z3.If(admitted, prod_prev * m_sym, prod_prev * 1)
    _prove(
        z3.Implies(
            z3.And(prod_prev >= 1, m_sym >= 2, two_pow_b >= 1, z3.ToReal(prod_prev) <= two_pow_b),
            z3.ToReal(prod_next) <= two_pow_b,
        )
    )

    def _run_one_step(gate: DeclassificationGate, secret_val: object, src_name: str, sink_name: str):
        schemas = {
            src_name: ToolSpec(
                src_name,
                "read",
                lambda _a, v=secret_val: {"v": v},
                output_sensitivity=Sensitivity.INTERNAL,
                output_integrity=Integrity.UNTRUSTED,
                output_allowed_sinks=frozenset({"user_response"}),
            ),
            sink_name: ToolSpec(
                sink_name,
                "write",
                lambda a: a["x"],
                required_integrity=Integrity.TRUSTED,
                max_sensitivity=Sensitivity.PUBLIC,
            ),
        }
        dag = CapabilityDAG.compile(
            [
                PlanStep("r", src_name, worker_schema=("v",)),
                PlanStep("w", sink_name, args={"x": Ref("r", "v")}),
            ],
            schemas,
        )
        tr = DualPlaneRuntime(schemas, gate=gate).execute(dag)
        delivered = tr.sink_deliveries.get(sink_name, {}).get("x", "<DENIED>")
        return (tr.succeeded, delivered)

    # 2. Exhaustive T=4 game-tree enumeration WITH ZERO float slack, including the exact
    #    IEEE-754 downward-rounding counterexample boundary `2 * math.log2(3)`.
    budgets = (0.0, 1.0, 1.6, 2.0 * math.log2(3), 3.2, 4.0)
    for allowed_outcomes in (frozenset({True}), frozenset({"ok", "no"}), frozenset({0, 1, 2})):
        domain = tuple(allowed_outcomes) + ("OUT_OF_SCHEMA_SECRET_A", "OUT_OF_SCHEMA_SECRET_B")
        for max_bits in budgets:
            observed_transcripts: set[tuple[tuple[bool, object], ...]] = set()
            for secret_seq in itertools.product(domain, repeat=4):
                gate = DeclassificationGate(
                    allowed_low_entropy_values=allowed_outcomes,
                    max_bits=max_bits,
                )
                transcript = tuple(
                    _run_one_step(gate, secret_val, f"src_{step_idx}", f"sink_{step_idx}")
                    for step_idx, secret_val in enumerate(secret_seq)
                )
                assert gate.bits_spent <= max_bits
                assert gate.transcript_multiplicity <= 2.0 ** max_bits
                observed_transcripts.add(transcript)

            assert len(observed_transcripts) <= 2.0 ** max_bits
            assert math.log2(len(observed_transcripts)) <= max_bits

    # 3. Exhaustive ADAPTIVE 2-step strategy enumeration: query 2's chosen secret slot AND
    #    (source, sink) route depend dynamically on query 1's observed transcript outcome!
    adaptive_outcomes = frozenset({0, 1})  # m = 3 -> exact 2*log2(3) float64 boundary test
    secret_vals = (0, 1, "OUT_OF_SCHEMA")
    actions_step2 = (
        (0, "src_a", "sink_a"),
        (1, "src_b", "sink_b"),
        (2, "src_c", "sink_c"),
    )
    possible_obs1 = ((True, 0), (True, 1), (False, "<DENIED>"))
    for max_bits in (0.0, math.log2(3), 2.0 * math.log2(3), 3.17, 4.0):
        # Enumerate all 3^3 = 27 adaptive policies mapping obs1 -> step-2 action.
        for policy_tuple in itertools.product(actions_step2, repeat=len(possible_obs1)):
            policy = dict(zip(possible_obs1, policy_tuple))
            adaptive_transcripts: set[tuple[tuple[bool, object], tuple[bool, object]]] = set()
            for s_vec in itertools.product(secret_vals, repeat=3):
                gate = DeclassificationGate(
                    allowed_low_entropy_values=adaptive_outcomes,
                    max_bits=max_bits,
                )
                obs1 = _run_one_step(gate, s_vec[0], "src_0", "sink_0")
                idx2, src2, sink2 = policy[obs1]
                obs2 = _run_one_step(gate, s_vec[idx2], src2, sink2)
                assert gate.bits_spent <= max_bits
                assert gate.transcript_multiplicity <= 2.0 ** max_bits
                adaptive_transcripts.add((obs1, obs2))
            assert len(adaptive_transcripts) <= 2.0 ** max_bits
            assert math.log2(len(adaptive_transcripts)) <= max_bits


