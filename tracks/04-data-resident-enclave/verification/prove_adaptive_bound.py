#!/usr/bin/env python3
"""Z3 SMT formal verification of Track 04 Enclave quantitative invariants.

Proves four machine-checked theorems via Z3 in < 2s:
  1. Universal Inductive Step of Adaptive Transcript Bound (all depths d >= 0, arities 1..32)
  2. Concrete Depth-2 Full Symbolic Adaptive Game Tree (7 adaptive decision nodes)
  3. Multi-Principal Sybil Global Cap Conservation (4 principals, 8 adaptive steps)
  4. Floor-Aligned Bucket Outcome Bijection over Unbounded Z (steps 1..64) + legacy counterexample
"""

from __future__ import annotations

import json
import z3


def one_hot(bs: list[z3.BoolRef]) -> z3.BoolRef:
    clauses = []
    for i in range(len(bs)):
        clauses.append(z3.And(*[bs[j] if j == i else z3.Not(bs[j]) for j in range(len(bs))]))
    return z3.Or(*clauses)


def prove_universal_inductive_step() -> dict:
    MAX_K = 32
    for kv in range(1, MAX_K + 1):
        s = z3.Solver()
        cap_rem = z3.Real("cap_rem")
        act = z3.Bool("act")
        s.add(cap_rem >= 1)
        s.add(z3.Implies(act, z3.RealVal(kv) <= cap_rem))
        leaves = [z3.Real(f"l_{i}") for i in range(kv)]
        for lv in leaves:
            s.add(lv >= 1)
            s.add(z3.Implies(act, lv * kv <= cap_rem))
        total = z3.If(act, z3.Sum(leaves), z3.RealVal(1))
        s.add(total > cap_rem)
        assert s.check() == z3.unsat, f"Inductive step failed at arity k={kv}!"
    return {"theorem": "universal_inductive_adaptive_bound", "max_arity_checked": MAX_K, "status": "UNSAT_PROVEN"}


def prove_depth2_symbolic_adaptive_tree() -> dict:
    """Full depth-2 symbolic adaptive decision tree across arities 2..6 (1 + 6 = 7 adaptive nodes)."""
    ARITIES = (2, 3, 4, 5, 6)
    s = z3.Solver()
    two_pow_b = z3.Real("TwoPowB")
    s.add(two_pow_b >= 1, two_pow_b <= 64)

    def choose_arity(tag: str):
        act = z3.Bool(f"act_{tag}")
        bs = [z3.Bool(f"k{kv}_{tag}") for kv in ARITIES]
        s.add(one_hot(bs))
        oh = dict(zip(ARITIES, bs))
        k_real = z3.RealVal(ARITIES[-1])
        for kv in reversed(ARITIES[:-1]):
            k_real = z3.If(oh[kv], z3.RealVal(kv), k_real)
        return act, oh, k_real

    act_r, oh_r, kr = choose_arity("r")
    s.add(z3.Implies(act_r, kr <= two_pow_b))

    child_leaves = []
    for i in range(max(ARITIES)):
        in_r = z3.Or(*[oh_r[kv] for kv in ARITIES if i < kv])
        act_1, _, k1 = choose_arity(f"c_{i}")
        p1 = z3.RealVal(0)
        for kv in ARITIES:
            p1 = z3.If(oh_r[kv], kv * k1, p1)
        s.add(z3.Implies(act_1, z3.And(act_r, in_r, p1 <= two_pow_b)))
        val_1 = z3.If(act_1, k1, z3.RealVal(1))
        child_leaves.append(z3.If(in_r, val_1, z3.RealVal(0)))

    total_leaves = z3.If(act_r, z3.Sum(child_leaves), z3.RealVal(1))
    s.add(total_leaves > two_pow_b)
    assert s.check() == z3.unsat, "Depth-2 adaptive tree bound failed!"
    return {"theorem": "depth2_full_adaptive_tree_bound", "arities": "2..6", "decision_nodes": 7, "status": "UNSAT_PROVEN"}


def prove_sybil_global_cap_bound() -> dict:
    # First machine-check the 1-step one-hot conservation cut:
    # one_hot(sels) /\ (next_spent[i] == If(ok /\ sels[i], spent[i] + c, spent[i])) /\ (next_glob == If(ok, glob + c, glob))
    #   ==> Sum(next_spent) - Sum(spent) == next_glob - glob
    sl = z3.Solver()
    sels_l = list(z3.Bools("sl0 sl1 sl2 sl3"))
    ok_l = z3.Bool("ok_l")
    c_l = z3.Real("c_l")
    sp_l = [z3.Real(f"sp_l_{i}") for i in range(4)]
    nsp_l = [z3.Real(f"nsp_l_{i}") for i in range(4)]
    gl_l, ngl_l = z3.Reals("gl_l ngl_l")
    sl.add(one_hot(sels_l))
    for i, sel in enumerate(sels_l):
        sl.add(nsp_l[i] == z3.If(z3.And(ok_l, sel), sp_l[i] + c_l, sp_l[i]))
    sl.add(ngl_l == z3.If(ok_l, gl_l + c_l, gl_l))
    sl.add(z3.Sum(nsp_l) - z3.Sum(sp_l) != ngl_l - gl_l)
    assert sl.check() == z3.unsat, "1-step Sybil conservation cut failed!"

    s = z3.Solver()
    b_per = z3.Real("B_per")
    b_glob = z3.Real("B_glob")
    s.add(b_per > 0, b_glob > 0)

    spent = [z3.RealVal(0) for _ in range(4)]
    glob = z3.RealVal(0)
    for t in range(8):
        sels = list(z3.Bools(f"s0_{t} s1_{t} s2_{t} s3_{t}"))
        s.add(one_hot(sels))
        c = z3.Real(f"c_{t}")
        p_spent = z3.Real(f"p_spent_{t}")
        ok = z3.Bool(f"ok_{t}")
        s.add(c >= 0)
        for idx, sel in enumerate(sels):
            s.add(z3.Implies(sel, p_spent == spent[idx]))
        s.add(ok == z3.And(p_spent + c <= b_per, glob + c <= b_glob))
        next_spent = [z3.Real(f"sp_{idx}_{t+1}") for idx in range(4)]
        for idx, sel in enumerate(sels):
            s.add(next_spent[idx] == z3.If(z3.And(ok, sel), spent[idx] + c, spent[idx]))
        next_glob = z3.Real(f"glob_{t+1}")
        s.add(next_glob == z3.If(ok, glob + c, glob))
        s.add(z3.Sum(next_spent) - z3.Sum(spent) == next_glob - glob)
        spent = next_spent
        glob = next_glob

    for bad in (z3.Sum(spent) != glob, z3.Sum(spent) > b_glob, *[sp > b_per for sp in spent]):
        s.push()
        s.add(bad)
        assert s.check() == z3.unsat, "Sybil global cap bound failed!"
        s.pop()
    return {"theorem": "sybil_multi_principal_global_cap", "principals": 4, "steps": 8, "status": "UNSAT_PROVEN"}


def prove_bucket_label_count() -> dict:
    for step_val in range(1, 65):
        q0, r0, q1, r1, qx, rx = z3.Ints("q0 r0 q1 r1 qx rx")
        d0 = q0 * step_val + r0
        d1_minus_1 = q1 * step_val + r1
        x = qx * step_val + rx
        s1 = z3.Solver()
        s1.add(0 <= r0, r0 < step_val, 0 <= r1, r1 < step_val, 0 <= rx, rx < step_val)
        s1.add(d0 <= d1_minus_1, d0 <= x, x <= d1_minus_1)
        s1.add(z3.Or(qx < q0, qx > q1))
        assert s1.check() == z3.unsat, f"Out-of-bounds bucket index at step={step_val}!"

        k, qw, rw = z3.Ints("k qw rw")
        w = z3.If(d0 > k * step_val, d0, k * step_val)
        s2 = z3.Solver()
        s2.add(0 <= r0, r0 < step_val, 0 <= r1, r1 < step_val, 0 <= rw, rw < step_val)
        s2.add(d0 <= d1_minus_1, q0 <= k, k <= q1)
        s2.add(w == qw * step_val + rw)
        s2.add(z3.Or(w < d0, w > d1_minus_1, qw != k))
        assert s2.check() == z3.unsat, f"Unreachable bucket index at step={step_val}!"

    q0, r0, q1, r1, qc, rc = z3.Ints("q0 r0 q1 r1 qc rc")
    d0 = q0 * 10 + r0
    d1 = q1 * 10 + r1 + 1
    s3 = z3.Solver()
    s3.add(0 <= r0, r0 < 10, 0 <= r1, r1 < 10, 0 <= rc, rc < 10)
    s3.add(d0 >= -30, d1 <= 30, d0 < d1)
    s3.add(d1 - d0 + 9 == qc * 10 + rc)
    exact_count = q1 - q0 + 1
    s3.add(qc < exact_count)
    assert s3.check() == z3.sat
    m = s3.model()
    cx = {
        "d0": m.eval(d0).as_long(),
        "d1": m.eval(d1).as_long(),
        "step": 10,
        "exact_count": m.eval(exact_count).as_long(),
        "legacy_ceil": m.eval(qc).as_long(),
    }
    return {
        "theorem": "floor_bucket_exact_bijection_unbounded_Z",
        "steps_proven": "1..64",
        "status": "UNSAT_PROVEN",
        "legacy_undercount_counterexample": cx,
    }


def main() -> None:
    report = {
        "z3_version": z3.get_version_string(),
        "proofs": [
            prove_universal_inductive_step(),
            prove_depth2_symbolic_adaptive_tree(),
            prove_sybil_global_cap_bound(),
            prove_bucket_label_count(),
        ],
    }
    print(json.dumps(report))


if __name__ == "__main__":
    main()
