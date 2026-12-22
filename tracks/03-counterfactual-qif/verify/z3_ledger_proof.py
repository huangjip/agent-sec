#!/usr/bin/env python3
"""z3 proof of the TranscriptLedger guarantees (src/ledger.py, `check_and_consume`).

The ledger state per principal is an integer `s` = product of |Y_i| over admitted steps, the cap is
M = 2**max_bits, and a step with outcome alphabet size c >= 2 runs exactly:

    if s * c > M: deny (s unchanged)      else: s := s * c

P1  invariant: 1 <= s <= M is preserved for ALL integers s, c >= 1, M >= 1 (unbounded ints).
P2  transcript bound (induction over the strategy tree, any depth k, any adaptive attacker):
    let cap(s) = M div s. leaves(node) <= cap(s) holds at
      - a leaf:   1 <= cap(s)                        (needs P1: s <= M)
      - a deny:   one child, same s                  (deny depends only on public (s, c))
      - an admit: c children in state s*c, so c * cap(s*c) <= cap(s)
    hence #distinguishable transcripts <= cap(1) = M and min-entropy leakage <= log2 M = max_bits.
P0  non-vacuity: the legacy per-(source, sink) keying (independent counters per sink) violates the
    bound; z3 returns a counterexample.

The Python code is linked to this model by inspection (the guard is the two lines above) and
empirically by verify/exhaustive_leakage_check.py, which runs the real class.
"""

from __future__ import annotations

from pathlib import Path

import z3

OUT = Path(__file__).with_name("z3_proof_output.txt")


def prove(name: str, claim: z3.BoolRef, lines: list[str]) -> bool:
    s = z3.Solver()
    s.set("timeout", 60_000)
    s.add(z3.Not(claim))
    r = s.check()
    ok = r == z3.unsat
    lines.append(f"{name}: {'PROVED (negation unsat)' if ok else f'NOT PROVED ({r})'}")
    if r == z3.sat:
        lines.append(f"  counterexample: {s.model()}")
    return ok


def main() -> int:
    s, c, M = z3.Ints("s c M")
    lines = [f"z3 {z3.get_version_string()}"]
    new = z3.If(s * c > M, s, s * c)
    pre = z3.And(M >= 1, s >= 1, s <= M, c >= 1)

    ok = prove("P1 invariant 1<=s<=M preserved", z3.Implies(pre, z3.And(new >= 1, new <= M)), lines)
    ok &= prove("P2a leaf: s<=M -> cap(s)>=1", z3.Implies(pre, M / s >= 1), lines)
    # P2b deny branch: 1 child in state new == s, and refusal/next-state are independent of secret proposal.
    prop1, prop2 = z3.Ints("prop1 prop2")
    step_fn = lambda s_in, c_in, _prop: (s_in * c_in > M, z3.If(s_in * c_in > M, s_in, s_in * c_in))
    d1, s_next1 = step_fn(s, c, prop1)
    d2, s_next2 = step_fn(s, c, prop2)
    ok &= prove(
        "P2b deny: 1*cap(new) <= cap(s) and refusal/spend independent of secret proposal",
        z3.Implies(pre, z3.And(d1 == d2, s_next1 == s_next2, z3.Implies(s * c > M, 1 * (M / new) <= M / s))),
        lines,
    )
    # P2c with an explicit witness q = cap(s*c) to keep the nonlinear div query easy for z3.
    q = z3.Int("q")
    admit_step = z3.Implies(
        z3.And(pre, s * c <= M, q == M / (s * c)),
        c * q <= M / s,
    )
    ok &= prove("P2c admit: c*cap(s*c) <= cap(s)", admit_step, lines)
    ok &= prove("P2  root: cap(1) == M", z3.Implies(M >= 1, M / 1 == M), lines)

    # P0: legacy keying, two sinks with independent counters s1, s2 each <= M.
    s1, s2 = z3.Ints("s1 s2")
    legacy = z3.Implies(
        z3.And(M >= 1, s1 >= 1, s1 <= M, s2 >= 1, s2 <= M), s1 * s2 <= M
    )
    legacy_ok = prove("P0 legacy per-sink keying satisfies the bound (expected NOT PROVED)", legacy, lines)
    ok &= not legacy_ok

    lines.append("RESULT: " + ("ALL PROOFS PASSED" if ok else "FAILED"))
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
