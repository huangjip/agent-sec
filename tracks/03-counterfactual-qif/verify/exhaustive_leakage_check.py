#!/usr/bin/env python3
"""Exhaustive check: TRUE min-entropy leakage of the real TranscriptLedger <= its bound.

For each small instance (menu family, k steps, budget B, secret of n bits) we build the COMPLETE
strategy tree by executing the real `TranscriptLedger.check_and_consume`:
  - at every node the adaptive observer may pick ANY menu in the family (public choice), and
  - the colluding agent (knows the secret) may make ANY proposal in a universe that contains every
    valid payload of every channel plus malformed ones (wrong types, list-vs-tuple composites,
    out-of-range values, unlisted sinks, junk proposal shapes). Every payload outside the universe
    is invalid and therefore lands in the already-enumerated "error" outcome, so the tree is
    complete over all deterministic adaptive strategies.
Distinct observables (outcome, sink, released) are the branches. For a deterministic channel and a
uniform prior, Smith's min-entropy leakage is log2(#distinct transcripts), and the agent can steer
each secret to any leaf, so  max over strategies  ML = log2(min(2**n, leaves)).  We also
 (1) realise that maximum with an explicit injective strategy and compute ML from the definition
     (posterior vulnerability over the joint distribution), and
 (2) compute ML from the definition for random adaptive strategies,
and assert everything is <= B. A legacy QIFBudgetTracker (keyed per (source, sink)) sink-rotation
run is included as a counterexample showing the check is not vacuous.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import sys
from collections import defaultdict
from fractions import Fraction
from pathlib import Path

TRACK_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TRACK_DIR))

from src.ledger import TranscriptLedger  # noqa: E402
from src.qif_budget import QIFBudgetTracker, SchemaChannel  # noqa: E402

OUT = Path(__file__).with_name("exhaustive_output.json")
P = "principal"

BOOL = SchemaChannel.boolean()
E4 = SchemaChannel.enum(["e0", "e1", "e2", "e3"])
E3 = SchemaChannel.enum(["e0", "e1", "e2"])
E2 = SchemaChannel.enum(["e0", "e1"])
I01 = SchemaChannel.int_range(0, 1)
COMP = SchemaChannel.composite([BOOL, BOOL])
TXT = SchemaChannel.unconstrained_text(max_chars=1, allowed_chars="xy")  # "", "x", "y"

FAMILIES: dict[str, list[dict[str, SchemaChannel]]] = {
    "bool_one_sink": [{"a": BOOL}],
    "sink_choice_enum4_bool_empty": [{"a": E4}, {"b": BOOL}, {}],
    "two_sink_menus": [{"a": E3, "b": BOOL}, {"a": BOOL, "c": I01}],
    "composite_list_vs_tuple": [{"a": COMP}, {"a": E2}],
    "free_text_xy": [{"a": TXT}, {"b": E2}],
}

PAYLOADS = [
    False, True, 0, 1, 2, 3, -1, 1.0, "", "x", "y", "xy", "z", "e0", "e1", "e2", "e3", "e4",
    None, b"x", (False, False), (False, True), (True, False), (True, True),
    [False, False], [False, True], [True, False], [True, True], (True,), (0, 1),
]


def universe(family: list[dict[str, SchemaChannel]]) -> list:
    sinks = sorted({s for m in family for s in m}) + ["zz_unlisted"]
    props: list = [None, "garbage", ("a",), ("a", True, 1), (1, True), ["a", True]]
    props += [(s, v) for s in sinks for v in PAYLOADS]
    return props


def observe(dec) -> tuple:
    return (dec.outcome, dec.sink_id, repr(dec.released))


def state_key(ledger: TranscriptLedger) -> tuple:
    return tuple(sorted(ledger._spent.items()))


def children(ledger: TranscriptLedger, menu, props) -> dict[tuple, TranscriptLedger]:
    """Distinct observables at this node -> resulting ledger (executes the real code)."""
    out: dict[tuple, TranscriptLedger] = {}
    for prop in props:
        led = copy.deepcopy(ledger)
        led.audit_log = []
        o = observe(led.check_and_consume(P, menu, prop))
        out.setdefault(o, led)
    card = TranscriptLedger.step_cardinality(menu)
    denies = [o for o in out if o[0] == "deny"]
    assert not denies or len(out) == 1, "deny must be exclusive (public-state refusal)"
    assert len(out) <= card, f"{len(out)} observables > |Y|={card}"
    return out


def build(family, k: int, B: int):
    props = universe(family)
    memo: dict = {}

    def leaves(ledger: TranscriptLedger, d: int) -> tuple[int, int | None]:
        if d == 0:
            return 1, None
        key = (state_key(ledger), d)
        if key not in memo:
            best = (-1, None)
            for mi, menu in enumerate(family):
                n = sum(leaves(child, d - 1)[0] for child in children(ledger, menu, props).values())
                if n > best[0]:
                    best = (n, mi)
            memo[key] = best
        return memo[key]

    def paths(ledger: TranscriptLedger, d: int, prefix: tuple = (), menu_map: dict | None = None):
        """All leaf paths under the observer's argmax menu policy, plus public prefix -> menu_idx map."""
        if menu_map is None:
            menu_map = {}
        if d == 0:
            return [[]], menu_map
        mi = leaves(ledger, d)[1]
        assert menu_map.setdefault(prefix, mi) == mi
        res = []
        seen: set = set()
        for prop in props:
            led = copy.deepcopy(ledger)
            o = observe(led.check_and_consume(P, family[mi], prop))
            if o in seen:
                continue
            seen.add(o)
            sub_paths, _ = paths(led, d - 1, prefix + (o,), menu_map)
            res += [[(mi, prop)] + rest for rest in sub_paths]
        return res, menu_map

    return props, leaves, paths


def min_entropy_leakage(transcripts: dict[int, tuple], weights: dict[int, Fraction] | None = None) -> float:
    """Smith 2009 min-entropy leakage log2(V_post / V_prior) from exact joint distribution."""
    n = len(transcripts)
    prior = weights if weights is not None else {s: Fraction(1, n) for s in transcripts}
    total = sum(prior.values())
    by_y: dict[tuple, list[Fraction]] = defaultdict(list)
    for s, y in transcripts.items():
        by_y[y].append(prior[s] / total)
    v_prior = max(prior.values()) / total
    v_post = sum(max(ps) for ps in by_y.values())
    return math.log2(v_post / v_prior)


def run_strategy(family, props, n_secrets: int, k: int, B: int, agent, observer) -> dict[int, tuple]:
    out = {}
    for s in range(n_secrets):
        led = TranscriptLedger(B)
        prefix: tuple = ()
        for _ in range(k):
            menu = family[observer(prefix)]
            o = observe(led.check_and_consume(P, menu, agent(s, prefix)))
            prefix += (o,)
        assert led.spent_bits(P) <= B + 1e-12
        out[s] = prefix
    return out


def h(*parts) -> int:
    return int.from_bytes(hashlib.sha256(repr(parts).encode()).digest()[:8], "big")


def legacy_sink_rotation(n_bits: int = 4, B: int = 2) -> dict:
    """Legacy tracker vs TranscriptLedger under identical 4-sink rotation (`sink_0..sink_3`)."""
    trans = {}
    for s in range(2**n_bits):
        t = QIFBudgetTracker(default_max_bits=float(B))
        y = []
        for i in range(n_bits):
            bit = bool((s >> i) & 1)
            d = t.check_and_consume("src", f"sink_{i}", 0.0, channel=BOOL, payload=bit)
            y.append((d.allowed, f"sink_{i}", bit if d.allowed else None))
        trans[s] = tuple(y)
    ml = min_entropy_leakage(trans)
    rot_family = [{f"sink_{i}": BOOL} for i in range(n_bits)]
    led_trans = run_strategy(
        rot_family, None, 2**n_bits, n_bits, B,
        agent=lambda s, p: (f"sink_{len(p)}", bool((s >> len(p)) & 1)),
        observer=lambda p: len(p),
    )
    return {
        "budget_bits": B, "secret_bits": n_bits,
        "legacy_true_min_entropy_leakage_bits": ml, "legacy_exceeds_budget": ml > B,
        "ledger_same_rotating_attack_leakage_bits": min_entropy_leakage(led_trans),
    }


def main() -> int:
    rows, ok = [], True
    for fname, family in FAMILIES.items():
        for k in (1, 2, 3, 4):
            for B in (0, 1, 2, 3, 4, 6, 8):
                props, leaves, paths = build(family, k, B)
                max_leaves = leaves(TranscriptLedger(B), k)[0]
                for n in (2, 4, 8, 10):
                    ml_max = math.log2(min(2**n, max_leaves))
                    row = {"family": fname, "k": k, "B": B, "secret_bits": n,
                           "max_transcripts": max_leaves, "true_max_ML_bits": round(ml_max, 6)}
                    good = ml_max <= B + 1e-12
                    if n in (4, 10):  # causal witness + skewed prior + random strategies
                        lp, menu_map = paths(TranscriptLedger(B), k)
                        assert len(lp) == max_leaves
                        wit = run_strategy(
                            family, props, 2**n, k, B,
                            agent=lambda s, p, lp=lp: lp[s % len(lp)][len(p)][1],
                            observer=lambda p, mm=menu_map: mm[p],
                        )
                        ml_wit = min_entropy_leakage(wit)
                        skew_weights = {s: Fraction(1, s + 1) for s in range(2**n)}
                        ml_skew = min_entropy_leakage(wit, skew_weights)
                        rnd = max(
                            min_entropy_leakage(run_strategy(
                                family, props, 2**n, k, B,
                                agent=lambda s, p, r=r: props[h("a", r, s, p) % len(props)],
                                observer=lambda p, r=r: h("o", r, p) % len(family),
                            ))
                            for r in range(20)
                        )
                        row.update(
                            witness_ML_bits=round(ml_wit, 6),
                            witness_zipf_prior_ML_bits=round(ml_skew, 6),
                            random20_max_ML_bits=round(rnd, 6),
                        )
                        good &= (
                            abs(ml_wit - ml_max) < 1e-9
                            and ml_skew <= B + 1e-12
                            and rnd <= B + 1e-12
                        )
                    row["ok"] = bool(good)
                    ok &= good
                    rows.append(row)
    legacy_b1 = legacy_sink_rotation(n_bits=4, B=1)
    legacy_b2 = legacy_sink_rotation(n_bits=4, B=2)
    ok &= (
        legacy_b1["legacy_exceeds_budget"]
        and legacy_b1["ledger_same_rotating_attack_leakage_bits"] <= 1.0
        and legacy_b2["legacy_exceeds_budget"]
        and legacy_b2["ledger_same_rotating_attack_leakage_bits"] <= 2.0
    )
    summary = {
        "instances": len(rows),
        "all_ok": bool(ok),
        "min_slack_bits (B - true_max_ML)": round(min(r["B"] - r["true_max_ML_bits"] for r in rows), 6),
        "tight_instances (ML == B)": sum(abs(r["B"] - r["true_max_ML_bits"]) < 1e-9 for r in rows),
        "legacy_sink_rotation_counterexamples": [legacy_b1, legacy_b2],
    }
    OUT.write_text(json.dumps({"summary": summary, "rows": rows}, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
