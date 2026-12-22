"""Global per-principal transcript ledger (max-leakage bound over the whole observable transcript).

Threat model: a deterministic runtime; the agent may know every secret in the principal's session
and may collude with an adaptive observer who sees *every* step outcome, on every sink.

Each call to `check_and_consume` is one observable step. Its outcome alphabet is

    Y_i = {silence, error}  U  { (sink, v) : sink in menu_i, v valid for menu_i[sink] }

so silence, errors/schema violations, sink choice and (because steps form a sequence) ordering are
all counted. The ledger debits log2|Y_i| BEFORE looking at the proposal and refuses (outcome
"deny") when the debit would exceed the budget. The refusal depends only on (spent, |Y_i|), i.e.
on public state, so it is a single outcome per public prefix and adds no branching.

Accounting is exact integer arithmetic: `spent` is the product of |Y_i| over admitted steps and the
cap is 2**max_bits. By induction over the strategy tree the number of distinguishable transcripts
is <= 2**max_bits, hence Smith (2009) min-entropy leakage of ANY adaptive strategy <= max_bits.
See verify/z3_ledger_proof.py and verify/exhaustive_leakage_check.py.

Caller contract (not enforceable here): `menu` must be derived from public state only (policy /
the observer's request), never from secret-tainted agent output; the runtime must call once per
time slot even when the agent is silent (sub-slot wall-clock timing is out of scope); principal
ids must be authenticated (sybil principals each get their own budget).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Mapping

from .qif_budget import UNICODE_SCALAR_COUNT, SchemaChannel


def payload_count(ch: SchemaChannel) -> int:
    """Exact number of payloads `ch.validate` accepts (distinct observable values)."""
    if type(ch) is not SchemaChannel or type(ch.kind) is not str:
        raise ValueError("channel must be an exact SchemaChannel with str kind")
    if ch.kind == "boolean":
        return 2
    if (
        ch.kind == "enum"
        and type(ch.allowed_values) is frozenset
        and len(ch.allowed_values) >= 1
        and all(type(v) is str for v in ch.allowed_values)
    ):
        return len(ch.allowed_values)
    if ch.kind == "int_range" and type(ch.int_bounds) is tuple and len(ch.int_bounds) == 2:
        lo, hi = ch.int_bounds
        if type(lo) is int and type(hi) is int and hi >= lo:
            return hi - lo + 1
    if ch.kind == "bucketed" and type(ch.num_buckets) is int and ch.num_buckets >= 1:
        return ch.num_buckets
    if ch.kind == "composite" and type(ch.sub_channels) is tuple:
        n = 1
        for sub in ch.sub_channels:
            n *= payload_count(sub)
        return n
    if ch.kind == "free_text" and type(ch.max_chars) is int and ch.max_chars >= 0:
        a: int | None = None
        if ch.allowed_chars is not None:
            if (
                type(ch.allowed_chars) is frozenset
                and len(ch.allowed_chars) >= 2
                and all(
                    type(c) is str and len(c) == 1 and not (0xD800 <= ord(c) <= 0xDFFF)
                    for c in ch.allowed_chars
                )
            ):
                a = len(ch.allowed_chars)
        elif type(ch.alphabet_size) is int and 2 <= ch.alphabet_size <= UNICODE_SCALAR_COUNT:
            a = ch.alphabet_size
        if a is not None:
            return (a ** (ch.max_chars + 1) - 1) // (a - 1)  # all strings of length 0..max_chars
    raise ValueError(f"cannot count payloads of channel {ch.name!r} ({ch.kind})")


def _canonical(ch: SchemaChannel, payload: Any) -> Any:
    # list vs tuple would otherwise be a free extra bit per composite emission.
    if ch.kind == "composite":
        return tuple(_canonical(sub, v) for sub, v in zip(ch.sub_channels or (), payload))
    return payload


@dataclass(frozen=True)
class LedgerDecision:
    principal: str
    outcome: str  # "emit" | "silence" | "error" | "deny"
    sink_id: str | None
    released: Any  # canonical payload for "emit", else None
    charged_bits: float
    spent_bits: float
    max_bits: int


class TranscriptLedger:
    """Max-leakage ledger keyed by principal only (global across sinks, sources and channels)."""

    def __init__(self, max_bits: int = 16) -> None:
        if type(max_bits) is not int or max_bits < 0:
            raise ValueError("max_bits must be an int >= 0")
        self.max_bits = max_bits
        self._max_count = 1 << max_bits
        self._spent: dict[str, int] = {}  # product of |Y_i| over admitted steps
        self.audit_log: list[LedgerDecision] = []

    @staticmethod
    def step_cardinality(menu: Mapping[str, SchemaChannel]) -> int:
        """|Y_i|: silence + error + every valid payload on every offered sink."""
        if not all(type(k) is str for k in menu):
            raise ValueError("menu sink ids must be str")
        return 2 + sum(payload_count(ch) for ch in menu.values())

    def spent_bits(self, principal: str) -> float:
        if type(principal) is not str:
            raise ValueError("principal must be a str")
        return math.log2(self._spent.get(principal, 1))

    def check_and_consume(
        self,
        principal: str,
        menu: Mapping[str, SchemaChannel],
        proposal: tuple[str, Any] | None,
    ) -> LedgerDecision:
        """One observable step. `proposal` is None (silence) or (sink_id, payload)."""
        if type(principal) is not str:
            raise ValueError("principal must be a str")
        snap = dict(menu)  # snapshot once so a custom Mapping cannot mutate between count and lookup
        card = self.step_cardinality(snap)
        spent = self._spent.get(principal, 1)
        # Admission uses only public state (spent, card); the proposal is not inspected yet.
        if spent * card > self._max_count:
            outcome, sink, released, charged = "deny", None, None, 0.0
        else:
            spent *= card
            self._spent[principal] = spent
            charged = math.log2(card)
            outcome, sink, released = "error", None, None
            if proposal is None:
                outcome = "silence"
            elif (
                type(proposal) is tuple
                and len(proposal) == 2
                and type(proposal[0]) is str
                and proposal[0] in snap
                and snap[proposal[0]].validate(proposal[1])
            ):
                sink = proposal[0]
                outcome, released = "emit", _canonical(snap[sink], proposal[1])
        decision = LedgerDecision(
            principal=principal,
            outcome=outcome,
            sink_id=sink,
            released=released,
            charged_bits=charged,
            spent_bits=math.log2(spent),
            max_bits=self.max_bits,
        )
        self.audit_log.append(decision)
        return decision
