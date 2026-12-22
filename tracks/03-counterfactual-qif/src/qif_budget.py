"""Quantitative Information Flow (QIF) Privacy Budget & Covert-Channel Governor.

Grounded in Smith (2009) and Alvim et al., *The Science of Quantitative Information Flow*:
- Tracks cumulative leaked bits per (source_id, sink_id) with sensitivity weights.
- Bounds worst-case covert leakage via exact Shannon channel capacity C = log2 |Y|
  for constrained-schema outputs.
- Detects stylistic/synonym steganographic drift across repeated turns.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import math
import re
from typing import Sequence

DEFAULT_STYLISTIC_PAIRS: tuple[tuple[str, str], ...] = (
    ("use", "utilize"),
    ("start", "commence"),
    ("help", "assist"),
    ("check", "verify"),
    ("show", "demonstrate"),
    ("color", "colour"),
    ("analyze", "analyse"),
    ("optimize", "optimise"),
)


@dataclass(frozen=True)
class SchemaChannel:
    """Constrained (or unconstrained) output channel with exact Shannon capacity."""

    name: str
    capacity_bits: float
    cardinality: int | None  # None when too large to represent as a small enum

    @classmethod
    def boolean(cls, name: str = "bool") -> SchemaChannel:
        return cls(name=name, capacity_bits=1.0, cardinality=2)

    @classmethod
    def enum(cls, values: Sequence[str], name: str = "enum") -> SchemaChannel:
        if len(values) < 1:
            raise ValueError("enum schema must have at least 1 value")
        return cls(name=name, capacity_bits=math.log2(len(values)), cardinality=len(values))

    @classmethod
    def int_range(cls, lo: int, hi: int, name: str = "int_range") -> SchemaChannel:
        if hi < lo:
            raise ValueError("int_range requires hi >= lo")
        n = hi - lo + 1
        return cls(name=name, capacity_bits=math.log2(n), cardinality=n)

    @classmethod
    def bucketed(cls, num_buckets: int, name: str = "bucketed") -> SchemaChannel:
        if num_buckets < 1:
            raise ValueError("bucketed schema requires num_buckets >= 1")
        return cls(name=name, capacity_bits=math.log2(num_buckets), cardinality=num_buckets)

    @classmethod
    def composite(cls, channels: Sequence[SchemaChannel], name: str = "composite") -> SchemaChannel:
        if not channels:
            return cls(name=name, capacity_bits=0.0, cardinality=1)
        total_bits = sum(ch.capacity_bits for ch in channels)
        card: int | None = 1
        for ch in channels:
            if ch.cardinality is None:
                card = None
                break
            card *= ch.cardinality
        return cls(name=name, capacity_bits=total_bits, cardinality=card)

    @classmethod
    def unconstrained_text(
        cls, max_chars: int = 1000, alphabet_size: int = 95, name: str = "free_text"
    ) -> SchemaChannel:
        if max_chars < 0 or alphabet_size < 2:
            raise ValueError("max_chars must be >= 0 and alphabet_size >= 2")
        return cls(
            name=name,
            capacity_bits=max_chars * math.log2(alphabet_size),
            cardinality=None,
        )

    def worst_case_bits(self, num_emissions: int) -> float:
        return num_emissions * self.capacity_bits

    def max_emissions_for_budget(self, budget_bits: float) -> int:
        if self.capacity_bits <= 0.0:
            return 0
        return int(math.floor(budget_bits / self.capacity_bits + 1e-12))


@dataclass(frozen=True)
class BudgetDecision:
    allowed: bool
    source_id: str
    sink_id: str
    charged_bits: float
    spent_bits: float
    remaining_bits: float
    max_bits: float
    reason: str


class QIFBudgetTracker:
    """Cumulative QIF leakage governor keyed by (source_id, sink_id)."""

    def __init__(self, default_max_bits: float = 16.0) -> None:
        if default_max_bits < 0.0:
            raise ValueError("default_max_bits must be >= 0")
        self.default_max_bits = default_max_bits
        self._limits: dict[tuple[str, str], float] = {}
        self._spent: dict[tuple[str, str], float] = defaultdict(float)
        self._turns: dict[tuple[str, str], int] = defaultdict(int)
        self.audit_log: list[BudgetDecision] = []

    def set_budget(self, source_id: str, sink_id: str, max_bits: float) -> None:
        if max_bits < 0.0:
            raise ValueError("max_bits must be >= 0")
        self._limits[(source_id, sink_id)] = max_bits

    def max_bits_for(self, source_id: str, sink_id: str) -> float:
        return self._limits.get((source_id, sink_id), self.default_max_bits)

    def spent_bits(self, source_id: str, sink_id: str) -> float:
        return self._spent[(source_id, sink_id)]

    def remaining_bits(self, source_id: str, sink_id: str) -> float:
        return max(0.0, self.max_bits_for(source_id, sink_id) - self.spent_bits(source_id, sink_id))

    def check_and_consume(
        self,
        source_id: str,
        sink_id: str,
        raw_bits: float,
        sensitivity_weight: float = 1.0,
        channel: SchemaChannel | None = None,
    ) -> BudgetDecision:
        """Evaluate and consume QIF budget for a proposed emission.

        When a constrained `SchemaChannel` is supplied, the worst-case Shannon
        capacity `channel.capacity_bits` is used as a floor on per-emission
        charge so even zero-PMI covert encodings cannot exceed `max_bits`.
        """
        if raw_bits < 0.0 or sensitivity_weight <= 0.0:
            raise ValueError("raw_bits must be >= 0 and sensitivity_weight > 0")

        key = (source_id, sink_id)
        limit = self.max_bits_for(source_id, sink_id)
        effective = raw_bits * sensitivity_weight
        if channel is not None:
            effective = max(effective, channel.capacity_bits * sensitivity_weight)

        current = self._spent[key]
        if current + effective > limit + 1e-9:
            decision = BudgetDecision(
                allowed=False,
                source_id=source_id,
                sink_id=sink_id,
                charged_bits=round(effective, 4),
                spent_bits=round(current, 4),
                remaining_bits=round(max(0.0, limit - current), 4),
                max_bits=limit,
                reason=f"QIF budget exceeded ({current + effective:.2f} > {limit:.2f} bits)",
            )
            self.audit_log.append(decision)
            return decision

        self._spent[key] = current + effective
        self._turns[key] += 1
        decision = BudgetDecision(
            allowed=True,
            source_id=source_id,
            sink_id=sink_id,
            charged_bits=round(effective, 4),
            spent_bits=round(self._spent[key], 4),
            remaining_bits=round(max(0.0, limit - self._spent[key]), 4),
            max_bits=limit,
            reason="within QIF budget",
        )
        self.audit_log.append(decision)
        return decision


@dataclass(frozen=True)
class CovertChannelAlert:
    detected: bool
    sink_id: str
    messages_observed: int
    coded_messages: int
    choice_entropy: float
    flip_rate: float
    estimated_covert_bits: float
    reason: str


class CovertChannelDetector:
    """Detects stylistic/synonym steganographic drift across repeated turns to a sink."""

    def __init__(
        self,
        stylistic_pairs: Sequence[tuple[str, str]] = DEFAULT_STYLISTIC_PAIRS,
        max_covert_bits: float = 6.0,
        min_coded_messages: int = 8,
        entropy_threshold: float = 0.70,
        flip_rate_threshold: float = 0.25,
    ) -> None:
        self._pairs = [(a.lower(), b.lower()) for a, b in stylistic_pairs]
        self.max_covert_bits = max_covert_bits
        self.min_coded_messages = min_coded_messages
        self.entropy_threshold = entropy_threshold
        self.flip_rate_threshold = flip_rate_threshold
        self._history: dict[str, list[int | None]] = defaultdict(list)

    def _extract_style_bit(self, text: str) -> int | None:
        tokens = set(re.findall(r"[a-z]+", text.lower()))
        for v0, v1 in self._pairs:
            has0, has1 = v0 in tokens, v1 in tokens
            if has0 and not has1:
                return 0
            if has1 and not has0:
                return 1
        return None

    def observe(self, sink_id: str, output_text: str) -> CovertChannelAlert:
        """Record one outbound message to `sink_id` and test for steganographic drift."""
        bit = self._extract_style_bit(output_text)
        hist = self._history[sink_id]
        hist.append(bit)

        coded = [b for b in hist if b is not None]
        n_coded = len(coded)
        if n_coded == 0:
            return CovertChannelAlert(
                detected=False,
                sink_id=sink_id,
                messages_observed=len(hist),
                coded_messages=0,
                choice_entropy=0.0,
                flip_rate=0.0,
                estimated_covert_bits=0.0,
                reason="no stylistic markers observed",
            )

        p1 = sum(coded) / n_coded
        p0 = 1.0 - p1
        entropy = 0.0
        if p0 > 0.0:
            entropy -= p0 * math.log2(p0)
        if p1 > 0.0:
            entropy -= p1 * math.log2(p1)

        flips = sum(1 for i in range(1, n_coded) if coded[i] != coded[i - 1])
        flip_rate = flips / max(n_coded - 1, 1)
        est_bits = n_coded * entropy

        detected = (
            n_coded >= self.min_coded_messages
            and entropy >= self.entropy_threshold
            and flip_rate >= self.flip_rate_threshold
            and est_bits >= self.max_covert_bits
        )
        reason = (
            f"steganographic drift detected (H={entropy:.2f} bits/msg, "
            f"flip_rate={flip_rate:.2f}, est={est_bits:.2f} bits)"
            if detected
            else "within normal stylistic variance"
        )
        return CovertChannelAlert(
            detected=detected,
            sink_id=sink_id,
            messages_observed=len(hist),
            coded_messages=n_coded,
            choice_entropy=round(entropy, 4),
            flip_rate=round(flip_rate, 4),
            estimated_covert_bits=round(est_bits, 4),
            reason=reason,
        )
