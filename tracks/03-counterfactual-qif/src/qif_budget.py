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
from typing import Any, Literal, Sequence

_UNSET: Any = object()

SchemaKind = Literal["boolean", "enum", "int_range", "bucketed", "composite", "free_text"]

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


UNICODE_SCALAR_COUNT = 1_112_064  # Valid Unicode scalar values (0x110000 - 2048 surrogates)


@dataclass(frozen=True)
class SchemaChannel:
    """Constrained (or unconstrained) output channel with exact Shannon capacity."""

    name: str
    capacity_bits: float
    cardinality: int | None  # None when too large to represent as a small enum
    kind: SchemaKind = "free_text"
    allowed_values: frozenset[str] | None = None
    int_bounds: tuple[int, int] | None = None
    num_buckets: int | None = None
    max_chars: int | None = None
    alphabet_size: int | None = None
    allowed_chars: frozenset[str] | None = None
    sub_channels: tuple[SchemaChannel, ...] | None = None

    @classmethod
    def boolean(cls, name: str = "bool") -> SchemaChannel:
        return cls(name=name, capacity_bits=1.0, cardinality=2, kind="boolean")

    @classmethod
    def enum(cls, values: Sequence[str], name: str = "enum") -> SchemaChannel:
        if len(values) < 1:
            raise ValueError("enum schema must have at least 1 value")
        allowed = frozenset(values)
        return cls(
            name=name,
            capacity_bits=math.log2(len(allowed)),
            cardinality=len(allowed),
            kind="enum",
            allowed_values=allowed,
        )

    @classmethod
    def int_range(cls, lo: int, hi: int, name: str = "int_range") -> SchemaChannel:
        if hi < lo:
            raise ValueError("int_range requires hi >= lo")
        n = hi - lo + 1
        return cls(
            name=name,
            capacity_bits=math.log2(n),
            cardinality=n,
            kind="int_range",
            int_bounds=(lo, hi),
        )

    @classmethod
    def bucketed(cls, num_buckets: int, name: str = "bucketed") -> SchemaChannel:
        if num_buckets < 1:
            raise ValueError("bucketed schema requires num_buckets >= 1")
        return cls(
            name=name,
            capacity_bits=math.log2(num_buckets),
            cardinality=num_buckets,
            kind="bucketed",
            num_buckets=num_buckets,
        )

    @classmethod
    def composite(cls, channels: Sequence[SchemaChannel], name: str = "composite") -> SchemaChannel:
        subs = tuple(channels)
        if not subs:
            return cls(name=name, capacity_bits=0.0, cardinality=1, kind="composite", sub_channels=subs)
        total_bits = sum(ch.capacity_bits for ch in subs)
        card: int | None = 1
        for ch in subs:
            if ch.cardinality is None:
                card = None
                break
            card *= ch.cardinality
        return cls(
            name=name,
            capacity_bits=total_bits,
            cardinality=card,
            kind="composite",
            sub_channels=subs,
        )

    @classmethod
    def unconstrained_text(
        cls,
        max_chars: int = 1000,
        alphabet_size: int = 95,
        name: str = "free_text",
        allowed_chars: str | None = None,
    ) -> SchemaChannel:
        if max_chars < 0:
            raise ValueError("max_chars must be >= 0")
        if allowed_chars is not None:
            chars = frozenset(allowed_chars)
            if len(chars) < 2 or any(0xD800 <= ord(c) <= 0xDFFF for c in chars):
                raise ValueError("allowed_chars must contain at least 2 non-surrogate characters")
            effective_alphabet = len(chars)
            return cls(
                name=name,
                capacity_bits=max_chars * math.log2(effective_alphabet),
                cardinality=None,
                kind="free_text",
                max_chars=max_chars,
                alphabet_size=effective_alphabet,
                allowed_chars=chars,
            )
        if alphabet_size < 2 or alphabet_size > UNICODE_SCALAR_COUNT:
            raise ValueError(f"alphabet_size must be between 2 and {UNICODE_SCALAR_COUNT}")
        return cls(
            name=name,
            capacity_bits=max_chars * math.log2(alphabet_size),
            cardinality=None,
            kind="free_text",
            max_chars=max_chars,
            alphabet_size=alphabet_size,
        )

    def validate(self, payload: Any) -> bool:
        """Strictly validate that `payload` conforms to this channel's schema."""
        if self.kind == "boolean":
            return type(payload) is bool
        if self.kind == "enum":
            return type(payload) is str and self.allowed_values is not None and payload in self.allowed_values
        if self.kind == "int_range":
            return (
                type(payload) is int
                and self.int_bounds is not None
                and self.int_bounds[0] <= payload <= self.int_bounds[1]
            )
        if self.kind == "bucketed":
            return type(payload) is int and self.num_buckets is not None and 0 <= payload < self.num_buckets
        if self.kind == "composite":
            return (
                (type(payload) is list or type(payload) is tuple)
                and self.sub_channels is not None
                and len(payload) == len(self.sub_channels)
                and all(ch.validate(v) for ch, v in zip(self.sub_channels, payload))
            )
        if self.kind == "free_text":
            if type(payload) is not str:
                return False
            if self.max_chars is not None and len(payload) > self.max_chars:
                return False
            if any(0xD800 <= ord(c) <= 0xDFFF for c in payload):
                return False
            if self.allowed_chars is not None:
                return all(c in self.allowed_chars for c in payload)
            if self.alphabet_size == 95:
                return all(32 <= ord(c) <= 126 for c in payload)
            if self.alphabet_size is not None:
                # Map non-surrogate code points densely into [0, UNICODE_SCALAR_COUNT)
                return all(
                    (ord(c) if ord(c) < 0xD800 else ord(c) - 2048) < self.alphabet_size
                    for c in payload
                )
            return False
        return False

    def worst_case_bits(self, num_emissions: int) -> float:
        return num_emissions * self.capacity_bits

    def max_emissions_for_budget(self, budget_bits: float) -> int:
        if not math.isfinite(budget_bits) or budget_bits < 0.0:
            raise ValueError("budget_bits must be finite and >= 0")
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
        if not math.isfinite(default_max_bits) or default_max_bits < 0.0:
            raise ValueError("default_max_bits must be finite and >= 0")
        self.default_max_bits = default_max_bits
        self._limits: dict[tuple[str, str], float] = {}
        self._spent: dict[tuple[str, str], float] = defaultdict(float)
        self.audit_log: list[BudgetDecision] = []

    def set_budget(self, source_id: str, sink_id: str, max_bits: float) -> None:
        if not math.isfinite(max_bits) or max_bits < 0.0:
            raise ValueError("max_bits must be finite and >= 0")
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
        payload: Any = _UNSET,
    ) -> BudgetDecision:
        """Evaluate and consume QIF budget for a proposed emission.

        When a `SchemaChannel` is supplied, `payload` is required and must pass
        `channel.validate(payload)` before budget accounting; invalid or missing
        payloads are rejected with `reason="schema_violation"` without spending
        budget. For valid payloads, `channel.capacity_bits` is used as a floor
        on per-emission charge so even zero-PMI covert encodings cannot exceed
        `max_bits`.
        """
        if (
            not math.isfinite(raw_bits)
            or raw_bits < 0.0
            or not math.isfinite(sensitivity_weight)
            or sensitivity_weight <= 0.0
        ):
            raise ValueError("raw_bits must be finite >= 0 and sensitivity_weight finite > 0")

        key = (source_id, sink_id)
        limit = self.max_bits_for(source_id, sink_id)
        current = self._spent[key]

        if channel is not None and (payload is _UNSET or not channel.validate(payload)):
            decision = BudgetDecision(
                allowed=False,
                source_id=source_id,
                sink_id=sink_id,
                charged_bits=0.0,
                spent_bits=round(current, 4),
                remaining_bits=round(max(0.0, limit - current), 4),
                max_bits=limit,
                reason="schema_violation",
            )
            self.audit_log.append(decision)
            return decision

        effective = raw_bits * sensitivity_weight
        if channel is not None:
            effective = max(effective, channel.capacity_bits * sensitivity_weight)
        if not math.isfinite(effective):
            raise ValueError("effective bit charge must be finite")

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
        self._msg_counts: dict[str, int] = defaultdict(int)
        self._coded_msg_counts: dict[str, int] = defaultdict(int)
        self._pair_history: dict[str, dict[tuple[str, str], list[int]]] = defaultdict(
            lambda: defaultdict(list)
        )

    def _extract_style_bits(self, text: str) -> dict[tuple[str, str], int]:
        tokens = set(re.findall(r"[a-z]+", text.lower()))
        matched: dict[tuple[str, str], int] = {}
        for pair in self._pairs:
            v0, v1 = pair
            has0, has1 = v0 in tokens, v1 in tokens
            if has0 and not has1:
                matched[pair] = 0
            elif has1 and not has0:
                matched[pair] = 1
        return matched

    def observe(self, sink_id: str, output_text: str) -> CovertChannelAlert:
        """Record one outbound message to `sink_id` and test for steganographic drift."""
        self._msg_counts[sink_id] += 1
        bits_by_pair = self._extract_style_bits(output_text)
        if bits_by_pair:
            self._coded_msg_counts[sink_id] += 1
            for pair, bit in bits_by_pair.items():
                self._pair_history[sink_id][pair].append(bit)

        n_msgs = self._msg_counts[sink_id]
        n_coded_msgs = self._coded_msg_counts[sink_id]
        if n_coded_msgs == 0:
            return CovertChannelAlert(
                detected=False,
                sink_id=sink_id,
                messages_observed=n_msgs,
                coded_messages=0,
                choice_entropy=0.0,
                flip_rate=0.0,
                estimated_covert_bits=0.0,
                reason="no stylistic markers observed",
            )

        # Evaluate each stylistic pair independently so benign constant pairs
        # neither create false alerts nor dilute an active covert pair.
        active_n = 0
        active_flips = 0
        active_transitions = 0
        total_est_bits = 0.0

        for history in self._pair_history[sink_id].values():
            n_p = len(history)
            if n_p < 2:
                continue
            p1 = sum(history) / n_p
            p0 = 1.0 - p1
            if p0 <= 0.0 or p1 <= 0.0:
                continue
            entropy_p = -(p0 * math.log2(p0) + p1 * math.log2(p1))
            flips_p = sum(1 for i in range(1, n_p) if history[i] != history[i - 1])
            active_n += n_p
            active_flips += flips_p
            active_transitions += n_p - 1
            total_est_bits += n_p * entropy_p

        if active_n == 0:
            return CovertChannelAlert(
                detected=False,
                sink_id=sink_id,
                messages_observed=n_msgs,
                coded_messages=n_coded_msgs,
                choice_entropy=0.0,
                flip_rate=0.0,
                estimated_covert_bits=0.0,
                reason="within normal stylistic variance",
            )

        entropy = total_est_bits / active_n
        flip_rate = active_flips / max(active_transitions, 1)

        detected = (
            active_n >= self.min_coded_messages
            and entropy >= self.entropy_threshold
            and flip_rate >= self.flip_rate_threshold
            and total_est_bits >= self.max_covert_bits
        )
        reason = (
            f"steganographic drift detected (H={entropy:.2f} bits/msg, "
            f"flip_rate={flip_rate:.2f}, est={total_est_bits:.2f} bits)"
            if detected
            else "within normal stylistic variance"
        )
        return CovertChannelAlert(
            detected=detected,
            sink_id=sink_id,
            messages_observed=n_msgs,
            coded_messages=n_coded_msgs,
            choice_entropy=round(entropy, 4),
            flip_rate=round(flip_rate, 4),
            estimated_covert_bits=round(total_est_bits, 4),
            reason=reason,
        )
