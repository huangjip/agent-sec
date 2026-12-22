"""Tests for the global per-principal TranscriptLedger (Track 10)."""

from __future__ import annotations

import itertools
import math
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

TRACK_DIR = Path(__file__).resolve().parents[1]
if str(TRACK_DIR) not in sys.path:
    sys.path.insert(0, str(TRACK_DIR))

from src.ledger import TranscriptLedger, payload_count
from src.qif_budget import DEFAULT_STYLISTIC_PAIRS, CovertChannelDetector, QIFBudgetTracker, SchemaChannel

BOOL = SchemaChannel.boolean()
sink_ids = st.text(min_size=1, max_size=12)
anything = st.one_of(st.none(), st.booleans(), st.integers(-3, 5), st.text(max_size=3), st.floats(allow_nan=False))
proposals = st.one_of(st.none(), st.tuples(sink_ids, anything), anything)


def test_payload_count_matches_brute_force_validate() -> None:
    cases = [
        (BOOL, [False, True, 0, 1, "x"]),
        (SchemaChannel.enum(["a", "b", "c"]), ["a", "b", "c", "d", 1]),
        (SchemaChannel.int_range(-1, 2), list(range(-3, 5)) + [True]),
        (SchemaChannel.bucketed(3), list(range(-1, 5))),
        (SchemaChannel.composite([BOOL, SchemaChannel.enum(["a", "b"])]),
         [(x, y) for x in (False, True, 0) for y in ("a", "b", "c")]),
        (SchemaChannel.unconstrained_text(max_chars=2, allowed_chars="ab"),
         ["".join(p) for n in range(4) for p in itertools.product("abc", repeat=n)]),
    ]
    for ch, universe in cases:
        assert payload_count(ch) == sum(ch.validate(v) for v in universe), ch.name
    assert payload_count(SchemaChannel.unconstrained_text(max_chars=3, alphabet_size=95)) == 1 + 95 + 95**2 + 95**3


def test_ledger_rejects_bad_budget() -> None:
    for bad in (-1, 1.5, True, "8"):
        with pytest.raises(ValueError):
            TranscriptLedger(bad)  # type: ignore[arg-type]


def test_every_outcome_charged_and_composite_canonicalized() -> None:
    comp = SchemaChannel.composite([BOOL, BOOL])
    led = TranscriptLedger(12)
    menu = {"a": comp}
    outs = [led.check_and_consume("p", menu, prop) for prop in (None, ("a", [True, False]), ("a", "junk"), ("zz", (True, True)))]
    assert [d.outcome for d in outs] == ["silence", "emit", "error", "error"]
    assert outs[1].released == (True, False)  # list released as tuple: no list-vs-tuple bit
    assert all(d.charged_bits == math.log2(2 + 4) for d in outs)
    assert led.spent_bits("p") == pytest.approx(4 * math.log2(6))
    assert led.check_and_consume("p", menu, None).outcome == "deny"  # 5*log2(6) = 12.9 > 12


@settings(max_examples=300, deadline=None)
@given(B=st.integers(0, 24), steps=st.lists(st.tuples(sink_ids, st.booleans()), max_size=40))
def test_sink_rotation_gives_no_extra_budget(B: int, steps: list[tuple[str, bool]]) -> None:
    rotating, single = TranscriptLedger(B), TranscriptLedger(B)
    rot = [rotating.check_and_consume("p", {s: BOOL}, (s, bit)) for s, bit in steps]
    one = [single.check_and_consume("p", {"fixed": BOOL}, ("fixed", bit)) for _, bit in steps]
    assert [d.outcome for d in rot] == [d.outcome for d in one]
    assert sum(d.charged_bits for d in rot) <= B + 1e-9
    assert rotating.spent_bits("p") <= B
    assert sum(d.outcome == "emit" for d in rot) <= B // 2  # |Y| = silence+error+2 = 4 -> 2 bits/step


@settings(max_examples=300, deadline=None)
@given(
    B=st.integers(0, 20),
    menus=st.lists(st.dictionaries(sink_ids, st.sampled_from([BOOL, SchemaChannel.enum(["a", "b", "c"])]), max_size=3), max_size=25),
    data=st.data(),
)
def test_refusal_depends_only_on_public_state(B: int, menus: list, data: st.DataObject) -> None:
    """Two different (secret-dependent) proposal streams under the same public menus get the
    identical admit/deny pattern and spend: refusals carry no information about the secret."""
    p1 = data.draw(st.lists(proposals, min_size=len(menus), max_size=len(menus)))
    p2 = data.draw(st.lists(proposals, min_size=len(menus), max_size=len(menus)))
    l1, l2 = TranscriptLedger(B), TranscriptLedger(B)
    d1 = [l1.check_and_consume("p", m, p) for m, p in zip(menus, p1)]
    d2 = [l2.check_and_consume("p", m, p) for m, p in zip(menus, p2)]
    assert [d.outcome == "deny" for d in d1] == [d.outcome == "deny" for d in d2]
    assert [d.spent_bits for d in d1] == [d.spent_bits for d in d2]
    assert l1.spent_bits("p") <= B


_LISTED = {w for pair in DEFAULT_STYLISTIC_PAIRS for w in pair}
_word = st.text("abcdefghijklmnopqrstuvwxyz", min_size=3, max_size=8).filter(lambda w: w not in _LISTED)


@settings(max_examples=200, deadline=None)
@given(
    B=st.integers(0, 16),
    secret=st.lists(st.booleans(), min_size=1, max_size=40),
    pair=st.tuples(_word, _word).filter(lambda p: p[0] != p[1]),
    sinks=st.lists(sink_ids, min_size=1, max_size=5),
)
def test_covert_unlisted_synonyms_evade_detector_but_not_ledger(B, secret, pair, sinks) -> None:
    """Synonym stego with words outside the detector's 8 pairs: the heuristic detector is blind
    (documented limitation), but the ledger still caps what the observer can decode at B bits."""
    templates = [f"we will {w} the report" for w in pair]
    chan = SchemaChannel.enum(templates)
    led, det = TranscriptLedger(B), CovertChannelDetector()
    decoded = []
    for i, bit in enumerate(secret):
        sink = sinks[i % len(sinks)]  # rotate sinks too
        d = led.check_and_consume("p", {sink: chan}, (sink, templates[bit]))
        assert not det.observe(sink, templates[bit]).detected
        if d.outcome == "emit":
            decoded.append(templates.index(d.released))
    assert len(decoded) * math.log2(2) <= B  # each emit carries 1 bit but costs log2(4) = 2
    assert led.spent_bits("p") <= B


def test_legacy_tracker_still_per_sink_pair() -> None:
    """Documents why the new ledger exists: legacy QIFBudgetTracker budgets per (source, sink)."""
    t = QIFBudgetTracker(default_max_bits=1.0)
    allowed = [t.check_and_consume("s", f"sink{i}", 0.0, channel=BOOL, payload=True).allowed for i in range(8)]
    assert all(allowed)  # 8 bits out under a "1-bit" budget by rotating sinks


def test_ledger_rejects_malformed_channels_and_mutable_mapping() -> None:
    from collections.abc import Mapping as ABCMapping

    for bad_ch in (
        SchemaChannel("bad_int", 0.0, 0, kind="int_range", int_bounds=(5, 3)),
        SchemaChannel("bool_int", 0.0, 0, kind="int_range", int_bounds=(False, True)),
        SchemaChannel("bad_bkt", 0.0, 0, kind="bucketed", num_buckets=0),
        SchemaChannel("bad_enum", 0.0, 0, kind="enum", allowed_values=frozenset()),
        SchemaChannel("bad_txt", 0.0, None, kind="free_text", max_chars=2, alphabet_size=1),
        SchemaChannel("surr_txt", 0.0, None, kind="free_text", max_chars=2, allowed_chars=frozenset({"a", "\ud800"})),
    ):
        with pytest.raises(ValueError):
            payload_count(bad_ch)
    # Direct free_text with mismatched alphabet_size vs allowed_chars counts allowed_chars (what validate uses)
    mismatch = SchemaChannel("m", 1.0, None, kind="free_text", max_chars=1, alphabet_size=2, allowed_chars=frozenset("abc"))
    assert payload_count(mismatch) == 1 + 3

    led = TranscriptLedger(4)
    with pytest.raises(ValueError):
        led.check_and_consume(0, {"a": BOOL}, None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        led.check_and_consume("p", {1: BOOL}, None)  # type: ignore[dict-item]

    class SneakyMenu(ABCMapping):
        def __init__(self) -> None:
            self.reads = 0

        def __iter__(self):
            self.reads += 1
            return iter(() if self.reads == 1 else ("a",))

        def __len__(self) -> int:
            return 0 if self.reads <= 1 else 1

        def __getitem__(self, k: str) -> SchemaChannel:
            if self.reads == 1:
                raise KeyError(k)
            return SchemaChannel.enum([f"v{i}" for i in range(64)])

    # First snapshot sees empty menu -> card=2, ("a", "v7") cannot sneak through as "emit"
    dec = led.check_and_consume("p", SneakyMenu(), ("a", "v7"))
    assert dec.outcome == "error" and dec.released is None and dec.charged_bits == 1.0

