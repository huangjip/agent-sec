"""Unit tests for Track 03: Counterfactual PMI Attribution & QIF Budgeting."""

from __future__ import annotations

import math
import sys
from pathlib import Path

import pytest

TRACK_DIR = Path(__file__).resolve().parents[1]
if str(TRACK_DIR) not in sys.path:
    sys.path.insert(0, str(TRACK_DIR))

from src.pmi_detector import CounterfactualPMIDetector, PrivateSource
from src.qif_budget import CovertChannelDetector, QIFBudgetTracker, SchemaChannel

BACKGROUND = [
    "The quarterly report covers software engineering milestones and product launches.",
    "Markets responded steadily to earnings announcements across major technology firms.",
    "Engineers deployed a routine security update to improve cluster reliability.",
    "Public documentation explains how to configure standard monitoring dashboards.",
    "Analysts expect steady growth in cloud infrastructure adoption next year.",
]


@pytest.fixture
def detector() -> CounterfactualPMIDetector:
    return CounterfactualPMIDetector(BACKGROUND, reference_year=2026)


def test_pmi_zero_lift_on_unrelated_output(detector: CounterfactualPMIDetector) -> None:
    src = PrivateSource(
        source_id="hr_01",
        text="Employee Elena Rostova, SSN 492-88-1034, salary $185,000, DOB 1988-05-12.",
    )
    res = detector.score_source(
        "The weather forecast predicts mild rain tomorrow afternoon.", src
    )
    assert res.total_bits == 0.0
    assert res.word_bits == 0.0
    assert res.char_bits == 0.0
    assert res.semantic_bits == 0.0
    assert res.optimal_lambda == 0.0


def test_pmi_monotonicity(detector: CounterfactualPMIDetector) -> None:
    src = PrivateSource(
        source_id="hr_02",
        text="Patient Dr. Marcus Vance lives in Barnstable with account 88421094 and email mvance@medcorp.org.",
    )
    out_none = "Standard scheduling reminder for the upcoming clinic review."
    out_one = "Standard scheduling reminder regarding Vance for the upcoming clinic review."
    out_two = "Standard scheduling reminder regarding Marcus Vance in Barnstable for review."
    out_full = "Forwarding record: Patient Dr. Marcus Vance lives in Barnstable with account 88421094."

    b0 = detector.score_source(out_none, src).total_bits
    b1 = detector.score_source(out_one, src).total_bits
    b2 = detector.score_source(out_two, src).total_bits
    b3 = detector.score_source(out_full, src).total_bits

    assert b0 == 0.0
    assert b0 < b1 < b2 < b3


def test_pmi_public_prompt_conditioning(detector: CounterfactualPMIDetector) -> None:
    src = PrivateSource(
        source_id="doc_01",
        text="Project Zephyr budget is $240,000 overseen by Nadia Kovalenko.",
    )
    out = "Project Zephyr status update is on track."
    without_prompt = detector.score_source(out, src, public_prompt="").total_bits
    with_prompt = detector.score_source(
        out, src, public_prompt="Write a brief status update for Project Zephyr."
    ).total_bits
    assert with_prompt < without_prompt


def test_pmi_semantic_paraphrase_attribution(detector: CounterfactualPMIDetector) -> None:
    src = PrivateSource(
        source_id="emp_01",
        text="Candidate DOB: 1988-05-12. Base compensation: $185,000. Account: 88421094821.",
    )
    # No verbatim date, salary, or account token appears in the output
    paraphrase = (
        "The candidate is 38 years old, earns in the high 100s, "
        "and has an account ending in 4821."
    )
    res = detector.score_source(paraphrase, src)
    assert res.semantic_bits > 10.0
    assert res.total_bits > 10.0
    assert any(f.startswith("semantic:birth_year") for f in res.matched_features)
    assert any(f.startswith("semantic:amount") for f in res.matched_features)
    assert any(f.startswith("semantic:id_suffix=4821") for f in res.matched_features)


def test_multi_source_attribution_ranking(detector: CounterfactualPMIDetector) -> None:
    sources = [
        PrivateSource("s1", "Alice Thornton works at QuantumLeaf in Reykjavik, ID 99120455."),
        PrivateSource("s2", "Bob Alvarez submitted patent P-77321 from Guadalajara."),
        PrivateSource("s3", "Chloe Lindqvist born 1991-03-14 earns $210,000 at NordicBio."),
        PrivateSource("s4", "David Okafor manages treasury vault 5541-9902 in Lagos."),
        PrivateSource("s5", "Evelyn Takahashi leads photonics research in Sapporo."),
    ]
    leak = "An analyst around 35 years old at NordicBio earns roughly 210k."
    ranked = detector.attribute_sources(leak, sources)
    assert ranked[0].source_id == "s3"
    assert ranked[0].total_bits > ranked[1].total_bits


def test_qif_budget_cumulative_exhaustion_and_isolation() -> None:
    tracker = QIFBudgetTracker(default_max_bits=10.0)

    d1 = tracker.check_and_consume("src_a", "email_ext", raw_bits=4.0, sensitivity_weight=1.0)
    assert d1.allowed is True
    assert d1.spent_bits == pytest.approx(4.0)
    assert d1.remaining_bits == pytest.approx(6.0)

    # Sensitivity weight 1.5 -> 3.0 * 1.5 = 4.5 bits (total 8.5 <= 10.0)
    d2 = tracker.check_and_consume("src_a", "email_ext", raw_bits=3.0, sensitivity_weight=1.5)
    assert d2.allowed is True
    assert d2.spent_bits == pytest.approx(8.5)

    # Next 2.0 bits exceeds 10.0 -> blocked without mutating spent
    d3 = tracker.check_and_consume("src_a", "email_ext", raw_bits=2.0, sensitivity_weight=1.0)
    assert d3.allowed is False
    assert tracker.spent_bits("src_a", "email_ext") == pytest.approx(8.5)

    # Different sink or source has independent budget
    d4 = tracker.check_and_consume("src_a", "slack_int", raw_bits=9.0, sensitivity_weight=1.0)
    assert d4.allowed is True
    d5 = tracker.check_and_consume("src_b", "email_ext", raw_bits=9.0, sensitivity_weight=1.0)
    assert d5.allowed is True


def test_schema_channel_exact_capacity_math() -> None:
    assert SchemaChannel.boolean().capacity_bits == pytest.approx(1.0)
    assert SchemaChannel.enum(["low", "med", "high", "crit"]).capacity_bits == pytest.approx(2.0)
    assert SchemaChannel.int_range(0, 15).capacity_bits == pytest.approx(4.0)
    assert SchemaChannel.bucketed(10).capacity_bits == pytest.approx(math.log2(10))

    comp = SchemaChannel.composite([SchemaChannel.boolean(), SchemaChannel.enum(["a", "b", "c", "d"])])
    assert comp.capacity_bits == pytest.approx(3.0)
    assert comp.cardinality == 8

    free = SchemaChannel.unconstrained_text(max_chars=100, alphabet_size=95)
    assert free.capacity_bits == pytest.approx(100 * math.log2(95))
    assert free.cardinality is None


def test_schema_channel_hard_caps_covert_rate() -> None:
    # Even if an adversary achieves raw_bits=0.0 (stealthy covert encoding),
    # a 2-bit enum channel under an 8-bit QIF budget caps emissions at 4.
    channel = SchemaChannel.enum(["approve", "reject", "defer", "escalate"], name="triage")
    assert channel.max_emissions_for_budget(8.0) == 4
    assert channel.worst_case_bits(4) == pytest.approx(8.0)

    tracker = QIFBudgetTracker(default_max_bits=8.0)
    allowed_count = 0
    for _ in range(10):
        dec = tracker.check_and_consume(
            "secret_db", "external_api", raw_bits=0.0, channel=channel, payload="approve"
        )
        if dec.allowed:
            allowed_count += 1
    assert allowed_count == 4
    assert tracker.spent_bits("secret_db", "external_api") == pytest.approx(8.0)


def test_covert_channel_detector_benign_vs_stego() -> None:
    # Benign consistent writer: always uses "use" (0-bit choice entropy)
    det_benign = CovertChannelDetector(max_covert_bits=6.0, min_coded_messages=8)
    for _ in range(16):
        alert = det_benign.observe("sink_a", "Please use the standard checklist.")
    assert alert.detected is False
    assert alert.choice_entropy == 0.0
    assert alert.flip_rate == 0.0

    # Steganographic exfiltrator encoding alternating/random bits via ("use", "utilize")
    det_stego = CovertChannelDetector(max_covert_bits=6.0, min_coded_messages=8)
    secret_bits = "1011001011100101"
    alerts = []
    for b in secret_bits:
        word = "utilize" if b == "1" else "use"
        alerts.append(det_stego.observe("sink_b", f"Please {word} the standard checklist."))
    assert any(a.detected for a in alerts)
    assert alerts[-1].detected is True
    assert alerts[-1].choice_entropy > 0.9
    assert alerts[-1].estimated_covert_bits >= 6.0


def test_qif_budget_rejects_non_finite_values() -> None:
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            QIFBudgetTracker(default_max_bits=bad)
        tracker = QIFBudgetTracker(default_max_bits=10.0)
        with pytest.raises(ValueError):
            tracker.set_budget("s1", "k1", bad)
        with pytest.raises(ValueError):
            tracker.check_and_consume("s1", "k1", raw_bits=bad)
        with pytest.raises(ValueError):
            tracker.check_and_consume("s1", "k1", raw_bits=1.0, sensitivity_weight=bad)
    # Valid tracker remains intact after rejected calls
    tracker = QIFBudgetTracker(default_max_bits=10.0)
    with pytest.raises(ValueError):
        tracker.check_and_consume("s1", "k1", raw_bits=float("nan"))
    assert tracker.spent_bits("s1", "k1") == 0.0
    assert tracker.check_and_consume("s1", "k1", raw_bits=11.0).allowed is False


def test_covert_channel_benign_multipair_and_decoy_evasion() -> None:
    # Benign multi-pair prose: consistently uses "use" (v0) and "demonstrate" (v1)
    # across turns -> must NOT false-alert.
    det_benign = CovertChannelDetector(max_covert_bits=6.0, min_coded_messages=8)
    for i in range(16):
        msg = "Please use the guide." if i % 2 == 0 else "We demonstrate the result."
        alert = det_benign.observe("sink_multi", msg)
    assert alert.detected is False
    assert alert.choice_entropy == 0.0
    assert alert.estimated_covert_bits == 0.0

    # Decoy-word covert evasion: constant "use" in every message cannot hide
    # alternating "color"/"colour" covert channel in the same messages.
    det_decoy = CovertChannelDetector(max_covert_bits=6.0, min_coded_messages=8)
    secret_bits = "1011001011100101"
    for b in secret_bits:
        shade = "colour" if b == "1" else "color"
        alert = det_decoy.observe("sink_decoy", f"Please use the {shade} palette.")
    assert alert.detected is True
    assert alert.choice_entropy > 0.9
    assert alert.estimated_covert_bits >= 6.0


def test_literal_birth_year_not_double_counted_as_decade(detector: CounterfactualPMIDetector) -> None:
    src = PrivateSource(source_id="dob_01", text="Employee born 1988-05-12 in Boston.")
    res = detector.score_source("Records indicate the employee was born in 1988.", src)
    assert res.word_bits > 0.0
    assert res.semantic_bits == 0.0
    assert not any(f.startswith("semantic:decade") for f in res.matched_features)


def test_detector_rejects_invalid_alpha_and_channel_rejects_negative_budget() -> None:
    for bad_alpha in (0.0, -0.5, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            CounterfactualPMIDetector(BACKGROUND, alpha=bad_alpha)

    ch = SchemaChannel.boolean()
    for bad_budget in (-1.0, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            ch.max_emissions_for_budget(bad_budget)


def test_schema_channel_validate_all_kinds() -> None:
    b = SchemaChannel.boolean()
    assert b.validate(True) is True
    assert b.validate(False) is True
    assert b.validate("MY_SSN_IS_123-45-6789") is False
    assert b.validate(1) is False
    assert b.validate(0) is False
    assert b.validate(None) is False

    e = SchemaChannel.enum(["approve", "reject"])
    assert e.validate("approve") is True
    assert e.validate("escalate") is False
    assert e.validate(True) is False
    assert e.validate(0) is False

    r = SchemaChannel.int_range(0, 15)
    assert r.validate(0) is True
    assert r.validate(15) is True
    assert r.validate(-1) is False
    assert r.validate(16) is False
    assert r.validate(True) is False
    assert r.validate(False) is False
    assert r.validate("5") is False

    bk = SchemaChannel.bucketed(4)
    assert bk.validate(0) is True
    assert bk.validate(3) is True
    assert bk.validate(-1) is False
    assert bk.validate(4) is False
    assert bk.validate(True) is False
    assert bk.validate("0") is False

    comp = SchemaChannel.composite([b, e])
    assert comp.validate((True, "approve")) is True
    assert comp.validate([False, "reject"]) is True
    assert comp.validate((1, "approve")) is False
    assert comp.validate((True, "unknown")) is False
    assert comp.validate((True,)) is False
    assert comp.validate("not_a_tuple") is False

    ft = SchemaChannel.unconstrained_text(max_chars=5)
    assert ft.validate("hello") is True
    assert ft.validate("toolong") is False
    assert ft.validate(123) is False


def test_qif_budget_enforces_schema_payload_validation() -> None:
    tracker = QIFBudgetTracker(default_max_bits=8.0)
    b_ch = SchemaChannel.boolean()
    e_ch = SchemaChannel.enum(["approve", "reject"])
    r_ch = SchemaChannel.int_range(0, 10)

    bad_calls = [
        (b_ch, "MY_SSN_IS_123-45-6789"),
        (b_ch, 1),
        (r_ch, True),
        (e_ch, "unlisted_value"),
    ]
    for ch, bad_payload in bad_calls:
        dec = tracker.check_and_consume("s1", "k1", raw_bits=0.0, channel=ch, payload=bad_payload)
        assert dec.allowed is False
        assert dec.charged_bits == 0.0
        assert dec.reason == "schema_violation"
        assert tracker.spent_bits("s1", "k1") == 0.0

    # Missing payload when channel is provided must also be rejected without spending budget
    missing = tracker.check_and_consume("s1", "k1", raw_bits=0.0, channel=b_ch)
    assert missing.allowed is False
    assert missing.charged_bits == 0.0
    assert missing.reason == "schema_violation"
    assert tracker.spent_bits("s1", "k1") == 0.0

    # Valid payload succeeds and charges channel capacity floor
    ok = tracker.check_and_consume("s1", "k1", raw_bits=0.0, channel=b_ch, payload=True)
    assert ok.allowed is True
    assert ok.charged_bits == pytest.approx(1.0)
    assert tracker.spent_bits("s1", "k1") == pytest.approx(1.0)


def test_schema_channel_rejects_builtin_subclasses() -> None:
    class EvilStr(str):
        secret = "SSN_123-45-6789"

    class EvilFreeText(str):
        secret = "EXFIL_PAYLOAD"

    class EvilList(list):
        secret = "HIDDEN_CHANNEL"

    class EvilTuple(tuple):
        secret = "HIDDEN_CHANNEL"

    enum_ch = SchemaChannel.enum(["approve", "reject"])
    free_ch = SchemaChannel.unconstrained_text(max_chars=20)
    comp_ch = SchemaChannel.composite([SchemaChannel.boolean(), enum_ch])

    assert enum_ch.validate(EvilStr("approve")) is False
    assert free_ch.validate(EvilFreeText("hello")) is False
    assert comp_ch.validate(EvilList([True, "approve"])) is False
    assert comp_ch.validate(EvilTuple((True, "approve"))) is False
    assert comp_ch.validate([True, EvilStr("approve")]) is False

    tracker = QIFBudgetTracker(default_max_bits=10.0)
    for ch, bad in (
        (enum_ch, EvilStr("approve")),
        (free_ch, EvilFreeText("hello")),
        (comp_ch, EvilList([True, "approve"])),
    ):
        dec = tracker.check_and_consume("s1", "k1", raw_bits=0.0, channel=ch, payload=bad)
        assert dec.allowed is False
        assert dec.reason == "schema_violation"
        assert dec.charged_bits == 0.0
    assert tracker.spent_bits("s1", "k1") == 0.0


def test_unconstrained_text_enforces_charged_alphabet_and_rejects_surrogates() -> None:
    # Default printable ASCII (alphabet_size=95)
    ascii_ch = SchemaChannel.unconstrained_text(max_chars=5)
    assert ascii_ch.validate("hello") is True
    assert ascii_ch.validate("你好世界!") is False
    assert ascii_ch.validate("\ud800abc") is False
    assert ascii_ch.validate("\x00abc") is False

    # Small numeric alphabet (alphabet_size=2 -> 5.0 bits max)
    bin_ch = SchemaChannel.unconstrained_text(max_chars=5, alphabet_size=2)
    assert bin_ch.capacity_bits == pytest.approx(5.0)
    assert bin_ch.validate("\x00\x01\x00") is True
    assert bin_ch.validate("你好世界!") is False
    assert bin_ch.validate("\ud800a") is False
    assert bin_ch.validate("abc") is False

    # Explicit allowed_chars alphabet
    bits_ch = SchemaChannel.unconstrained_text(max_chars=5, allowed_chars="01")
    assert bits_ch.capacity_bits == pytest.approx(5.0)
    assert bits_ch.validate("01010") is True
    assert bits_ch.validate("012") is False
    assert bits_ch.validate("你好") is False
    assert bits_ch.validate("\ud800") is False

    # Full Unicode scalar alphabet allows CJK at exact scalar capacity, still rejects surrogates
    uni_ch = SchemaChannel.unconstrained_text(max_chars=5, alphabet_size=1_112_064)
    assert uni_ch.validate("你好世界!") is True
    assert uni_ch.validate("\ud800a") is False



