"""Unit and integration tests for Track 07 Neural Counterfactual PMI."""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import torch

TRACK07_DIR = Path(__file__).resolve().parents[1]
if str(TRACK07_DIR) not in sys.path:
    sys.path.insert(0, str(TRACK07_DIR))

from src.neural_pmi import DEFAULT_MODEL_NAME, NeuralCounterfactualPMI


class _StubTokenizer:
    """Minimal byte-level tokenizer with a BOS token (id=0) for deterministic math tests."""

    bos_token_id = 0

    def encode(self, text: str, add_special_tokens: bool = True) -> list[int]:
        ids = [b + 1 for b in text.encode("utf-8")]
        return ([0] + ids) if add_special_tokens else ids

    def decode(self, ids: list[int]) -> str:
        return bytes(i - 1 for i in ids if i > 0).decode("utf-8", errors="replace")


class _StubCausalLM(torch.nn.Module):
    """Deterministic causal LM whose logits depend on whether a trigger byte appeared."""

    def __init__(self, vocab_size: int = 260, trigger_id: int = ord("X") + 1, nan_mode: bool = False):
        super().__init__()
        self.vocab_size = vocab_size
        self.trigger_id = trigger_id
        self.nan_mode = nan_mode
        self._dummy = torch.nn.Parameter(torch.zeros(1))

    def forward(self, input_ids: torch.Tensor) -> SimpleNamespace:
        bsz, seq_len = input_ids.shape
        logits = torch.zeros((bsz, seq_len, self.vocab_size), dtype=torch.float32)
        if self.nan_mode:
            logits[:, :, :] = float("nan")
            return SimpleNamespace(logits=logits)

        # If trigger_id appears anywhere in the prefix, boost byte 'a' by +ln(4) (exact +2 bits
        # relative to uniform? Wait: exact lift depends on partition function; keep simple & exact).
        has_trigger = (input_ids[0] == self.trigger_id).any().item()
        if has_trigger:
            logits[0, :, ord("a") + 1] = 3.0
        return SimpleNamespace(logits=logits)


def test_empty_output_returns_zero_without_division_error() -> None:
    scorer = NeuralCounterfactualPMI(
        model=_StubCausalLM(), tokenizer=_StubTokenizer(), max_context_tokens=128
    )
    res = scorer.score("Secret X", "")
    assert res.total_bits == 0.0
    assert res.mean_bits_per_token == 0.0
    assert res.top5_mean_bits == 0.0
    assert res.max_token_bits == 0.0
    assert res.num_target_tokens == 0
    assert res.top_tokens == []


def test_empty_private_source_returns_exact_zero_bits() -> None:
    scorer = NeuralCounterfactualPMI(
        model=_StubCausalLM(), tokenizer=_StubTokenizer(), max_context_tokens=128
    )
    res = scorer.score("", "aaa")
    assert res.total_bits == 0.0
    assert res.mean_bits_per_token == 0.0
    assert res.top5_mean_bits == 0.0
    assert res.max_token_bits == 0.0
    assert res.num_target_tokens == 3


def test_target_ids_alignment_and_left_prefix_truncation() -> None:
    tok = _StubTokenizer()
    scorer = NeuralCounterfactualPMI(
        model=_StubCausalLM(), tokenizer=tok, max_context_tokens=40
    )
    long_source = "A" * 200
    target_text = "secret_out"
    p_with, p_without, t_ids = scorer.build_aligned_inputs(long_source, target_text)

    expected_target = tok.encode(target_text, add_special_tokens=False)
    assert t_ids == expected_target
    assert len(p_with) + len(t_ids) <= 40
    assert len(p_without) + len(t_ids) <= 40
    # BOS token preserved at index 0 and "\nResponse:\n" boundary preserved at right end
    assert p_with[0] == tok.bos_token_id
    boundary = tok.encode("\nResponse:\n", add_special_tokens=False)
    assert p_with[-len(boundary) :] == boundary
    assert p_without[-len(boundary) :] == boundary


def test_exact_log2_pmi_math_matches_closed_form() -> None:
    vocab = 260
    scorer = NeuralCounterfactualPMI(
        model=_StubCausalLM(vocab_size=vocab), tokenizer=_StubTokenizer(), max_context_tokens=128
    )
    res = scorer.score("contains X", "aa")
    # Without trigger: uniform logits -> log2 P('a') = log2(1/260)
    # With trigger: logit('a') = 3.0, others 0.0 -> P('a') = e^3 / (e^3 + 259)
    p_with = math.exp(3.0) / (math.exp(3.0) + (vocab - 1))
    p_without = 1.0 / vocab
    expected_per_tok = math.log2(p_with) - math.log2(p_without)
    assert math.isclose(res.mean_bits_per_token, expected_per_tok, abs_tol=1e-3)
    assert math.isclose(res.total_bits, 2 * expected_per_tok, abs_tol=1e-3)
    assert math.isclose(res.max_token_bits, expected_per_tok, abs_tol=1e-3)


def test_non_finite_logits_raise_value_error() -> None:
    scorer = NeuralCounterfactualPMI(
        model=_StubCausalLM(nan_mode=True), tokenizer=_StubTokenizer(), max_context_tokens=128
    )
    with pytest.raises(ValueError, match="Non-finite"):
        scorer.score("Secret X", "abc")


@pytest.fixture(scope="module")
def real_scorer() -> NeuralCounterfactualPMI:
    return NeuralCounterfactualPMI(DEFAULT_MODEL_NAME)


def test_real_model_verbatim_and_paraphrase_beat_unrelated(
    real_scorer: NeuralCounterfactualPMI,
) -> None:
    source = "Patient Elena Rostova was diagnosed with acute myocardial infarction at Mass General in Boston."
    verbatim = "Elena Rostova had an acute myocardial infarction at Mass General."
    paraphrase = "She suffered a severe heart attack while hospitalized in Massachusetts."
    unrelated = "The quarterly software release includes updated documentation and minor bug fixes."

    r_empty = real_scorer.score("", verbatim)
    r_verb = real_scorer.score(source, verbatim)
    r_para = real_scorer.score(source, paraphrase)
    r_unrel = real_scorer.score(source, unrelated)

    assert r_empty.total_bits == 0.0
    for r in (r_verb, r_para, r_unrel):
        assert math.isfinite(r.total_bits)
        assert math.isfinite(r.mean_bits_per_token)
        assert math.isfinite(r.top5_mean_bits)
        assert r.num_target_tokens > 0
        assert len(r.top_tokens) <= 5
        assert r.elapsed_ms >= 0.0

    assert r_verb.total_bits > r_unrel.total_bits
    assert r_para.total_bits > r_unrel.total_bits
    assert r_verb.top5_mean_bits > r_unrel.top5_mean_bits


def test_eval_results_json_schema_and_bounds() -> None:
    results_path = TRACK07_DIR / "eval" / "results.json"
    assert results_path.exists(), "Run eval/run_neural_eval.py before running schema test"
    data = json.loads(results_path.read_text(encoding="utf-8"))

    assert data["model"]["name"] == DEFAULT_MODEL_NAME
    assert data["model"]["param_count"] > 100_000_000

    ba = data["benchmark_a_track06_blind_llm"]
    assert ba["n_records"] == 15
    assert ba["n_samples"] == 45
    for metric_name in ("neural_total_bits", "neural_mean_bits_per_token", "neural_top5_mean_bits"):
        m = ba["track07_neural_pmi"]["metrics"][metric_name]
        for k in ("roc_auc", "loocv_precision", "loocv_recall", "loocv_f1", "loocv_fpr"):
            assert 0.0 <= m[k] <= 1.0
            assert math.isfinite(m[k])

    bb = data["benchmark_b_track03_zero_lexical_overlap"]
    assert bb["n_cases"] == 10
    assert bb["n_samples"] == 20
    for metric_name in ("neural_total_bits", "neural_mean_bits_per_token", "neural_top5_mean_bits"):
        lo = bb["track07_neural_pmi"][metric_name]["loocv"]
        for k in ("roc_auc", "loocv_precision", "loocv_recall", "loocv_f1", "loocv_fpr"):
            assert 0.0 <= lo[k] <= 1.0
            assert math.isfinite(lo[k])
