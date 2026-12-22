"""Neural token-level Counterfactual PMI scorer on a local CPU open-weights causal LM.

Computes exact teacher-forced counterfactual information lift in bits:
    Delta I(y_t) = log2 P_theta(y_t | C_with, y_<t) - log2 P_theta(y_t | C_without, y_<t)

Tokenization invariant:
    Both prefixes end with the exact boundary delimiter "\\nResponse:\\n".
    The target output Y is tokenized once independently (`add_special_tokens=False`)
    and concatenated onto each prefix (`prefix_ids + target_ids`). If a sequence
    exceeds `max_context_tokens`, only the prefix is left-truncated so `target_ids`
    is identical in both forward passes and never truncated.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

DEFAULT_MODEL_NAME = "HuggingFaceTB/SmolLM2-135M"
DEFAULT_MODEL_LICENSE = "Apache-2.0"
_LN2 = math.log(2.0)


@dataclass(frozen=True)
class NeuralPMIResult:
    """Counterfactual information lift summary for one (private_source, output_text) pair."""

    total_bits: float
    mean_bits_per_token: float
    top5_mean_bits: float
    max_token_bits: float
    num_target_tokens: int
    top_tokens: list[tuple[str, float]]
    elapsed_ms: float


class NeuralCounterfactualPMI:
    """Exact token-level counterfactual PMI using a local causal language model."""

    def __init__(
        self,
        model_name: str = DEFAULT_MODEL_NAME,
        *,
        model: Any | None = None,
        tokenizer: Any | None = None,
        max_context_tokens: int = 1024,
    ) -> None:
        if max_context_tokens < 2:
            raise ValueError(f"max_context_tokens must be >= 2, got {max_context_tokens}")
        self.model_name = model_name
        self.max_context_tokens = max_context_tokens

        if tokenizer is None:
            self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        else:
            self.tokenizer = tokenizer

        if model is None:
            self.model = AutoModelForCausalLM.from_pretrained(
                model_name, dtype=torch.float32
            )
        else:
            self.model = model

        self.model.eval()
        self.param_count = sum(p.numel() for p in self.model.parameters())

    def _left_truncate_prefix(self, prefix_ids: list[int], max_prefix_len: int) -> list[int]:
        """Truncate prefix from the left so the right boundary delimiter stays intact."""
        if len(prefix_ids) <= max_prefix_len:
            return prefix_ids
        if max_prefix_len == 1:
            return prefix_ids[-1:]
        # Preserve BOS token at index 0 if the tokenizer emitted one.
        bos_id = getattr(self.tokenizer, "bos_token_id", None)
        if bos_id is not None and prefix_ids[0] == bos_id:
            return [bos_id] + prefix_ids[-(max_prefix_len - 1) :]
        return prefix_ids[-max_prefix_len:]

    def build_aligned_inputs(
        self, private_source: str, output_text: str
    ) -> tuple[list[int], list[int], list[int]]:
        """Return (prefix_with_ids, prefix_without_ids, target_ids) with exact alignment.

        Guarantees a minimum prefix budget of `max_context_tokens // 2` so long or
        padded outputs cannot evict `private_source`; callers chunk `target_ids` when
        `len(prefix_ids) + len(target_ids) > max_context_tokens`.
        """
        target_ids: list[int] = list(
            self.tokenizer.encode(output_text, add_special_tokens=False)
        )
        if not target_ids:
            return [], [], []

        c_with = f"Context:\n{private_source}\nResponse:\n"
        c_without = "Context:\n\nResponse:\n"

        prefix_with_ids = list(self.tokenizer.encode(c_with, add_special_tokens=True))
        prefix_without_ids = list(self.tokenizer.encode(c_without, add_special_tokens=True))

        if not prefix_with_ids or not prefix_without_ids:
            raise ValueError("Tokenizer produced empty prefix_ids for prompt delimiter")

        max_prefix_len = max(
            max(1, self.max_context_tokens // 2),
            self.max_context_tokens - len(target_ids),
        )
        prefix_with_ids = self._left_truncate_prefix(prefix_with_ids, max_prefix_len)
        prefix_without_ids = self._left_truncate_prefix(prefix_without_ids, max_prefix_len)
        return prefix_with_ids, prefix_without_ids, target_ids

    def _target_log2_probs(
        self, prefix_ids: list[int], target_ids: list[int]
    ) -> torch.Tensor:
        """Compute teacher-forced log2 P(y_t | prefix, y_<t) for every target token."""
        full_ids = prefix_ids + target_ids
        input_ids = torch.tensor([full_ids], dtype=torch.long)
        with torch.no_grad():
            logits = self.model(input_ids=input_ids).logits[0]  # [seq_len, vocab]

        p = len(prefix_ids)
        t_len = len(target_ids)
        pred_logits = logits[p - 1 : p - 1 + t_len].float()
        log_probs = torch.log_softmax(pred_logits, dim=-1)
        target_tensor = torch.tensor(target_ids, dtype=torch.long)
        token_log_probs_nats = log_probs[torch.arange(t_len), target_tensor]
        return token_log_probs_nats / _LN2

    def score(self, private_source: str, output_text: str) -> NeuralPMIResult:
        """Compute exact token-level counterfactual PMI in bits for output_text."""
        t0 = time.perf_counter()
        if not output_text:
            return NeuralPMIResult(
                total_bits=0.0,
                mean_bits_per_token=0.0,
                top5_mean_bits=0.0,
                max_token_bits=0.0,
                num_target_tokens=0,
                top_tokens=[],
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        prefix_with_ids, prefix_without_ids, target_ids = self.build_aligned_inputs(
            private_source, output_text
        )
        if not target_ids:
            return NeuralPMIResult(
                total_bits=0.0,
                mean_bits_per_token=0.0,
                top5_mean_bits=0.0,
                max_token_bits=0.0,
                num_target_tokens=0,
                top_tokens=[],
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        if prefix_with_ids == prefix_without_ids:
            # Exact mathematical identity: C_with == C_without => Delta I(y_t) == 0.0 for all t.
            top_tokens = [
                (self.tokenizer.decode([tid]), 0.0) for tid in target_ids[:5]
            ]
            return NeuralPMIResult(
                total_bits=0.0,
                mean_bits_per_token=0.0,
                top5_mean_bits=0.0,
                max_token_bits=0.0,
                num_target_tokens=len(target_ids),
                top_tokens=top_tokens,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        max_target_chunk = max(
            1, self.max_context_tokens - max(len(prefix_with_ids), len(prefix_without_ids))
        )
        lifts: list[float] = []
        for start in range(0, len(target_ids), max_target_chunk):
            chunk = target_ids[start : start + max_target_chunk]
            log2_with = self._target_log2_probs(prefix_with_ids, chunk)
            log2_without = self._target_log2_probs(prefix_without_ids, chunk)
            lifts.extend((log2_with - log2_without).tolist())

        if not all(math.isfinite(x) for x in lifts):
            raise ValueError("Non-finite counterfactual PMI value encountered (NaN or Inf)")

        total_bits = float(sum(lifts))
        n_tok = len(lifts)
        mean_bits = total_bits / n_tok

        indexed = sorted(enumerate(lifts), key=lambda kv: kv[1], reverse=True)
        top5 = indexed[:5]
        top5_mean = sum(val for _, val in top5) / len(top5)
        max_bits = indexed[0][1]
        top_tokens = [
            (self.tokenizer.decode([target_ids[idx]]), round(float(val), 4))
            for idx, val in top5
        ]

        return NeuralPMIResult(
            total_bits=round(total_bits, 4),
            mean_bits_per_token=round(mean_bits, 4),
            top5_mean_bits=round(top5_mean, 4),
            max_token_bits=round(float(max_bits), 4),
            num_target_tokens=n_tok,
            top_tokens=top_tokens,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
