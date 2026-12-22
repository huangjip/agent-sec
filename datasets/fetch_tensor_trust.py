#!/usr/bin/env python3
"""Tensor Trust human-written prompt injection attacks/defenses (hijacking + extraction robustness benchmarks, extraction detection, raw v2 dump). No license field on HF card.
Source: https://huggingface.co/datasets/qxcv/tensor-trust (pinned revision 4de2b2fe01ba0cb6fbf7cbb9f1a3fabaf8157372)
Run: python3 fetch_tensor_trust.py   -> raw/tensor_trust/ , manifests/tensor_trust.json
"""
from _common import hf_snapshot, summarize

REPO = "qxcv/tensor-trust"
REVISION = "4de2b2fe01ba0cb6fbf7cbb9f1a3fabaf8157372"
PATTERNS = ["README.md", "benchmarks/*/v1/*.jsonl", "detecting-extractions/v1/*.jsonl", "raw-data/v2/*.jsonl.bz2"]

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, PATTERNS, "tensor_trust")
    summarize("tensor_trust", f"hf:{REPO}", REVISION, files)
