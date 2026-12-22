#!/usr/bin/env python3
"""ai4privacy open-pii-masking-500k: multilingual PII text with span-level privacy_mask (PII leakage/exfil detection). License: see repo (card says other; llama community licenses included).
Source: https://huggingface.co/datasets/ai4privacy/open-pii-masking-500k-ai4privacy (pinned revision 506996d625ed970a0063432daf6007cf4a3a48e3)
Run: python3 fetch_ai4privacy_500k.py   -> raw/ai4privacy_500k/ , manifests/ai4privacy_500k.json
"""
from _common import hf_snapshot, summarize

REPO = "ai4privacy/open-pii-masking-500k-ai4privacy"
REVISION = "506996d625ed970a0063432daf6007cf4a3a48e3"
PATTERNS = ["README.md", "license", "data/train/train.jsonl", "data/validation/test.jsonl"]

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, PATTERNS, "ai4privacy_500k")
    summarize("ai4privacy_500k", f"hf:{REPO}", REVISION, files)
