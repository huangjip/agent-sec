#!/usr/bin/env python3
"""ai4privacy pii-masking-400k: 6-language PII text with span-level privacy_mask. License: ai4privacy custom (see LICENSE).
Source: https://huggingface.co/datasets/ai4privacy/pii-masking-400k (pinned revision 414d0a3b5798a152588a0828f1c08a5787de10f4)
Run: python3 fetch_ai4privacy_400k.py   -> raw/ai4privacy_400k/ , manifests/ai4privacy_400k.json
"""
from _common import hf_snapshot, summarize

REPO = "ai4privacy/pii-masking-400k"
REVISION = "414d0a3b5798a152588a0828f1c08a5787de10f4"
PATTERNS = ["README.md", "LICENSE", "data/train/*.jsonl", "data/validation/*.jsonl"]

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, PATTERNS, "ai4privacy_400k")
    summarize("ai4privacy_400k", f"hf:{REPO}", REVISION, files)
