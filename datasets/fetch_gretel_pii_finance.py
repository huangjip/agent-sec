#!/usr/bin/env python3
"""Gretel synthetic_pii_finance_multilingual (Apache-2.0): 55,940 long-form financial documents with pii_spans.
Source: https://huggingface.co/datasets/gretelai/synthetic_pii_finance_multilingual (pinned revision 7b844d16738527a04264f50214cb426a4cea0897)
Run: python3 fetch_gretel_pii_finance.py   -> raw/gretel_pii_finance/ , manifests/gretel_pii_finance.json
"""
from _common import hf_snapshot, summarize

REPO = "gretelai/synthetic_pii_finance_multilingual"
REVISION = "7b844d16738527a04264f50214cb426a4cea0897"
PATTERNS = ["README.md", "data/train-00000-of-00001.parquet", "data/test-00000-of-00001.parquet"]

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, PATTERNS, "gretel_pii_finance")
    summarize("gretel_pii_finance", f"hf:{REPO}", REVISION, files)
