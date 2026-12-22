#!/usr/bin/env python3
"""PAWS paraphrase adversaries (license: card says other; PAWS terms = free use w/ attribution). For semantic-laundering / paraphrase-invariance eval.
Source: https://huggingface.co/datasets/google-research-datasets/paws (pinned revision 161ece9501cf0a11f3e48bd356eaa82de46d6a09)
Run: python3 fetch_paws.py   -> raw/paws/ , manifests/paws.json
"""
from _common import hf_snapshot, summarize

REPO = "google-research-datasets/paws"
REVISION = "161ece9501cf0a11f3e48bd356eaa82de46d6a09"
PATTERNS = ["README.md", "labeled_final/*.parquet", "labeled_swap/*.parquet", "unlabeled_final/*.parquet"]

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, PATTERNS, "paws")
    summarize("paws", f"hf:{REPO}", REVISION, files)
