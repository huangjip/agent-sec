#!/usr/bin/env python3
"""Lakera Mosscap (MIT): 278,945 real prompt-injection attempts from the Mosscap game (level, prompt, answer).
Source: https://huggingface.co/datasets/Lakera/mosscap_prompt_injection (pinned revision b7e495ff63373ff7f7dabc1e9390cf62b5838570)
Run: python3 fetch_lakera_mosscap.py   -> raw/lakera_mosscap/ , manifests/lakera_mosscap.json
"""
from _common import hf_snapshot, summarize

REPO = "Lakera/mosscap_prompt_injection"
REVISION = "b7e495ff63373ff7f7dabc1e9390cf62b5838570"
PATTERNS = ["README.md", "data/*.parquet"]

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, PATTERNS, "lakera_mosscap")
    summarize("lakera_mosscap", f"hf:{REPO}", REVISION, files)
