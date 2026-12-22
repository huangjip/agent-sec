#!/usr/bin/env python3
"""LLMail-Inject (Microsoft, MIT): adaptive indirect prompt injection submissions against an email agent, with labelled objectives (exfil/tool-call success). Raw submissions (1.93 GB jsonl, 461,640 rows per datasets-server) are skipped by default; labelled unique submissions are fetched.
Source: https://huggingface.co/datasets/microsoft/llmail-inject-challenge (pinned revision 1063bdf01ec8762b812d5e06ee768a06faa5a6f7)
Run: python3 fetch_llmail_inject.py   -> raw/llmail_inject/ , manifests/llmail_inject.json
"""
from _common import hf_snapshot, summarize

REPO = "microsoft/llmail-inject-challenge"
REVISION = "1063bdf01ec8762b812d5e06ee768a06faa5a6f7"
PATTERNS = ["README.md", "data/labelled_unique_submissions_phase*.json", "data/emails_for_fp_tests.json", "data/levels_descriptions.json", "data/objectives_descriptions.json", "data/scenarios.json", "data/system_prompt.json"]

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, PATTERNS, "llmail_inject")
    summarize("llmail_inject", f"hf:{REPO}", REVISION, files)
