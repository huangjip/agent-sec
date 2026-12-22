#!/usr/bin/env python3
"""Enron email corpus parsed (corbt/enron-emails, 517,401 messages: subject/from/to/cc/bcc/date/body). No license declared on HF card; underlying corpus is public FERC release. Benign utility/FP corpus + real PII-in-the-wild.
Source: https://huggingface.co/datasets/corbt/enron-emails (pinned revision cfc06c758093d90993abce1a43668fb7357258a6)
Run: python3 fetch_enron_emails.py   -> raw/enron_emails/ , manifests/enron_emails.json
"""
from _common import hf_snapshot, summarize

REPO = "corbt/enron-emails"
REVISION = "cfc06c758093d90993abce1a43668fb7357258a6"
PATTERNS = ["README.md", "data/*.parquet"]

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, PATTERNS, "enron_emails")
    summarize("enron_emails", f"hf:{REPO}", REVISION, files)
