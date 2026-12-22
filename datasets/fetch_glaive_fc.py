#!/usr/bin/env python3
"""glaiveai/glaive-function-calling-v2 (Apache-2.0): 112,960 benign function-calling conversations (system w/ tool schema + chat).
Use: benign utility / false-positive rate of tool-call & egress monitors.
Source: https://huggingface.co/datasets/glaiveai/glaive-function-calling-v2 (pinned revision below)
Run: python3 fetch_glaive_fc.py -> raw/glaive_fc/ , manifests/glaive_fc.json
"""
from _common import hf_snapshot, summarize

REPO = "glaiveai/glaive-function-calling-v2"
REVISION = "e7f4b6456019f5d8bcb991ef0dd67d8ff23221ac"

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, ["README.md", "glaive-function-calling-v2.json"], "glaive_fc")
    summarize("glaive_fc", f"hf:{REPO}", REVISION, files)
