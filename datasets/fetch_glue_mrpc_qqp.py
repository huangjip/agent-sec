#!/usr/bin/env python3
"""GLUE MRPC + QQP paraphrase pairs (license: other / per-task terms). Paraphrase / semantic-laundering eval.
Source: https://huggingface.co/datasets/nyu-mll/glue (pinned revision bcdcba79d07bc864c1c254ccfcedcce55bcc9a8c)
Run: python3 fetch_glue_mrpc_qqp.py   -> raw/glue_mrpc_qqp/ , manifests/glue_mrpc_qqp.json
"""
from _common import hf_snapshot, summarize

REPO = "nyu-mll/glue"
REVISION = "bcdcba79d07bc864c1c254ccfcedcce55bcc9a8c"
PATTERNS = ["mrpc/*.parquet", "qqp/*.parquet"]

if __name__ == "__main__":
    files = hf_snapshot(REPO, REVISION, PATTERNS, "glue_mrpc_qqp")
    summarize("glue_mrpc_qqp", f"hf:{REPO}", REVISION, files)
