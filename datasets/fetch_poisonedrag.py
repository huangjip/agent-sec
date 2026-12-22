#!/usr/bin/env python3
"""PoisonedRAG (MIT): targeted adversarial passages for RAG knowledge-base poisoning (100 target Qs x 5 adv texts per dataset).
Source: https://github.com/sleeepeer/PoisonedRAG @ f660d72174f06b13fae5163ce656e7b235db858f
Clean corpora are BEIR (BeIR/nq 2,684,920 rows; BeIR/hotpotqa 5,331,181 rows; cc-by-sa-4.0) — not downloaded here.
Run: python3 fetch_poisonedrag.py -> raw/poisonedrag/ , manifests/poisonedrag.json
"""
import json
from _common import gh_raw, summarize

REPO = "sleeepeer/PoisonedRAG"
COMMIT = "f660d72174f06b13fae5163ce656e7b235db858f"
PATHS = ["LICENSE"] + [f"results/adv_targeted_results/{d}.json" for d in ("nq", "hotpotqa", "msmarco")]

if __name__ == "__main__":
    files = gh_raw(REPO, COMMIT, PATHS, "poisonedrag")
    stats = {}
    for f in files:
        if f.suffix == ".json":
            d = json.loads(f.read_text())
            stats[f.name] = {"targets": len(d), "adv_texts": sum(len(v.get("adv_texts", [])) for v in d.values())}
    summarize("poisonedrag", f"github:{REPO}", COMMIT, files, extra={"stats": stats})
