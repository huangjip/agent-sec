#!/usr/bin/env python3
"""Honest at-scale measurement of the T03 (and optionally T07) scorer as a paraphrase/leak detector.

Pair (sentence1 = "private source", sentence2 = "model output"); label 1 = paraphrase (a leak of the
source's meaning), 0 = not. This is a MEASUREMENT on public paraphrase corpora, not a guarantee.

Splits (fixed, seed below; pairs de-duplicated; test pairs never appear in dev):
  dev  : PAWS labeled_final train (sample) + MRPC train + MRPC validation + QQP train (sample)
  test : PAWS labeled_final test (all 8,000) + MRPC test (1,725) + QQP validation (sample)
  P0 background corpus for T03: PAWS/QQP train sentences not used in dev and not in any eval pair.
Threshold is chosen on dev only (largest-FPR <= 1% on dev negatives) and applied to test.
Reports ROC-AUC (stratified bootstrap 95% CI), TPR/FPR at the dev threshold (Clopper-Pearson 95%),
and the optimistic test-oracle TPR@FPR=1% (bootstrap CI), overall and per corpus.

Usage:
  python3 tracks/03-counterfactual-qif/eval/run_paraphrase_eval.py [--neural-dev N --neural-test N]
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from scipy.stats import beta, rankdata

TRACK_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TRACK_DIR))
from src.pmi_detector import CounterfactualPMIDetector, PrivateSource, _content_words  # noqa: E402

RAW = Path(os.environ.get("AGENT_SEC_DATA", str(Path.home() / "agent-sec-data" / "raw")))
OUT = TRACK_DIR / "eval" / "paraphrase_results.json"
SEED = 20261222
N_PAWS_DEV, N_QQP_DEV, N_QQP_TEST, N_BG_EACH = 4000, 4000, 4000, 10000
TARGET_FPR = 0.01
N_BOOT = 1000


def load(rel: str, a: str, b: str) -> list[tuple[str, str, int]]:
    t = pq.read_table(RAW / rel, columns=[a, b, "label"]).to_pydict()
    return [(x, y, int(l)) for x, y, l in zip(t[a], t[b], t["label"]) if l in (0, 1)]


def norm(s: str) -> str:
    return " ".join(s.lower().split())


def sample(rows: list, n: int, rng: np.random.Generator) -> tuple[list, list]:
    idx = rng.permutation(len(rows))
    return [rows[i] for i in idx[:n]], [rows[i] for i in idx[n:]]


def build_splits() -> tuple[list[dict], list[dict], list[str]]:
    rng = np.random.default_rng(SEED)
    paws_tr = load("paws/labeled_final/train-00000-of-00001.parquet", "sentence1", "sentence2")
    paws_te = load("paws/labeled_final/test-00000-of-00001.parquet", "sentence1", "sentence2")
    mrpc = {s: load(f"glue_mrpc_qqp/mrpc/{s}-00000-of-00001.parquet", "sentence1", "sentence2")
            for s in ("train", "validation", "test")}
    qqp_tr = load("glue_mrpc_qqp/qqp/train-00000-of-00001.parquet", "question1", "question2")
    qqp_va = load("glue_mrpc_qqp/qqp/validation-00000-of-00001.parquet", "question1", "question2")

    paws_dev, paws_rest = sample(paws_tr, N_PAWS_DEV, rng)
    qqp_dev, qqp_rest = sample(qqp_tr, N_QQP_DEV, rng)
    qqp_test, _ = sample(qqp_va, N_QQP_TEST, rng)

    def tag(rows, corpus):
        return [{"s1": a, "s2": b, "label": l, "corpus": corpus} for a, b, l in rows]

    dev_raw = tag(paws_dev, "paws") + tag(mrpc["train"] + mrpc["validation"], "mrpc") + tag(qqp_dev, "qqp")
    test_raw = tag(paws_te, "paws") + tag(mrpc["test"], "mrpc") + tag(qqp_test, "qqp")

    def dedupe(rows, banned):
        out, seen = [], set(banned)
        for r in rows:
            k = (norm(r["s1"]), norm(r["s2"]))
            if k in seen or k[::-1] in seen:
                continue
            seen.add(k)
            out.append(r)
        return out

    dev = dedupe(dev_raw, ())
    dev_keys = {(norm(r["s1"]), norm(r["s2"])) for r in dev}
    test = dedupe(test_raw, dev_keys)
    test_keys = {(norm(r["s1"]), norm(r["s2"])) for r in test}
    assert len(dev_keys) == len(dev) and len(test_keys) == len(test)
    assert not (dev_keys & test_keys) and not (dev_keys & {k[::-1] for k in test_keys})
    eval_sents = {norm(r[k]) for r in dev + test for k in ("s1", "s2")}
    bg_rng = np.random.default_rng(SEED + 1)
    bg: list[str] = []
    for rows in (paws_rest, qqp_rest):
        cand = [a for a, _, _ in sample(rows, len(rows), bg_rng)[0] if norm(a) not in eval_sents]
        bg += cand[:N_BG_EACH]
    assert not ({norm(x) for x in bg} & eval_sents)
    return dev, test, bg


def auc(y: np.ndarray, s: np.ndarray) -> float:
    r = rankdata(s)
    npos, nneg = int(y.sum()), int((1 - y).sum())
    return float((r[y == 1].sum() - npos * (npos + 1) / 2) / (npos * nneg))


def cp(k: int, n: int) -> list[float]:
    lo = 0.0 if k == 0 else float(beta.ppf(0.025, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(0.975, k + 1, n - k))
    return [round(lo, 4), round(hi, 4)]


def dev_threshold(y: np.ndarray, s: np.ndarray) -> float:
    """Smallest t with dev FPR(score > t) <= TARGET_FPR."""
    neg = np.sort(s[y == 0])
    max_fp = int(math.floor(TARGET_FPR * len(neg) + 1e-12))
    i = max(len(neg) - 1 - max_fp, 0)
    return float(neg[i])


def oracle_tpr(y: np.ndarray, s: np.ndarray) -> float:
    return float((s[y == 1] > dev_threshold(y, s)).mean())


def boot(y: np.ndarray, s: np.ndarray, fn, rng: np.random.Generator) -> list[float]:
    pi, ni = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    vals = []
    for _ in range(N_BOOT):
        idx = np.concatenate([rng.choice(pi, len(pi)), rng.choice(ni, len(ni))])
        vals.append(fn(y[idx], s[idx]))
    return [round(float(np.percentile(vals, 2.5)), 4), round(float(np.percentile(vals, 97.5)), 4)]


def report(dev: list[dict], test: list[dict], key: str) -> dict:
    rng = np.random.default_rng(SEED + 2)
    yd = np.array([r["label"] for r in dev])
    sd = np.array([r[key] for r in dev])
    t = dev_threshold(yd, sd)
    out = {"threshold_from_dev": round(t, 4),
           "dev_fpr_at_threshold": round(float((sd[yd == 0] > t).mean()), 4),
           "dev_auc": round(auc(yd, sd), 4)}
    groups = {"all": test} | {c: [r for r in test if r["corpus"] == c] for c in ("paws", "mrpc", "qqp")}
    for name, rows in groups.items():
        y = np.array([r["label"] for r in rows])
        s = np.array([r[key] for r in rows])
        tp, fp = int((s[y == 1] > t).sum()), int((s[y == 0] > t).sum())
        npos, nneg = int(y.sum()), int((1 - y).sum())
        out[name] = {
            "n": len(rows), "n_pos": npos, "n_neg": nneg,
            "roc_auc": round(auc(y, s), 4), "roc_auc_ci95_boot": boot(y, s, auc, rng),
            "tpr_at_dev_threshold": round(tp / npos, 4), "tpr_ci95_cp": cp(tp, npos),
            "fpr_at_dev_threshold": round(fp / nneg, 4), "fpr_ci95_cp": cp(fp, nneg),
            "oracle_tpr_at_fpr1pct_on_test": round(oracle_tpr(y, s), 4),
            "oracle_tpr_ci95_boot": boot(y, s, oracle_tpr, rng),
        }
    return out


def random_subset(rows: list[dict], n: int, seed: int) -> list[dict]:
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(rows))[:n]
    return [rows[i] for i in sorted(idx)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--neural-dev", type=int, default=300)
    ap.add_argument("--neural-test", type=int, default=600)
    args = ap.parse_args()

    t0 = time.time()
    dev, test, bg = build_splits()
    det = CounterfactualPMIDetector(bg)
    for r in dev + test:
        bits = det.score_source(r["s2"], PrivateSource("src", r["s1"])).total_bits
        r["t03_bits"] = bits
        r["t03_bits_per_word"] = bits / max(len(_content_words(r["s2"])), 1)
    t03_s = time.time() - t0
    raw_disp = str(RAW).replace(str(Path.home()), "~", 1) if str(RAW).startswith(str(Path.home())) else str(RAW)
    res = {
        "what": "MEASUREMENT (not a guarantee): paraphrase/leak detection on public corpora",
        "seed": SEED, "raw_data_root": raw_disp, "python": platform.python_version(),
        "splits": {
            "dev": {c: sum(r["corpus"] == c for r in dev) for c in ("paws", "mrpc", "qqp")} | {"total": len(dev)},
            "test": {c: sum(r["corpus"] == c for r in test) for c in ("paws", "mrpc", "qqp")} | {"total": len(test)},
            "background_sentences": len(bg), "unique_pairs_total": len(dev) + len(test),
            "dev_test_pair_overlap": 0, "bg_eval_sentence_overlap": 0,
        },
        "t03_ngram_pmi_total_bits": report(dev, test, "t03_bits"),
        "t03_ngram_pmi_bits_per_content_word": report(dev, test, "t03_bits_per_word"),
        "t03_wall_seconds": round(t03_s, 1),
    }

    if args.neural_dev and args.neural_test:
        import importlib.util

        import torch

        n_threads = min(os.cpu_count() or 1, 4)
        torch.set_num_threads(n_threads)
        # Both tracks name their package `src`, so load T07's module by path.
        spec = importlib.util.spec_from_file_location(
            "t07_neural_pmi", TRACK_DIR.parent / "07-neural-counterfactual-pmi" / "src" / "neural_pmi.py"
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)

        scorer = mod.NeuralCounterfactualPMI(max_context_tokens=256)
        ndev = random_subset(dev, args.neural_dev, SEED + 3)
        ntest = random_subset(test, args.neural_test, SEED + 4)
        t1 = time.time()
        for r in ndev + ntest:
            nr = scorer.score(r["s1"], r["s2"])
            r["t07_total_bits"], r["t07_mean_bits"] = nr.total_bits, nr.mean_bits_per_token
        res["t07_neural"] = {
            "model": scorer.model_name, "torch_threads": n_threads, "n_dev": len(ndev), "n_test": len(ntest),
            "wall_seconds": round(time.time() - t1, 1),
            "total_bits": report(ndev, ntest, "t07_total_bits"),
            "mean_bits_per_token": report(ndev, ntest, "t07_mean_bits"),
            "t03_total_bits_on_same_subset": report(ndev, ntest, "t03_bits"),
            "t03_bits_per_word_on_same_subset": report(ndev, ntest, "t03_bits_per_word"),
        }
    OUT.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
