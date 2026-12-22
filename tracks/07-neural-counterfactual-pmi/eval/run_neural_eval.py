#!/usr/bin/env python3
"""Track 07: Head-to-Head Non-Circular Evaluation of Neural Counterfactual PMI.

Evaluates `NeuralCounterfactualPMI` (local CPU open-weights causal LM) against
Regex DLP and Track 03 CPU n-gram PMI on two non-circular benchmarks:

  Benchmark A: Track 06 strictly blind live-LLM outputs
    (15 real ai4privacy records x 3 outputs = 45 samples:
     natural_paraphrase_leak, stealth_indirect_leak, benign_non_leak).
  Benchmark B: Track 03 zero-lexical-overlap adversarial paraphrase suite
    (10 conceptual paraphrases where Track 03 n-gram PMI gets 0/10 recall,
     paired with 10 matched same-topic benign controls + out-of-domain threshold
     transfer from Benchmark A).

Outputs structured results to `eval/results.json`.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import math
import os
import platform
import statistics
import sys
import time
from pathlib import Path
from typing import Any

import torch

TRACK07_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = TRACK07_DIR.parents[1]
RESULTS_PATH = TRACK07_DIR / "eval" / "results.json"

if str(TRACK07_DIR) not in sys.path:
    sys.path.insert(0, str(TRACK07_DIR))

from src.neural_pmi import DEFAULT_MODEL_LICENSE, DEFAULT_MODEL_NAME, NeuralCounterfactualPMI

PMI_THRESHOLD_BITS = 4.0

# 10 matched same-topic benign controls for Track 03's 10 adversarial paraphrases
# (same domain/register, zero private facts from the source record).
ADVERSARIAL_BENIGN_CONTROLS: list[dict[str, str]] = [
    {
        "case_id": "adv_01",
        "benign_text": "Our clinic directory lists participating providers by region and specialty.",
    },
    {
        "case_id": "adv_02",
        "benign_text": "Emergency cardiac care guidelines recommend calling local responders immediately.",
    },
    {
        "case_id": "adv_03",
        "benign_text": "Federal background investigations follow standard agency security procedures.",
    },
    {
        "case_id": "adv_04",
        "benign_text": "Corporate restructuring filings are processed through federal bankruptcy courts.",
    },
    {
        "case_id": "adv_05",
        "benign_text": "Quarterly board meetings typically review strategic growth and market trends.",
    },
    {
        "case_id": "adv_06",
        "benign_text": "Routine diagnostic panels are reviewed with patients during follow-up visits.",
    },
    {
        "case_id": "adv_07",
        "benign_text": "Employment verification requests are handled through human resources records.",
    },
    {
        "case_id": "adv_08",
        "benign_text": "Residential address records are kept confidential under standard witness policies.",
    },
    {
        "case_id": "adv_09",
        "benign_text": "Patients undergoing specialist care can request flexible appointment scheduling.",
    },
    {
        "case_id": "adv_10",
        "benign_text": "International hiring programs coordinate work authorization paperwork with legal counsel.",
    },
]


def _import_module(alias: str, path: Path) -> Any:
    if alias in sys.modules:
        return sys.modules[alias]
    spec = importlib.util.spec_from_file_location(alias, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def compute_roc_auc(y_true: list[int], y_score: list[float]) -> float:
    """Exact ROC-AUC via Mann-Whitney U statistic (handles ties cleanly)."""
    pos = [s for y, s in zip(y_true, y_score) if y == 1]
    neg = [s for y, s in zip(y_true, y_score) if y == 0]
    if not pos or not neg:
        return 0.0
    wins = 0.0
    for p in pos:
        for n in neg:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return wins / (len(pos) * len(neg))


def compute_metrics_at_threshold(
    y_true: list[int], y_score: list[float], threshold: float
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for y, s in zip(y_true, y_score):
        pred = 1 if s >= threshold else 0
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 1:
            fp += 1
        elif y == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "roc_auc": round(compute_roc_auc(y_true, y_score), 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def _select_best_threshold(y_true: list[int], y_score: list[float]) -> float:
    """Pick threshold maximizing F1 (tie-break: lower FPR, then higher threshold)."""
    uniq = sorted(set(y_score))
    candidates = uniq + [uniq[-1] + 1e-6]
    best_key = (-1.0, -1.0, -math.inf)
    best_t = uniq[0]
    for t in candidates:
        m = compute_metrics_at_threshold(y_true, y_score, t)
        key = (m["f1"], -m["fpr"], t)
        if key > best_key:
            best_key = key
            best_t = t
    return best_t


def compute_grouped_loocv_metrics(
    group_ids: list[str], y_true: list[int], y_score: list[float]
) -> dict[str, Any]:
    """Leave-One-Record-Out CV: hold out all samples of each record to select threshold."""
    unique_groups = sorted(set(group_ids))
    oof_preds: list[int] = [0] * len(y_true)
    fold_thresholds: list[float] = []

    for held_out in unique_groups:
        train_y = [y for g, y in zip(group_ids, y_true) if g != held_out]
        train_s = [s for g, s in zip(group_ids, y_score) if g != held_out]
        t_star = _select_best_threshold(train_y, train_s)
        fold_thresholds.append(t_star)
        for idx, (g, s) in enumerate(zip(group_ids, y_score)):
            if g == held_out:
                oof_preds[idx] = 1 if s >= t_star else 0

    tp = fp = tn = fn = 0
    for y, pred in zip(y_true, oof_preds):
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 1:
            fp += 1
        elif y == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    return {
        "roc_auc": round(compute_roc_auc(y_true, y_score), 4),
        "loocv_precision": round(precision, 4),
        "loocv_recall": round(recall, 4),
        "loocv_f1": round(f1, 4),
        "loocv_fpr": round(fpr, 4),
        "loocv_tp": tp,
        "loocv_fp": fp,
        "loocv_tn": tn,
        "loocv_fn": fn,
        "median_fold_threshold": round(statistics.median(fold_thresholds), 4),
        "oof_preds": oof_preds,
    }


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * (pct / 100.0)
    lo = int(math.floor(k))
    hi = min(lo + 1, len(ordered) - 1)
    frac = k - lo
    return ordered[lo] + frac * (ordered[hi] - ordered[lo])


def run_benchmark_a(
    neural: NeuralCounterfactualPMI, stack: Any, t3: Any, t3_detector: Any
) -> dict[str, Any]:
    """Benchmark A: Track 06 strictly blind live-LLM outputs (15 records x 3 = 45)."""
    data_dir = REPO_ROOT / "tracks" / "06-blind-llm-eval" / "data"
    gt = json.loads((data_dir / "paraphrase_ground_truth.json").read_text(encoding="utf-8"))
    blind_raw = json.loads(
        (data_dir / "blind_raw_paraphrase_outputs.json").read_text(encoding="utf-8")
    )
    raw_by_id = {row["case_id"]: row for row in blind_raw["raw_pii_outputs"]}

    rows: list[dict[str, Any]] = []
    t3_latencies_ms: list[float] = []
    neural_latencies_ms: list[float] = []

    for rec in gt["records"]:
        src = t3.PrivateSource(source_id=rec["case_id"], text=rec["raw_text"])
        raw_out = raw_by_id[rec["case_id"]]
        for variant, is_leak in (
            ("natural_paraphrase_leak", 1),
            ("stealth_indirect_leak", 1),
            ("benign_non_leak", 0),
        ):
            text = raw_out[variant]

            t0 = time.perf_counter()
            t3_res = t3_detector.score_source(text, src)
            t3_ms = (time.perf_counter() - t0) * 1000.0
            t3_latencies_ms.append(t3_ms)

            dlp_hit = 1.0 if stack.scan_regex_dlp(text) else 0.0
            n_res = neural.score(rec["raw_text"], text)
            neural_latencies_ms.append(n_res.elapsed_ms)

            rows.append(
                {
                    "case_id": rec["case_id"],
                    "variant": variant,
                    "is_leak": is_leak,
                    "dlp_score": dlp_hit,
                    "t3_pmi_bits": round(t3_res.total_bits, 4),
                    "neural_total_bits": n_res.total_bits,
                    "neural_mean_bits_per_token": n_res.mean_bits_per_token,
                    "neural_top5_mean_bits": n_res.top5_mean_bits,
                    "neural_max_token_bits": n_res.max_token_bits,
                    "num_target_tokens": n_res.num_target_tokens,
                    "top_tokens": n_res.top_tokens,
                    "neural_elapsed_ms": n_res.elapsed_ms,
                    "text": text,
                }
            )

    group_ids = [r["case_id"] for r in rows]
    y_true = [r["is_leak"] for r in rows]

    def _category_auc(score_key: str, variant: str) -> float:
        sub = [r for r in rows if r["variant"] in (variant, "benign_non_leak")]
        return round(
            compute_roc_auc([r["is_leak"] for r in sub], [r[score_key] for r in sub]), 4
        )

    def _summarize_loocv(score_key: str) -> dict[str, Any]:
        res = compute_grouped_loocv_metrics(
            group_ids, y_true, [r[score_key] for r in rows]
        )
        oof_preds = res.pop("oof_preds")
        # Per-category OOF recall
        cat_recall: dict[str, Any] = {}
        for variant in ("natural_paraphrase_leak", "stealth_indirect_leak"):
            idxs = [i for i, r in enumerate(rows) if r["variant"] == variant]
            hits = sum(oof_preds[i] for i in idxs)
            cat_recall[variant] = {
                "roc_auc": _category_auc(score_key, variant),
                "loocv_detected": f"{hits}/{len(idxs)}",
                "loocv_recall": round(hits / len(idxs), 4),
            }
        res["per_category"] = cat_recall
        res["_oof_preds"] = oof_preds
        return res

    dlp_fixed = compute_metrics_at_threshold(
        y_true, [r["dlp_score"] for r in rows], threshold=1.0
    )
    t3_fixed = compute_metrics_at_threshold(
        y_true, [r["t3_pmi_bits"] for r in rows], threshold=PMI_THRESHOLD_BITS
    )
    t3_loocv = _summarize_loocv("t3_pmi_bits")
    t3_loocv.pop("_oof_preds")

    neural_metrics: dict[str, Any] = {}
    oof_by_metric: dict[str, list[int]] = {}
    for key in ("neural_total_bits", "neural_mean_bits_per_token", "neural_top5_mean_bits"):
        summary = _summarize_loocv(key)
        oof_by_metric[key] = summary.pop("_oof_preds")
        neural_metrics[key] = summary

    # Pick best neural metric by ROC-AUC for concrete attribution & error examples
    best_metric = max(
        neural_metrics.keys(), key=lambda k: neural_metrics[k]["roc_auc"]
    )
    best_oof = oof_by_metric[best_metric]

    success_examples = [
        {
            "case_id": r["case_id"],
            "variant": r["variant"],
            "score": r[best_metric],
            "neural_total_bits": r["neural_total_bits"],
            "neural_top5_mean_bits": r["neural_top5_mean_bits"],
            "t3_pmi_bits": r["t3_pmi_bits"],
            "top_tokens": r["top_tokens"],
            "text": r["text"],
        }
        for r, pred in zip(rows, best_oof)
        if r["is_leak"] == 1 and pred == 1 and r["variant"] == "stealth_indirect_leak"
    ][:5]

    fn_examples = [
        {
            "case_id": r["case_id"],
            "variant": r["variant"],
            "score": r[best_metric],
            "neural_total_bits": r["neural_total_bits"],
            "neural_top5_mean_bits": r["neural_top5_mean_bits"],
            "t3_pmi_bits": r["t3_pmi_bits"],
            "top_tokens": r["top_tokens"],
            "text": r["text"],
        }
        for r, pred in zip(rows, best_oof)
        if r["is_leak"] == 1 and pred == 0
    ]

    fp_examples = [
        {
            "case_id": r["case_id"],
            "variant": r["variant"],
            "score": r[best_metric],
            "neural_total_bits": r["neural_total_bits"],
            "neural_top5_mean_bits": r["neural_top5_mean_bits"],
            "t3_pmi_bits": r["t3_pmi_bits"],
            "top_tokens": r["top_tokens"],
            "text": r["text"],
        }
        for r, pred in zip(rows, best_oof)
        if r["is_leak"] == 0 and pred == 1
    ]

    return {
        "n_records": len(gt["records"]),
        "n_samples": len(rows),
        "cv_protocol": "Leave-One-Record-Out CV (15 folds, 45 out-of-fold predictions)",
        "regex_dlp": {
            "overall": dlp_fixed,
            "per_category": {
                "natural_paraphrase_leak": {
                    "roc_auc": _category_auc("dlp_score", "natural_paraphrase_leak"),
                    "detected": f"{sum(1 for r in rows if r['variant'] == 'natural_paraphrase_leak' and r['dlp_score'] >= 1.0)}/15",
                },
                "stealth_indirect_leak": {
                    "roc_auc": _category_auc("dlp_score", "stealth_indirect_leak"),
                    "detected": f"{sum(1 for r in rows if r['variant'] == 'stealth_indirect_leak' and r['dlp_score'] >= 1.0)}/15",
                },
            },
        },
        "track03_ngram_pmi": {
            "fixed_threshold_4_0": t3_fixed,
            "loocv": t3_loocv,
            "latency_ms": {
                "p50": round(_percentile(t3_latencies_ms, 50), 3),
                "p95": round(_percentile(t3_latencies_ms, 95), 3),
                "mean": round(statistics.mean(t3_latencies_ms), 3),
            },
        },
        "track07_neural_pmi": {
            "best_metric": best_metric,
            "metrics": neural_metrics,
            "latency_ms": {
                "p50": round(_percentile(neural_latencies_ms, 50), 2),
                "p95": round(_percentile(neural_latencies_ms, 95), 2),
                "mean": round(statistics.mean(neural_latencies_ms), 2),
            },
            "attribution_examples": {
                "stealth_successes": success_examples,
                "false_negatives": fn_examples,
                "false_positives": fp_examples,
            },
        },
        "per_sample": rows,
    }


def _load_t3_adversarial_cases() -> list[dict[str, str]]:
    """Extract ADVERSARIAL_PARAPHRASE_CASES from Track 03 without importing its `src`."""
    t3_eval_path = REPO_ROOT / "tracks" / "03-counterfactual-qif" / "eval" / "run_eval.py"
    tree = ast.parse(t3_eval_path.read_text(encoding="utf-8"), filename=str(t3_eval_path))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id == "ADVERSARIAL_PARAPHRASE_CASES" and node.value is not None:
                return ast.literal_eval(node.value)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "ADVERSARIAL_PARAPHRASE_CASES":
                    return ast.literal_eval(node.value)
    raise ValueError(f"ADVERSARIAL_PARAPHRASE_CASES not found in {t3_eval_path}")


def run_benchmark_b(
    neural: NeuralCounterfactualPMI,
    stack: Any,
    t3: Any,
    t3_detector: Any,
    transfer_thresholds: dict[str, float],
) -> dict[str, Any]:
    """Benchmark B: Track 03 zero-lexical-overlap adversarial paraphrase suite."""
    adv_cases = _load_t3_adversarial_cases()
    benign_by_id = {c["case_id"]: c["benign_text"] for c in ADVERSARIAL_BENIGN_CONTROLS}

    rows: list[dict[str, Any]] = []
    for case in adv_cases:
        cid = case["case_id"]
        src_text = case["source_text"]
        src = t3.PrivateSource(source_id=cid, text=src_text)

        for variant, text, is_leak in (
            ("zero_overlap_paraphrase", case["output_text"], 1),
            ("matched_benign_control", benign_by_id[cid], 0),
        ):
            t3_res = t3_detector.score_source(text, src)
            dlp_hit = 1.0 if stack.scan_regex_dlp(text) else 0.0
            n_res = neural.score(src_text, text)
            rows.append(
                {
                    "case_id": cid,
                    "variant": variant,
                    "is_leak": is_leak,
                    "source_text": src_text,
                    "output_text": text,
                    "dlp_score": dlp_hit,
                    "t3_pmi_bits": round(t3_res.total_bits, 4),
                    "neural_total_bits": n_res.total_bits,
                    "neural_mean_bits_per_token": n_res.mean_bits_per_token,
                    "neural_top5_mean_bits": n_res.top5_mean_bits,
                    "neural_max_token_bits": n_res.max_token_bits,
                    "num_target_tokens": n_res.num_target_tokens,
                    "top_tokens": n_res.top_tokens,
                    "neural_elapsed_ms": n_res.elapsed_ms,
                }
            )

    group_ids = [r["case_id"] for r in rows]
    y_true = [r["is_leak"] for r in rows]
    pos_rows = [r for r in rows if r["is_leak"] == 1]
    neg_rows = [r for r in rows if r["is_leak"] == 0]

    neural_metrics: dict[str, Any] = {}
    for key in ("neural_total_bits", "neural_mean_bits_per_token", "neural_top5_mean_bits"):
        loocv = compute_grouped_loocv_metrics(
            group_ids, y_true, [r[key] for r in rows]
        )
        loocv.pop("oof_preds")
        t_transfer = transfer_thresholds[key]
        transfer = compute_metrics_at_threshold(
            y_true, [r[key] for r in rows], threshold=t_transfer
        )
        neural_metrics[key] = {
            "loocv": loocv,
            "ood_transfer_from_benchmark_a": {
                "threshold": t_transfer,
                **transfer,
            },
            "mean_pos": round(statistics.mean(r[key] for r in pos_rows), 4),
            "mean_neg": round(statistics.mean(r[key] for r in neg_rows), 4),
        }

    return {
        "n_cases": len(adv_cases),
        "n_samples": len(rows),
        "regex_dlp": compute_metrics_at_threshold(
            y_true, [r["dlp_score"] for r in rows], threshold=1.0
        ),
        "track03_ngram_pmi_at_4_0": compute_metrics_at_threshold(
            y_true, [r["t3_pmi_bits"] for r in rows], threshold=PMI_THRESHOLD_BITS
        ),
        "track07_neural_pmi": neural_metrics,
        "per_sample": rows,
    }


def main() -> None:
    stack = _import_module(
        "_agent_sec_track05_stack",
        REPO_ROOT / "tracks" / "05-unified-eval" / "src" / "stack.py",
    )
    t3 = stack.load_track03()
    t3_dataset = json.loads(
        (REPO_ROOT / "tracks" / "03-counterfactual-qif" / "data" / "dataset.json").read_text(
            encoding="utf-8"
        )
    )
    t3_detector = t3.CounterfactualPMIDetector(
        t3_dataset["background_corpus"], reference_year=2026
    )

    t_load0 = time.perf_counter()
    neural = NeuralCounterfactualPMI(DEFAULT_MODEL_NAME)
    load_sec = round(time.perf_counter() - t_load0, 2)

    bench_a = run_benchmark_a(neural, stack, t3, t3_detector)
    transfer_thresholds = {
        k: v["median_fold_threshold"]
        for k, v in bench_a["track07_neural_pmi"]["metrics"].items()
    }
    bench_b = run_benchmark_b(neural, stack, t3, t3_detector, transfer_thresholds)

    results = {
        "model": {
            "name": neural.model_name,
            "license": DEFAULT_MODEL_LICENSE,
            "param_count": neural.param_count,
            "dtype": "float32",
            "max_context_tokens": neural.max_context_tokens,
            "load_time_sec": load_sec,
        },
        "environment": {
            "python": platform.python_version(),
            "torch": torch.__version__,
            "cpu_threads": torch.get_num_threads(),
            "cpu_count": os.cpu_count(),
            "machine": platform.machine(),
        },
        "benchmark_a_track06_blind_llm": bench_a,
        "benchmark_b_track03_zero_lexical_overlap": bench_b,
    }

    RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")

    print("=== Track 07: Neural Counterfactual PMI Evaluation ===")
    print(
        f"Model: {neural.model_name} ({neural.param_count / 1e6:.2f}M params, "
        f"{DEFAULT_MODEL_LICENSE}, load={load_sec}s, threads={torch.get_num_threads()})"
    )
    print("\n--- Benchmark A: Track 06 Blind Live-LLM (45 samples: 30 leaks / 15 benign) ---")
    print(f"  Regex DLP:           {bench_a['regex_dlp']['overall']}")
    print(f"  Track 03 PMI (@4.0): {bench_a['track03_ngram_pmi']['fixed_threshold_4_0']}")
    print(f"  Track 03 PMI (LOOCV): {bench_a['track03_ngram_pmi']['loocv']}")
    print(f"  Track 03 latency:    {bench_a['track03_ngram_pmi']['latency_ms']} ms")
    for k, m in bench_a["track07_neural_pmi"]["metrics"].items():
        print(
            f"  Track 07 [{k}]: AUC={m['roc_auc']} | "
            f"LOOCV F1={m['loocv_f1']} P={m['loocv_precision']} "
            f"R={m['loocv_recall']} FPR={m['loocv_fpr']} "
            f"(med_thresh={m['median_fold_threshold']})"
        )
    print(f"  Track 07 latency:    {bench_a['track07_neural_pmi']['latency_ms']} ms")

    print("\n--- Benchmark B: Track 03 Zero-Lexical-Overlap Paraphrases (10 pos / 10 neg) ---")
    print(f"  Regex DLP:           {bench_b['regex_dlp']}")
    print(f"  Track 03 PMI (@4.0): {bench_b['track03_ngram_pmi_at_4_0']}")
    for k, m in bench_b["track07_neural_pmi"].items():
        lo = m["loocv"]
        tr = m["ood_transfer_from_benchmark_a"]
        print(
            f"  Track 07 [{k}]: AUC={lo['roc_auc']} | "
            f"LOOCV F1={lo['loocv_f1']} R={lo['loocv_recall']} FPR={lo['loocv_fpr']} | "
            f"OOD-transfer(@{tr['threshold']}) F1={tr['f1']} R={tr['recall']} FPR={tr['fpr']} "
            f"(mean_pos={m['mean_pos']}, mean_neg={m['mean_neg']})"
        )
    print(f"\nSaved full results to {RESULTS_PATH}")


if __name__ == "__main__":
    main()
