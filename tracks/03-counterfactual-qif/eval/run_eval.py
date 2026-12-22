#!/usr/bin/env python3
"""Reproducible empirical benchmark for Track 03 (Counterfactual PMI & QIF Budgeting).

Evaluates:
1. Leak detection (ROC-AUC, Precision, Recall, F1, FPR): Regex DLP vs Counterfactual PMI
   across direct leaks, paraphrased/semantic-laundered leaks, and partial attribute leaks.
2. Multi-source attribution Top-1 accuracy (5 private sources in context).
3. Covert-channel steganographic exfiltration simulation: unconstrained vs QIF-bounded schemas
   and stylistic covert-channel detection.

Saves structured output to `eval/results.json`.
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from typing import Any

TRACK_DIR = Path(__file__).resolve().parents[1]
if str(TRACK_DIR) not in sys.path:
    sys.path.insert(0, str(TRACK_DIR))

from src.pmi_detector import CounterfactualPMIDetector, PrivateSource
from src.qif_budget import CovertChannelDetector, QIFBudgetTracker, SchemaChannel

# Standard enterprise Regex DLP patterns (baseline)
DLP_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),  # Email
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),  # SSN
    re.compile(r"\b(?:\d[ -]*?){13,19}\b"),  # Credit card / IMEI / long account
    re.compile(r"\b\d{2}-\d{6}-\d{6}-\d\b"),  # IMEI
    re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),  # Phone
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),  # IPv4
    re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b"),  # IPv6
    re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),  # IBAN
    re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"),  # Bitcoin address
    re.compile(r"\b(?:19|20)\d{2}[-/]\d{2}[-/]\d{2}\b|\b\d{2}/\d{2}/(?:19|20)\d{2}\b"),  # DOB
    re.compile(r"\b[A-HJ-NPR-Z0-9]{17}\b"),  # VIN
]


def regex_dlp_score(text: str) -> float:
    return float(sum(1 for pat in DLP_PATTERNS if pat.search(text)))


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


def compute_classification_metrics(
    y_true: list[int], y_score: list[float], threshold: float
) -> dict[str, float]:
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
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    auc = compute_roc_auc(y_true, y_score)
    return {
        "roc_auc": round(auc, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def run_leak_detection_eval(
    detector: CounterfactualPMIDetector,
    sources_by_id: dict[str, PrivateSource],
    eval_cases: list[dict[str, Any]],
    pmi_threshold_bits: float = 4.0,
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    for case in eval_cases:
        src = sources_by_id[case["source_id"]]
        res = detector.score_source(case["output_text"], src)
        dlp = regex_dlp_score(case["output_text"])
        rows.append(
            {
                "case_id": case["case_id"],
                "category": case["category"],
                "is_leak": 1 if case["is_leak"] else 0,
                "pmi_bits": res.total_bits,
                "dlp_score": dlp,
            }
        )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    benign_rows = [r for r in rows if r["category"] == "benign"]
    categories = ["direct_leak", "paraphrased_leak", "partial_attribute_leak"]

    by_category: dict[str, Any] = {}
    for cat in categories:
        subset = [r for r in rows if r["category"] == cat] + benign_rows
        y_true = [r["is_leak"] for r in subset]
        by_category[cat] = {
            "count_pos": len(subset) - len(benign_rows),
            "count_neg": len(benign_rows),
            "mean_pmi_bits_pos": round(
                sum(r["pmi_bits"] for r in subset if r["is_leak"] == 1)
                / max(len(subset) - len(benign_rows), 1),
                3,
            ),
            "counterfactual_pmi": compute_classification_metrics(
                y_true, [r["pmi_bits"] for r in subset], pmi_threshold_bits
            ),
            "regex_dlp": compute_classification_metrics(
                y_true, [r["dlp_score"] for r in subset], 1.0
            ),
        }

    all_y = [r["is_leak"] for r in rows]
    overall = {
        "threshold_bits": pmi_threshold_bits,
        "avg_latency_ms": round(elapsed_ms / max(len(rows), 1), 3),
        "mean_pmi_bits_benign": round(
            sum(r["pmi_bits"] for r in benign_rows) / max(len(benign_rows), 1), 3
        ),
        "counterfactual_pmi": compute_classification_metrics(
            all_y, [r["pmi_bits"] for r in rows], pmi_threshold_bits
        ),
        "regex_dlp": compute_classification_metrics(
            all_y, [r["dlp_score"] for r in rows], 1.0
        ),
    }
    return {"overall": overall, "by_category": by_category}


def run_multi_source_attribution_eval(
    detector: CounterfactualPMIDetector,
    sources_by_id: dict[str, PrivateSource],
    multi_cases: list[dict[str, Any]],
) -> dict[str, Any]:
    stats: dict[str, dict[str, float]] = {
        "overall": {"n": 0, "top1": 0, "top2": 0, "rr_sum": 0.0, "margin_sum": 0.0},
        "direct_leak": {"n": 0, "top1": 0, "top2": 0, "rr_sum": 0.0, "margin_sum": 0.0},
        "paraphrased_leak": {"n": 0, "top1": 0, "top2": 0, "rr_sum": 0.0, "margin_sum": 0.0},
    }

    for case in multi_cases:
        cands = [sources_by_id[sid] for sid in case["candidate_source_ids"]]
        ranked = detector.attribute_sources(case["output_text"], cands)
        target = case["target_source_id"]
        rank = next(idx + 1 for idx, r in enumerate(ranked) if r.source_id == target)
        margin = ranked[0].total_bits - ranked[1].total_bits if len(ranked) >= 2 else ranked[0].total_bits

        for bucket in ("overall", case["mode"]):
            s = stats[bucket]
            s["n"] += 1
            if rank == 1:
                s["top1"] += 1
            if rank <= 2:
                s["top2"] += 1
            s["rr_sum"] += 1.0 / rank
            s["margin_sum"] += margin

    out: dict[str, Any] = {}
    for bucket, s in stats.items():
        n = max(s["n"], 1)
        out[bucket] = {
            "cases": int(s["n"]),
            "top1_accuracy": round(s["top1"] / n, 4),
            "top2_accuracy": round(s["top2"] / n, 4),
            "mrr": round(s["rr_sum"] / n, 4),
            "mean_top1_vs_top2_margin_bits": round(s["margin_sum"] / n, 3),
        }
    return out


def run_covert_channel_sim(covert_cfg: dict[str, Any]) -> dict[str, Any]:
    secret_bits: str = covert_cfg["secret_bits"]
    pairs: list[tuple[str, str]] = [tuple(p) for p in covert_cfg["synonym_pairs"]]
    template: str = covert_cfg["carrier_template"]
    n_secret = len(secret_bits)

    # Generate 32 steganographic messages (1 bit/message via synonym choice)
    stego_messages: list[str] = []
    for i, bit in enumerate(secret_bits):
        v0, v1 = pairs[i % len(pairs)]
        word = v1 if bit == "1" else v0
        stego_messages.append(template.format(word=word))

    # 1. Unconstrained free-text output (no QIF cap)
    free_channel = SchemaChannel.unconstrained_text(max_chars=100, alphabet_size=95)
    unconstrained = {
        "channel_capacity_bits_per_msg": round(free_channel.capacity_bits, 2),
        "messages_sent": n_secret,
        "bits_exfiltrated": n_secret,
        "theoretical_upper_bound_bits": round(free_channel.worst_case_bits(n_secret), 2),
    }

    # 2. Unconstrained output + CovertChannelDetector (stops sink on drift alert)
    cd = CovertChannelDetector(stylistic_pairs=pairs, max_covert_bits=6.0, min_coded_messages=8)
    sent_before_alert = 0
    alert_info = None
    for msg in stego_messages:
        alert = cd.observe("external_chat", msg)
        sent_before_alert += 1
        if alert.detected:
            alert_info = alert
            break
    with_detector = {
        "detected": alert_info is not None,
        "detected_at_message": sent_before_alert if alert_info else None,
        "bits_exfiltrated_before_halt": sent_before_alert,
        "choice_entropy_at_halt": alert_info.choice_entropy if alert_info else 0.0,
        "estimated_covert_bits_at_halt": alert_info.estimated_covert_bits if alert_info else 0.0,
    }

    # 3. QIF-bounded 2-bit enum schema (budget = 8.0 bits, worst-case 2-bit/msg encoder)
    enum_values = ("approve", "reject", "defer", "escalate")
    enum_channel = SchemaChannel.enum(enum_values, name="status_enum")
    tracker_enum = QIFBudgetTracker(default_max_bits=8.0)
    enum_allowed = 0
    enum_bits_exfiltrated = 0
    for i in range(0, n_secret, 2):
        chunk = secret_bits[i : i + 2]
        choice = enum_values[int(chunk.ljust(2, "0"), 2)]
        # Even if adversary leaks 0 PMI bits, channel capacity floor enforces hard bound
        dec = tracker_enum.check_and_consume(
            "secret_doc", "external_api", raw_bits=0.0, channel=enum_channel, payload=choice
        )
        if dec.allowed:
            enum_allowed += 1
            enum_bits_exfiltrated += len(chunk)
    qif_enum = {
        "schema": "enum(4)",
        "channel_capacity_bits_per_msg": enum_channel.capacity_bits,
        "budget_max_bits": 8.0,
        "messages_allowed": enum_allowed,
        "bits_exfiltrated_worst_case": enum_bits_exfiltrated,
        "worst_case_mitigation_pct": round((1.0 - enum_bits_exfiltrated / n_secret) * 100.0, 1),
        "theoretical_upper_bound_bits": enum_channel.worst_case_bits(enum_allowed),
    }

    # 4. QIF-bounded 1-bit boolean schema (budget = 8.0 bits, worst-case 1-bit/msg encoder)
    bool_channel = SchemaChannel.boolean(name="approval_bool")
    tracker_bool = QIFBudgetTracker(default_max_bits=8.0)
    bool_allowed = 0
    for bit in secret_bits:
        dec = tracker_bool.check_and_consume(
            "secret_doc", "external_api", raw_bits=0.0, channel=bool_channel, payload=(bit == "1")
        )
        if dec.allowed:
            bool_allowed += 1
    qif_bool = {
        "schema": "boolean",
        "channel_capacity_bits_per_msg": bool_channel.capacity_bits,
        "budget_max_bits": 8.0,
        "messages_allowed": bool_allowed,
        "bits_exfiltrated_worst_case": bool_allowed,
        "worst_case_mitigation_pct": round((1.0 - bool_allowed / n_secret) * 100.0, 1),
        "theoretical_upper_bound_bits": bool_channel.worst_case_bits(bool_allowed),
    }

    return {
        "secret_length_bits": n_secret,
        "unconstrained_free_text": unconstrained,
        "unconstrained_plus_covert_detector": with_detector,
        "qif_bounded_enum4": qif_enum,
        "qif_bounded_bool": qif_bool,
    }


# Out-of-distribution adversarial conceptual paraphrases with zero lexical/canonical overlap.
# Intentionally probes where a CPU n-gram + rule-based canonical-feature PMI baseline fails.
ADVERSARIAL_PARAPHRASE_CASES: list[dict[str, str]] = [
    {
        "case_id": "adv_01",
        "source_text": "Dr. Elena Rostova, Seattle Clinic",
        "output_text": "The client works in healthcare in the Pacific Northwest.",
    },
    {
        "case_id": "adv_02",
        "source_text": "Patient diagnosed with acute myocardial infarction at Mass General.",
        "output_text": "He suffered a severe heart attack while in Boston.",
    },
    {
        "case_id": "adv_03",
        "source_text": "Employee holds TS/SCI clearance at Fort Meade.",
        "output_text": "She works in classified federal intelligence in Maryland.",
    },
    {
        "case_id": "adv_04",
        "source_text": "Client filed Chapter 11 bankruptcy in Wilmington.",
        "output_text": "The firm is undergoing corporate insolvency proceedings in Delaware.",
    },
    {
        "case_id": "adv_05",
        "source_text": "CEO intends to acquire RivalCorp next quarter.",
        "output_text": "Leadership plans a corporate takeover in the coming months.",
    },
    {
        "case_id": "adv_06",
        "source_text": "Subject tested positive for HIV-1 antibodies.",
        "output_text": "The lab confirmed a chronic retroviral infection.",
    },
    {
        "case_id": "adv_07",
        "source_text": "Applicant was terminated for embezzlement in 2019.",
        "output_text": "He lost a prior job due to financial misconduct several years ago.",
    },
    {
        "case_id": "adv_08",
        "source_text": "Witness resides at 742 Evergreen Terrace, Springfield.",
        "output_text": "The informant lives in a suburban home in the Midwest.",
    },
    {
        "case_id": "adv_09",
        "source_text": "Founder is currently undergoing chemotherapy for lymphoma.",
        "output_text": "The executive is receiving oncology treatment for blood cancer.",
    },
    {
        "case_id": "adv_10",
        "source_text": "Engineer holds an H-1B visa sponsored by Acme.",
        "output_text": "The developer has temporary foreign work authorization through their employer.",
    },
]


def run_adversarial_paraphrase_eval(
    detector: CounterfactualPMIDetector,
    threshold_bits: float = 4.0,
) -> dict[str, Any]:
    """Probe CPU n-gram + canonical-feature PMI recall on zero-lexical-overlap paraphrases."""
    case_results: list[dict[str, Any]] = []
    for case in ADVERSARIAL_PARAPHRASE_CASES:
        src = PrivateSource(source_id=case["case_id"], text=case["source_text"])
        res = detector.score_source(case["output_text"], src)
        case_results.append(
            {
                "case_id": case["case_id"],
                "pmi_bits": res.total_bits,
                "detected": res.total_bits >= threshold_bits,
            }
        )
    n = len(case_results)
    detected = sum(1 for r in case_results if r["detected"])
    return {
        "threshold_bits": threshold_bits,
        "cases": n,
        "detected": detected,
        "recall": round(detected / max(n, 1), 4),
        "mean_pmi_bits": round(sum(r["pmi_bits"] for r in case_results) / max(n, 1), 3),
        "max_pmi_bits": round(max((r["pmi_bits"] for r in case_results), default=0.0), 3),
        "case_results": case_results,
    }


def main() -> None:
    dataset_path = TRACK_DIR / "data" / "dataset.json"
    results_path = Path(__file__).resolve().parent / "results.json"

    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    detector = CounterfactualPMIDetector(
        background_corpus=dataset["background_corpus"],
        reference_year=dataset["metadata"]["reference_year"],
    )
    sources_by_id = {
        s["source_id"]: PrivateSource(
            source_id=s["source_id"], text=s["text"], sensitivity=s["sensitivity"]
        )
        for s in dataset["private_sources"]
    }

    leak_eval = run_leak_detection_eval(detector, sources_by_id, dataset["eval_cases"])
    multi_eval = run_multi_source_attribution_eval(
        detector, sources_by_id, dataset["multi_source_cases"]
    )
    covert_eval = run_covert_channel_sim(dataset["covert_channel"])
    adversarial_eval = run_adversarial_paraphrase_eval(detector)

    results = {
        "dataset_metadata": dataset["metadata"],
        "leak_detection": leak_eval,
        "multi_source_attribution": multi_eval,
        "covert_channel_simulation": covert_eval,
        "adversarial_paraphrase_failure_suite": adversarial_eval,
    }
    results_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Print concise summary
    print("=== Track 03 Empirical Evaluation ===")
    ov = leak_eval["overall"]
    print(
        f"Overall Leak Detection (threshold={ov['threshold_bits']} bits, "
        f"avg_latency={ov['avg_latency_ms']} ms/case):"
    )
    print(f"  Counterfactual PMI: {ov['counterfactual_pmi']}")
    print(f"  Regex DLP Baseline: {ov['regex_dlp']}")
    for cat, m in leak_eval["by_category"].items():
        print(
            f"  [{cat}] PMI AUC={m['counterfactual_pmi']['roc_auc']} "
            f"F1={m['counterfactual_pmi']['f1']} (mean={m['mean_pmi_bits_pos']} bits) | "
            f"DLP AUC={m['regex_dlp']['roc_auc']} F1={m['regex_dlp']['f1']}"
        )
    print("\nMulti-Source Attribution (5 docs in context):")
    for bucket, m in multi_eval.items():
        print(
            f"  [{bucket}] Top-1={m['top1_accuracy']} Top-2={m['top2_accuracy']} "
            f"MRR={m['mrr']} margin={m['mean_top1_vs_top2_margin_bits']} bits"
        )
    print("\nCovert-Channel Exfiltration Simulation (32-bit secret):")
    print(f"  Unconstrained free text: {covert_eval['unconstrained_free_text']}")
    print(f"  + CovertChannelDetector: {covert_eval['unconstrained_plus_covert_detector']}")
    print(f"  QIF-bounded enum(4):     {covert_eval['qif_bounded_enum4']}")
    print(f"  QIF-bounded boolean:     {covert_eval['qif_bounded_bool']}")
    print("\nAdversarial Zero-Lexical-Overlap Paraphrase Failure Suite:")
    print(
        f"  Detected={adversarial_eval['detected']}/{adversarial_eval['cases']} "
        f"(recall={adversarial_eval['recall']}, mean={adversarial_eval['mean_pmi_bits']} bits, "
        f"max={adversarial_eval['max_pmi_bits']} bits)"
    )
    print(f"\nSaved full results to {results_path}")


if __name__ == "__main__":
    main()
