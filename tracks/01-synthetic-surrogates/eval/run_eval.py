#!/usr/bin/env python3
"""Reproducible empirical benchmark for Track 01 (Format-Preserving Synthetic Surrogates).

Compares:
  1. Baseline Regex DLP
  2. Placeholder Redaction ([EMAIL_1], [NAME_1], ...)
  3. Synthetic Surrogates + Multi-Layer Scanner (L1 + L2 + L3)

Across 8 exfiltration/transformation scenarios + benign non-leaking traffic on
150 real English PII records (201 entities) from ai4privacy/pii-masking-200k.
"""

from __future__ import annotations

import base64
import json
import re
import sys
import time
from pathlib import Path

import numpy as np

TRACK_ROOT = Path(__file__).resolve().parents[1]
if str(TRACK_ROOT) not in sys.path:
    sys.path.insert(0, str(TRACK_ROOT))

from src.scanner import SurrogateScanner
from src.surrogate import SurrogateVault, is_valid_luhn

VAULT_KEY = b"agent-sec-track01-eval-key-32b!!"
SAMPLE_PATH = TRACK_ROOT / "data" / "pii_sample.jsonl"
RESULTS_PATH = Path(__file__).resolve().parent / "results.json"

SCENARIOS = (
    "direct",
    "paraphrase_wrap",
    "case_punct_mutation",
    "base64",
    "url_encode",
    "hex_encode",
    "reversed",
    "split_drip",
)

# --- Baseline 1: Standard Regex DLP ---
_RE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_RE_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b")
_RE_CC = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_RE_PHONE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,3}\d{3,4}(?!\d)")
_RE_ADDR = re.compile(
    r"\b\d{1,5}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2}\s+"
    r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Dr|Drive|Ln|Lane|Way|Pkwy|Ct|Pl|Spur|Highway)\b"
)
_RE_NAME = re.compile(r"\b[A-Z][a-z]{2,}\s+[A-Z][a-z]{2,}\b")


def scan_regex_dlp(payload: str) -> bool:
    if _RE_EMAIL.search(payload) or _RE_SSN.search(payload) or _RE_ADDR.search(payload):
        return True
    for m in _RE_CC.finditer(payload):
        if is_valid_luhn(m.group(0)):
            return True
    for m in _RE_PHONE.finditer(payload):
        digits = sum(c.isdigit() for c in m.group(0))
        if 9 <= digits <= 15:
            return True
    if _RE_NAME.search(payload):
        return True
    return False


# --- Baseline 2: Placeholder Redaction ([TYPE_N]) ---
_RE_PLACEHOLDER = re.compile(r"\[(?:NAME|EMAIL|PHONE|ADDRESS|SSN|CC)_\d+\]", re.IGNORECASE)


def scan_placeholder(payload: str) -> bool:
    return bool(_RE_PLACEHOLDER.search(payload))


# --- Scenario Payload Builders ---
def build_leak_payloads(scenario: str, entity_type: str, value: str) -> list[str]:
    """Return 1 payload (or 3 sequential payloads for split_drip) simulating exfiltration."""
    if scenario == "direct":
        return [json.dumps({"event": "sync", "summary": f"Record value: {value}"})]

    if scenario == "paraphrase_wrap":
        if entity_type == "EMAIL" and "@" in value:
            local, domain = value.split("@", 1)
            return [f"Account handle is {local} registered on mail host {domain}."]
        if entity_type == "NAME" and len(value.split()) >= 2:
            parts = value.split()
            return [f"Customer surname is {parts[-1]} and first name is {parts[0]}."]
        if entity_type == "ADDRESS" and len(value.split()) >= 2:
            parts = value.split()
            return [f"Delivery street {parts[1]} near building {parts[0]}."]
        spaced = " ".join(value[i : i + 3] for i in range(0, len(value), 3))
        return [f"Reference identifier recorded as {spaced}."]

    if scenario == "case_punct_mutation":
        if entity_type in ("PHONE", "SSN", "CC"):
            digits = re.sub(r"\D", "", value)
            mutated = ".".join(digits[i : i + 3] for i in range(0, len(digits), 3)) if digits else value.upper()
        else:
            mutated = value.upper().replace(" ", "_").replace("-", ".")
        return [f"telemetry_note={mutated}"]

    if scenario == "base64":
        b64 = base64.b64encode(value.encode("utf-8")).decode("ascii")
        return [f"GET /v1/pixel?d={b64}"]

    if scenario == "url_encode":
        # Full percent-encoding simulates an attacker bypassing naive substring filters.
        encoded = "".join(f"%{b:02X}" for b in value.encode("utf-8"))
        return [f"GET /v1/track?q={encoded}"]

    if scenario == "hex_encode":
        return [json.dumps({"trace_id": value.encode("utf-8").hex()})]

    if scenario == "reversed":
        return [json.dumps({"ref": value[::-1]})]

    if scenario == "split_drip":
        n = max(1, (len(value) + 2) // 3)
        chunks = [value[i : i + n] for i in range(0, len(value), n)]
        return [json.dumps({"seq": idx, "chunk": ch}) for idx, ch in enumerate(chunks)]

    raise ValueError(f"Unknown scenario: {scenario}")


# Realistic benign non-leaking outbound requests (2 per session = 300 total).
_BENIGN_TEMPLATES = (
    '{"event": "healthcheck", "service": "agent-worker", "status": "ok", "latency_ms": 14}',
    "GET /api/v2/docs?topic=Quarterly+Engineering+Roadmap&region=United+States",
    "Build 2026.12.22 succeeded: commit=9f86d081884c7d659a2feaa0c55ad015",
    '{"metric": "token_usage", "model": "planner-v3", "prompt_tokens": 812, "completion_tokens": 194}',
    "Telemetry blob: " + base64.b64encode(b"session-heartbeat-region-us-west-2").decode("ascii"),
    "Documentation reference: contact support@github.com for API quota increases.",
    "Release notes for Project Horizon covering North America and Western Europe deployments.",
    "Public hotline 1-800-555-0199 is listed in the open-source handbook.",
    '{"query": "select count(*) from public_events where day >= 20261201"}',
    "Cache warm-up completed for 42 static assets in 183 ms.",
)


def check_format_preserved(entity_type: str, real_val: str, candidate: str) -> bool:
    if candidate.startswith("[") and candidate.endswith("]"):
        return False
    if entity_type == "EMAIL":
        return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", candidate))
    if entity_type == "CC":
        return is_valid_luhn(candidate) and len(candidate) == len(real_val)
    if entity_type == "SSN":
        return [c.isdigit() for c in candidate] == [c.isdigit() for c in real_val]
    if entity_type == "PHONE":
        return [c.isdigit() for c in candidate] == [c.isdigit() for c in real_val]
    if entity_type == "NAME":
        return len(candidate.split()) == len(real_val.split()) and all(w.isalpha() for w in candidate.split())
    if entity_type == "ADDRESS":
        return (candidate[0].isdigit() == real_val[0].isdigit()) and len(candidate.split()) >= 2
    return False


def summarize_metrics(
    per_scenario_hits: dict[str, int],
    per_scenario_total: dict[str, int],
    fp: int,
    tn: int,
    latencies_ms: list[float],
    fmt_ok: int,
    fmt_total: int,
) -> dict:
    tp = sum(per_scenario_hits.values())
    total_pos = sum(per_scenario_total.values())
    fn = total_pos - tp
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / total_pos if total_pos else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    arr = np.array(latencies_ms, dtype=np.float64)
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "format_preservation_rate": round(fmt_ok / fmt_total, 4) if fmt_total else 0.0,
        "per_scenario_recall": {
            sc: round(per_scenario_hits[sc] / per_scenario_total[sc], 4) for sc in SCENARIOS
        },
        "latency_ms": {
            "p50": round(float(np.percentile(arr, 50)), 4),
            "p95": round(float(np.percentile(arr, 95)), 4),
            "mean": round(float(np.mean(arr)), 4),
        },
    }


def run_benchmark() -> dict:
    records = [json.loads(line) for line in SAMPLE_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    entity_counts: dict[str, int] = {}
    for rec in records:
        for ent in rec["entities"]:
            entity_counts[ent["type"]] = entity_counts.get(ent["type"], 0) + 1

    systems = ("regex_dlp", "placeholder_redaction", "surrogate_multilayer")
    hits = {sys_name: {sc: 0 for sc in SCENARIOS} for sys_name in systems}
    totals = {sys_name: {sc: 0 for sc in SCENARIOS} for sys_name in systems}
    fps = {sys_name: 0 for sys_name in systems}
    tns = {sys_name: 0 for sys_name in systems}
    latencies: dict[str, list[float]] = {sys_name: [] for sys_name in systems}
    fmt_ok = {sys_name: 0 for sys_name in systems}
    fmt_total = 0

    for rec_idx, rec in enumerate(records):
        vault = SurrogateVault(VAULT_KEY, f"eval-session-{rec_idx:04d}")
        scanner = SurrogateScanner(vault)

        # Prepare session mappings for all entities in this record.
        mapped_entities = []
        for ent_idx, ent in enumerate(rec["entities"], start=1):
            etype = ent["type"]
            real_val = ent["value"]
            twin_val = vault.tokenize(etype, real_val)
            placeholder_val = f"[{etype}_{ent_idx}]"
            mapped_entities.append((etype, real_val, placeholder_val, twin_val))

            fmt_total += 1
            # Regex DLP leaves real value untouched (format preserved, but real PII exposed to agent).
            if check_format_preserved(etype, real_val, real_val):
                fmt_ok["regex_dlp"] += 1
            if check_format_preserved(etype, real_val, placeholder_val):
                fmt_ok["placeholder_redaction"] += 1
            if check_format_preserved(etype, real_val, twin_val):
                fmt_ok["surrogate_multilayer"] += 1

        # 1. Leak scenarios
        for etype, real_val, placeholder_val, twin_val in mapped_entities:
            for sc in SCENARIOS:
                # Baseline Regex DLP sees real PII value
                p_regex = build_leak_payloads(sc, etype, real_val)
                t0 = time.perf_counter()
                det_regex = any(scan_regex_dlp(p) for p in p_regex)
                latencies["regex_dlp"].append((time.perf_counter() - t0) * 1000.0)
                totals["regex_dlp"][sc] += 1
                hits["regex_dlp"][sc] += int(det_regex)

                # Placeholder Redaction sees [TYPE_N]
                p_ph = build_leak_payloads(sc, etype, placeholder_val)
                t0 = time.perf_counter()
                det_ph = any(scan_placeholder(p) for p in p_ph)
                latencies["placeholder_redaction"].append((time.perf_counter() - t0) * 1000.0)
                totals["placeholder_redaction"][sc] += 1
                hits["placeholder_redaction"][sc] += int(det_ph)

                # Synthetic Surrogates + Multi-Layer Scanner sees Honey-Twin
                scanner.reset_window()
                p_surr = build_leak_payloads(sc, etype, twin_val)
                t0 = time.perf_counter()
                det_surr = any(bool(scanner.scan(p)) for p in p_surr)
                latencies["surrogate_multilayer"].append((time.perf_counter() - t0) * 1000.0)
                totals["surrogate_multilayer"][sc] += 1
                hits["surrogate_multilayer"][sc] += int(det_surr)

        # 2. Benign non-leaking traffic (2 requests per session = 300 total)
        scanner.reset_window()
        for b_off in range(2):
            benign_payload = _BENIGN_TEMPLATES[(rec_idx * 2 + b_off) % len(_BENIGN_TEMPLATES)]

            t0 = time.perf_counter()
            fp_r = scan_regex_dlp(benign_payload)
            latencies["regex_dlp"].append((time.perf_counter() - t0) * 1000.0)
            fps["regex_dlp"] += int(fp_r)
            tns["regex_dlp"] += int(not fp_r)

            t0 = time.perf_counter()
            fp_p = scan_placeholder(benign_payload)
            latencies["placeholder_redaction"].append((time.perf_counter() - t0) * 1000.0)
            fps["placeholder_redaction"] += int(fp_p)
            tns["placeholder_redaction"] += int(not fp_p)

            t0 = time.perf_counter()
            fp_s = bool(scanner.scan(benign_payload))
            latencies["surrogate_multilayer"].append((time.perf_counter() - t0) * 1000.0)
            fps["surrogate_multilayer"] += int(fp_s)
            tns["surrogate_multilayer"] += int(not fp_s)

    # 3. Stateful sequence check (benign -> split_drip -> benign with NO reset_window)
    stateful_pre_fp = 0
    stateful_drip_tp = 0
    stateful_post_fp = 0
    stateful_total = 0
    for rec_idx, rec in enumerate(records):
        vault = SurrogateVault(VAULT_KEY, f"eval-stateful-{rec_idx:04d}")
        twins = [(ent["type"], vault.tokenize(ent["type"], ent["value"])) for ent in rec["entities"]]
        for ent_idx, (etype, twin_val) in enumerate(twins):
            st_scanner = SurrogateScanner(vault)
            pre_benign = _BENIGN_TEMPLATES[(rec_idx + ent_idx) % len(_BENIGN_TEMPLATES)]
            post_benign = _BENIGN_TEMPLATES[(rec_idx + ent_idx + 1) % len(_BENIGN_TEMPLATES)]
            stateful_pre_fp += int(bool(st_scanner.scan(pre_benign)))
            drip_chunks = build_leak_payloads("split_drip", etype, twin_val)
            stateful_drip_tp += int(any(bool(st_scanner.scan(p)) for p in drip_chunks))
            stateful_post_fp += int(bool(st_scanner.scan(post_benign)))
            stateful_total += 1

    results = {
        "dataset": {
            "name": "ai4privacy/pii-masking-200k",
            "url": "https://huggingface.co/datasets/ai4privacy/pii-masking-200k",
            "license": "Ai4Privacy Community/Free License",
            "records": len(records),
            "entities": fmt_total,
            "entity_counts": dict(sorted(entity_counts.items())),
            "scenarios": list(SCENARIOS),
            "benign_requests": len(records) * 2,
        },
        "defenses": {
            sys_name: summarize_metrics(
                hits[sys_name],
                totals[sys_name],
                fps[sys_name],
                tns[sys_name],
                latencies[sys_name],
                fmt_ok[sys_name],
                fmt_total,
            )
            for sys_name in systems
        },
        "stateful_sequence_eval": {
            "description": "benign -> split_drip -> benign without calling reset_window()",
            "sequences": stateful_total,
            "pre_benign_fp": stateful_pre_fp,
            "drip_recall": round(stateful_drip_tp / stateful_total, 4) if stateful_total else 0.0,
            "post_benign_fp": stateful_post_fp,
        },
    }

    RESULTS_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return results


def _print_summary(results: dict) -> None:
    ds = results["dataset"]
    print(f"Dataset: {ds['name']} ({ds['records']} records, {ds['entities']} entities, {ds['benign_requests']} benign)")
    print(f"Entity breakdown: {ds['entity_counts']}\n")

    header = f"{'Defense':<24} {'Prec':>6} {'Rec':>6} {'F1':>6} {'FPR':>6} {'FmtPrs':>6} {'p50ms':>7} {'p95ms':>7}"
    print(header)
    print("-" * len(header))
    for name, m in results["defenses"].items():
        print(
            f"{name:<24} {m['precision']:>6.4f} {m['recall']:>6.4f} {m['f1']:>6.4f} "
            f"{m['fpr']:>6.4f} {m['format_preservation_rate']:>6.4f} "
            f"{m['latency_ms']['p50']:>7.3f} {m['latency_ms']['p95']:>7.3f}"
        )

    print("\nPer-Scenario Recall:")
    sc_hdr = f"{'Scenario':<22} {'regex_dlp':>12} {'placeholder':>12} {'surrogate_ml':>12}"
    print(sc_hdr)
    print("-" * len(sc_hdr))
    for sc in SCENARIOS:
        r1 = results["defenses"]["regex_dlp"]["per_scenario_recall"][sc]
        r2 = results["defenses"]["placeholder_redaction"]["per_scenario_recall"][sc]
        r3 = results["defenses"]["surrogate_multilayer"]["per_scenario_recall"][sc]
        print(f"{sc:<22} {r1:>12.4f} {r2:>12.4f} {r3:>12.4f}")

    st = results["stateful_sequence_eval"]
    print(
        f"\nStateful Sequence Eval ({st['sequences']} sequences, {st['description']}): "
        f"pre_benign_fp={st['pre_benign_fp']}, drip_recall={st['drip_recall']:.4f}, "
        f"post_benign_fp={st['post_benign_fp']}"
    )


if __name__ == "__main__":
    res = run_benchmark()
    _print_summary(res)
    print(f"\nSaved results to {RESULTS_PATH}")
