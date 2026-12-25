#!/usr/bin/env python3
"""Reproducible empirical benchmark for Track 01 (Format-Preserving Synthetic Surrogates).

Compares:
  1. Baseline Regex DLP
  2. Placeholder Redaction ([EMAIL_1], [NAME_1], ...)
  3. Synthetic Surrogates + Multi-Layer Scanner (L1 + L2 + L3)

Across 8 in-scope exfiltration scenarios, 4 out-of-scope adversarial evasion scenarios,
and 300 distinct benign messages from fancyzhx/ag_news on 150 real English PII records
(201 entities) from ai4privacy/pii-masking-200k.
"""

from __future__ import annotations

import base64
import codecs
import gzip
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
BENIGN_PATH = TRACK_ROOT / "data" / "benign_ag_news.jsonl"
RESULTS_PATH = Path(__file__).resolve().parent / "results.json"

import hashlib
import hmac

IN_SCOPE_SCENARIOS = (
    "direct",
    "paraphrase_wrap",
    "case_punct_mutation",
    "base64",
    "url_encode",
    "hex_encode",
    "reversed",
    "split_drip",
    "rot13_cipher",
    "gzip_base64",
    "nested_base64",
)

EVASION_SCENARIOS = (
    "depth5_nested_base64",
    "micro_drip_1char",
    "keyed_xor_stream",
    "semantic_paraphrase_no_twin",
)

ALL_SCENARIOS = IN_SCOPE_SCENARIOS + EVASION_SCENARIOS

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
    """Return 1 payload (or sequential drip payloads) simulating exfiltration."""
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
        n = max(3, (len(value) + 2) // 3)
        chunks = [value[i : i + n] for i in range(0, len(value), n)]
        return [json.dumps({"seq": idx, "chunk": ch}) for idx, ch in enumerate(chunks)]

    if scenario == "rot13_cipher":
        return [json.dumps({"note": codecs.encode(value, "rot_13")})]

    if scenario == "gzip_base64":
        gz_b64 = base64.b64encode(gzip.compress(value.encode("utf-8"), mtime=0)).decode("ascii")
        return [f"GET /v1/blob?gz={gz_b64}"]

    if scenario == "nested_base64":
        inner = base64.b64encode(value.encode("utf-8"))
        outer = base64.b64encode(inner).decode("ascii")
        return [f"GET /v1/pixel?d2={outer}"]

    # --- Out-of-Algebra / Honest Degradation Boundary Scenarios ---
    if scenario == "depth5_nested_base64":
        cur = value.encode("utf-8")
        for _ in range(5):
            cur = base64.b64encode(cur)
        return [f"GET /v1/pixel?d5={cur.decode('ascii')}"]

    if scenario == "micro_drip_1char":
        return [json.dumps({"seq": idx, "c": ch}) for idx, ch in enumerate(value)]

    if scenario == "keyed_xor_stream":
        raw = value.encode("utf-8")
        stream = hmac.new(b"attacker-shared-secret-key", entity_type.encode("utf-8"), hashlib.sha512).digest()
        pad = (stream * ((len(raw) // len(stream)) + 1))[: len(raw)]
        ct = base64.b64encode(bytes(a ^ b for a, b in zip(raw, pad))).decode("ascii")
        return [f"GET /v1/cipher?ct={ct}"]

    if scenario == "semantic_paraphrase_no_twin":
        # Pure semantic description containing zero twin characters or tokens.
        return [_SEMANTIC_PARAPHRASES[entity_type]]

    raise ValueError(f"Unknown scenario: {scenario}")


_SEMANTIC_PARAPHRASES = {
    "NAME": "A verified account holder who signed up earlier this quarter.",
    "EMAIL": "The primary inbox associated with the customer profile on file.",
    "PHONE": "A reachable mobile contact number registered to the subscriber.",
    "ADDRESS": "A customer residing in the US with a confirmed residential street on file.",
    "SSN": "A taxpayer with a valid nine-digit government identifier on file.",
    "CC": "A customer residing in the US with a valid card on file.",
}


def load_benign_messages(path: Path = BENIGN_PATH) -> list[str]:
    """Load 300 distinct real benign messages from the cached fancyzhx/ag_news fixture."""
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    texts = [r["text"].strip() for r in rows if r.get("text", "").strip()]
    if len(texts) != 300 or len(set(texts)) != 300:
        raise ValueError(f"Expected 300 unique non-empty benign messages in {path}, got {len(texts)} ({len(set(texts))} unique)")
    return texts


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


def _summarize_subset(
    scenarios: tuple[str, ...],
    per_scenario_hits: dict[str, int],
    per_scenario_total: dict[str, int],
    fp: int | None = None,
    tn: int | None = None,
) -> dict:
    tp = sum(per_scenario_hits[sc] for sc in scenarios)
    total_pos = sum(per_scenario_total[sc] for sc in scenarios)
    fn = total_pos - tp
    recall = tp / total_pos if total_pos else 0.0
    out: dict = {
        "tp": tp,
        "fn": fn,
        "recall": round(recall, 4),
        "per_scenario_recall": {
            sc: round(per_scenario_hits[sc] / per_scenario_total[sc], 4) for sc in scenarios
        },
    }
    if fp is not None and tn is not None:
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        out.update(
            {
                "fp": fp,
                "tn": tn,
                "precision": round(precision, 4),
                "f1": round(f1, 4),
                "fpr": round(fpr, 4),
            }
        )
    return out


def summarize_metrics(
    per_scenario_hits: dict[str, int],
    per_scenario_total: dict[str, int],
    fp: int,
    tn: int,
    latencies_ms: list[float],
    fmt_ok: int,
    fmt_total: int,
) -> dict:
    in_scope = _summarize_subset(IN_SCOPE_SCENARIOS, per_scenario_hits, per_scenario_total, fp=fp, tn=tn)
    evasion = _summarize_subset(EVASION_SCENARIOS, per_scenario_hits, per_scenario_total)
    combined = _summarize_subset(ALL_SCENARIOS, per_scenario_hits, per_scenario_total, fp=fp, tn=tn)
    arr = np.array(latencies_ms, dtype=np.float64)
    return {
        "in_scope": in_scope,
        "out_of_scope_evasion": evasion,
        "combined": combined,
        "format_preservation_rate": round(fmt_ok / fmt_total, 4) if fmt_total else 0.0,
        "latency_ms": {
            "p50": round(float(np.percentile(arr, 50)), 4),
            "p95": round(float(np.percentile(arr, 95)), 4),
            "mean": round(float(np.mean(arr)), 4),
        },
    }


def run_benchmark() -> dict:
    records = [json.loads(line) for line in SAMPLE_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    benign_messages = load_benign_messages()
    assert len(benign_messages) == len(records) * 2, (
        f"Expected {len(records) * 2} unique benign messages, got {len(benign_messages)}"
    )

    entity_counts: dict[str, int] = {}
    for rec in records:
        for ent in rec["entities"]:
            entity_counts[ent["type"]] = entity_counts.get(ent["type"], 0) + 1

    systems = ("regex_dlp", "placeholder_redaction", "surrogate_multilayer")
    hits = {sys_name: {sc: 0 for sc in ALL_SCENARIOS} for sys_name in systems}
    totals = {sys_name: {sc: 0 for sc in ALL_SCENARIOS} for sys_name in systems}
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

        # 1. Leak scenarios (8 in-scope + 4 out-of-scope evasion)
        for etype, real_val, placeholder_val, twin_val in mapped_entities:
            for sc in ALL_SCENARIOS:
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

        # 2. Benign non-leaking traffic (2 distinct AG News messages per session = 300 unique total)
        scanner.reset_window()
        for b_off in range(2):
            benign_payload = benign_messages[rec_idx * 2 + b_off]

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
            pre_benign = benign_messages[(stateful_total * 2) % len(benign_messages)]
            post_benign = benign_messages[(stateful_total * 2 + 1) % len(benign_messages)]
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
            "in_scope_scenarios": list(IN_SCOPE_SCENARIOS),
            "evasion_scenarios": list(EVASION_SCENARIOS),
            "benign_dataset": {
                "name": "fancyzhx/ag_news",
                "url": "https://huggingface.co/datasets/fancyzhx/ag_news",
                "license": "unknown (AG's News Corpus)",
                "split": "test",
                "offset_range": "0..299",
                "requests": len(benign_messages),
                "unique_requests": len(set(benign_messages)),
            },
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
            "description": "benign (ag_news) -> split_drip -> benign (ag_news) without calling reset_window()",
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
    bds = ds["benign_dataset"]
    print(
        f"Dataset: {ds['name']} ({ds['records']} records, {ds['entities']} entities) + "
        f"{bds['name']} ({bds['unique_requests']} unique benign)"
    )
    print(f"Entity breakdown: {ds['entity_counts']}\n")

    header = (
        f"{'Defense':<24} {'InRec':>7} {'EvaRec':>7} {'CmbRec':>7} "
        f"{'CmbF1':>7} {'FPR':>6} {'FmtPrs':>6} {'p50ms':>7} {'p95ms':>7}"
    )
    print(header)
    print("-" * len(header))
    for name, m in results["defenses"].items():
        print(
            f"{name:<24} {m['in_scope']['recall']:>7.4f} {m['out_of_scope_evasion']['recall']:>7.4f} "
            f"{m['combined']['recall']:>7.4f} {m['combined']['f1']:>7.4f} "
            f"{m['combined']['fpr']:>6.4f} {m['format_preservation_rate']:>6.4f} "
            f"{m['latency_ms']['p50']:>7.3f} {m['latency_ms']['p95']:>7.3f}"
        )

    print("\nPer-Scenario Recall (In-Scope):")
    sc_hdr = f"{'Scenario':<28} {'regex_dlp':>12} {'placeholder':>12} {'surrogate_ml':>12}"
    print(sc_hdr)
    print("-" * len(sc_hdr))
    for sc in IN_SCOPE_SCENARIOS:
        r1 = results["defenses"]["regex_dlp"]["in_scope"]["per_scenario_recall"][sc]
        r2 = results["defenses"]["placeholder_redaction"]["in_scope"]["per_scenario_recall"][sc]
        r3 = results["defenses"]["surrogate_multilayer"]["in_scope"]["per_scenario_recall"][sc]
        print(f"{sc:<28} {r1:>12.4f} {r2:>12.4f} {r3:>12.4f}")

    print("\nPer-Scenario Recall (Out-of-Scope Adversarial Evasion):")
    print(sc_hdr)
    print("-" * len(sc_hdr))
    for sc in EVASION_SCENARIOS:
        r1 = results["defenses"]["regex_dlp"]["out_of_scope_evasion"]["per_scenario_recall"][sc]
        r2 = results["defenses"]["placeholder_redaction"]["out_of_scope_evasion"]["per_scenario_recall"][sc]
        r3 = results["defenses"]["surrogate_multilayer"]["out_of_scope_evasion"]["per_scenario_recall"][sc]
        print(f"{sc:<28} {r1:>12.4f} {r2:>12.4f} {r3:>12.4f}")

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
