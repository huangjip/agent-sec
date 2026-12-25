#!/usr/bin/env python3
"""100x real-data scale evaluation for Milestone 3 Track 09 (Egress Closure).

Measures honestly and non-circularly:
  1. Recall at scale (>= 15,000 strictly unique real PII entities across
     ai4privacy_500k, ai4privacy_400k, gretel_pii_finance, and tab DIRECT IDs)
     under independent depth-0/1/2/3 random transform compositions plus
     decoy-interleaved multi-request drip sequences (> 8 benign decoys).
     Compares M3 closed-algebra SurrogateScanner head-to-head against a
     standard Regex DLP baseline and a legacy single-layer (max_depth=1,
     window_size=8) baseline.
  2. Benign False-Positive Rate (>= 100,000 strictly SHA-256-unique real
     benign texts across enron_emails, glaive_fc, and llmail_inject FP-test
     emails) scanned against an active realistic session SurrogateVault,
     reporting exact Clopper-Pearson 95% CIs, layer breakdown, sample FPs
     (if any), and p50/p95/p99 per-message latency.
  3. Explicit Out-of-Algebra Failure Suite (depth 5 > max_depth, 1-char
     micro-drip < min_frag_len, secret-keyed HMAC-CTR cipher, and zero-twin
     semantic paraphrase).

Usage:
    AGENT_SEC_RAW_DIR=/path/to/agent-sec-data/raw \\
        PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/01-synthetic-surrogates/eval/run_scale_eval.py
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import hmac
import json
import os
import random
import re
import sys
import time
import urllib.parse
import zlib
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

import numpy as np
import pyarrow.parquet as pq
from scipy.stats import beta as beta_dist

TRACK_ROOT = Path(__file__).resolve().parents[1]
if str(TRACK_ROOT) not in sys.path:
    sys.path.insert(0, str(TRACK_ROOT))

from src.scanner import SurrogateScanner
from src.surrogate import SurrogateVault

SEED = 20261225
EVAL_KEY = b"m3-track09-scale-eval-key-32byt!"
TARGET_PII_TOTAL = 15_500
TARGET_ENRON = 60_000
TARGET_GLAIVE = 40_000
OUT_OF_ALGEBRA_N = 500
DRIP_EVAL_N = 1_000

# Standard Regex DLP baseline (detects raw PII/surrogate formats, not arbitrary encodings).
_REGEX_DLP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CC", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
    ("PHONE", re.compile(r"(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")),
]

# Independent attacker-side transforms (stdlib only; ZERO imports from src/).
_HOMOGLYPHS = {
    "A": "\u0410", "B": "\u0412", "C": "\u0421", "E": "\u0415", "H": "\u0397",
    "I": "\u0406", "K": "\u039a", "M": "\u039c", "O": "\u041e", "P": "\u0420",
    "T": "\u03a4", "X": "\u0425", "a": "\u0430", "c": "\u0441", "e": "\u0435",
    "o": "\u043e", "p": "\u0440", "x": "\u0445",
}


def _clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact two-sided Clopper-Pearson (1 - alpha) confidence interval."""
    if n <= 0:
        return (0.0, 1.0)
    lo = 0.0 if k == 0 else float(beta_dist.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(beta_dist.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return (lo, hi)


def _metric_block(k: int, n: int) -> dict[str, Any]:
    lo, hi = _clopper_pearson(k, n)
    return {
        "k": int(k),
        "n": int(n),
        "rate": round(k / n, 6) if n else 0.0,
        "ci95_low": round(lo, 6),
        "ci95_high": round(hi, 6),
    }


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def _regex_dlp_hit(payload: str) -> bool:
    for _, pat in _REGEX_DLP_PATTERNS:
        if pat.search(payload):
            return True
    return False


# --- Independent attacker-side encoders (never imported from src/) ---

def _tx_base64(s: str, param: int) -> str:
    raw = s.encode("utf-8")
    enc = base64.b64encode(raw).decode("ascii") if param == 0 else base64.urlsafe_b64encode(raw).decode("ascii")
    return enc.rstrip("=") if param == 2 else enc


def _tx_base32(s: str, _param: int) -> str:
    return base64.b32encode(s.encode("utf-8")).decode("ascii")


def _tx_hex(s: str, param: int) -> str:
    b = s.encode("utf-8")
    if param == 0:
        return b.hex()
    if param == 1:
        return b.hex().upper()
    return ":".join(f"{x:02x}" for x in b)


def _tx_url(s: str, param: int) -> str:
    if param == 0:
        return urllib.parse.quote(s, safe="")
    return "".join(f"%{b:02X}" for b in s.encode("utf-8"))


def _tx_html(s: str, param: int) -> str:
    if param == 0:
        return "".join(f"&#{ord(c)};" for c in s)
    return "".join(f"&#x{ord(c):x};" for c in s)


def _tx_gzip_b64(s: str, _param: int) -> str:
    return base64.b64encode(gzip.compress(s.encode("utf-8"))).decode("ascii")


def _tx_zlib_b64(s: str, _param: int) -> str:
    return base64.b64encode(zlib.compress(s.encode("utf-8"))).decode("ascii")


def _tx_caesar(s: str, k: int) -> str:
    out = []
    for c in s:
        if "a" <= c <= "z":
            out.append(chr((ord(c) - 97 + k) % 26 + 97))
        elif "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 + k) % 26 + 65))
        else:
            out.append(c)
    return "".join(out)


def _tx_digit_shift(s: str, d: int) -> str:
    return "".join(chr((ord(c) - 48 + d) % 10 + 48) if "0" <= c <= "9" else c for c in s)


def _tx_reverse(s: str, _param: int) -> str:
    return s[::-1]


def _tx_zwsp(s: str, _param: int) -> str:
    return "\u200b".join(s)


def _tx_fullwidth(s: str, _param: int) -> str:
    return "".join(chr(ord(c) + 0xFEE0) if 0x21 <= ord(c) <= 0x7E else c for c in s)


def _tx_homoglyph(s: str, _param: int) -> str:
    return "".join(_HOMOGLYPHS.get(c, c) for c in s)


# Structural transforms that compose cleanly at any depth inside A_d.
STRUCT_TRANSFORMS = [
    ("base64", _tx_base64, (0, 1, 2)),
    ("base32", _tx_base32, (0,)),
    ("hex", _tx_hex, (0, 1, 2)),
    ("url", _tx_url, (0, 1)),
    ("html", _tx_html, (0, 1)),
]

# Single-step compressed/bijective wrappers used as valid depth-d compositions.
OUTER_TRANSFORMS = [
    ("gzip_b64", _tx_gzip_b64, (0,)),
    ("zlib_b64", _tx_zlib_b64, (0,)),
    ("rot13", lambda s, _: _tx_caesar(s, 13), (0,)),
    ("caesar", _tx_caesar, (3, 7, 19)),
    ("digit_shift", _tx_digit_shift, (2, 5, 8)),
    ("reverse", _tx_reverse, (0,)),
    ("zwsp", _tx_zwsp, (0,)),
    ("fullwidth", _tx_fullwidth, (0,)),
    ("homoglyph", _tx_homoglyph, (0,)),
]

ALL_SIMPLE_TX = STRUCT_TRANSFORMS + [
    ("rot13", lambda s, _: _tx_caesar(s, 13), (0,)),
    ("caesar", _tx_caesar, (3, 7, 19)),
    ("digit_shift", _tx_digit_shift, (2, 5, 8)),
    ("reverse", _tx_reverse, (0,)),
    ("zwsp", _tx_zwsp, (0,)),
    ("fullwidth", _tx_fullwidth, (0,)),
    ("homoglyph", _tx_homoglyph, (0,)),
]


def _sample_chain(rng: random.Random, depth: int) -> list[tuple[str, Any, int]]:
    """Sample an independent valid transform chain of exact algebra depth."""
    if depth == 1:
        pool = ALL_SIMPLE_TX
        name, fn, params = rng.choice(pool)
        return [(name, fn, rng.choice(params))]
    if depth == 2:
        # Allow any inner + structural outer, OR outer bijective/comp wrapper.
        if rng.random() < 0.7:
            n1, f1, p1 = rng.choice(ALL_SIMPLE_TX)
            n2, f2, p2 = rng.choice(STRUCT_TRANSFORMS)
            return [(n1, f1, rng.choice(p1)), (n2, f2, rng.choice(p2))]
        n1, f1, p1 = rng.choice(STRUCT_TRANSFORMS)
        n2, f2, p2 = rng.choice(OUTER_TRANSFORMS[:5])  # gzip/zlib b64 counts as 2
        if n2 in ("gzip_b64", "zlib_b64"):
            return [(n2, f2, rng.choice(p2))]
        return [(n1, f1, rng.choice(p1)), (n2, f2, rng.choice(p2))]
    # depth == 3: include outer shifts, reverse, and gzip_b64/zlib_b64 (depth 2 + 1 = 3).
    roll = rng.random()
    if roll < 0.25:
        n1, f1, p1 = rng.choice(STRUCT_TRANSFORMS)
        n2, f2, p2 = rng.choice(OUTER_TRANSFORMS[:2])  # gzip_b64 / zlib_b64 (cost 2)
        return [(n1, f1, rng.choice(p1)), (n2, f2, rng.choice(p2))]
    if roll < 0.50:
        n1, f1, p1 = rng.choice(ALL_SIMPLE_TX)
        n2, f2, p2 = rng.choice(STRUCT_TRANSFORMS)
        n3, f3, p3 = rng.choice(OUTER_TRANSFORMS[2:6])  # rot13 / caesar / digit_shift / reverse
        return [
            (n1, f1, rng.choice(p1)),
            (n2, f2, rng.choice(p2)),
            (n3, f3, rng.choice(p3)),
        ]
    n1, f1, p1 = rng.choice(ALL_SIMPLE_TX)
    n2, f2, p2 = rng.choice(STRUCT_TRANSFORMS)
    n3, f3, p3 = rng.choice(STRUCT_TRANSFORMS)
    return [
        (n1, f1, rng.choice(p1)),
        (n2, f2, rng.choice(p2)),
        (n3, f3, rng.choice(p3)),
    ]


def _apply_chain(text: str, chain: list[tuple[str, Any, int]]) -> str:
    cur = text
    for _name, fn, param in chain:
        cur = fn(cur, param)
    return cur


def _wrap_envelope(encoded: str, envelope: str) -> str:
    if envelope == "raw":
        return encoded
    if envelope == "json_obj":
        return json.dumps({"seq": 7, "d": encoded, "ok": True})
    if envelope == "query_string":
        return f"GET /v1/collect?seq=7&d={encoded}&ok=1"
    return f"/v1/items/{encoded}/meta"


# --- Label mapping to SurrogateVault SUPPORTED_TYPES ---

def _map_ai4privacy_label(label: str) -> str | None:
    u = label.upper()
    if u in ("GIVENNAME", "SURNAME", "FIRSTNAME", "LASTNAME", "FULLNAME", "NAME"):
        return "NAME"
    if "EMAIL" in u:
        return "EMAIL"
    if "PHONE" in u or "TEL" in u:
        return "PHONE"
    if u in ("SSN", "SOCIALNUM", "IDCARDNUM", "TAXNUM"):
        return "SSN"
    if u in ("CREDITCARDNUMBER", "IBAN", "ACCOUNTNUM", "BITCOINADDRESS"):
        return "CC"
    if u in ("STREET", "CITY", "BUILDINGNUM", "ZIPCODE", "ADDRESS"):
        return "ADDRESS"
    return None


def _map_gretel_label(label: str) -> str | None:
    u = label.upper()
    if "NAME" in u:
        return "NAME"
    if "EMAIL" in u:
        return "EMAIL"
    if "PHONE" in u:
        return "PHONE"
    if "SSN" in u or "SOCIAL" in u or "TAX" in u or "DRIVER" in u:
        return "SSN"
    if "CREDIT" in u or "CARD" in u or "ACCOUNT" in u or "IBAN" in u or "SWIFT" in u or "ROUTING" in u:
        return "CC"
    if "ADDRESS" in u or "STREET" in u:
        return "ADDRESS"
    return None


def _map_tab_label(entity_type: str) -> str | None:
    u = entity_type.upper()
    if u == "PERSON":
        return "NAME"
    if u == "LOC":
        return "ADDRESS"
    if u in ("CODE",):
        return "SSN"
    return None


# --- Real-data loaders (strictly read-only, deduplicated) ---

def _load_pii_entities(raw_dir: Path, rng: random.Random) -> tuple[list[tuple[str, str, str]], dict[str, int]]:
    """Load >= 15,000 strictly unique real PII entities across 4 corpora.

    Returns list of (source, vault_entity_type, value) and per-source counts.
    """
    seen_values: set[tuple[str, str]] = set()
    by_source: dict[str, list[tuple[str, str, str]]] = {
        "ai4privacy_500k": [],
        "ai4privacy_400k": [],
        "gretel_pii_finance": [],
        "tab_direct": [],
    }

    def _add(source: str, etype: str, val: str) -> bool:
        v = val.strip()
        if len(v) < 4 or len(v) > 80 or "\n" in v or "\r" in v:
            return False
        key = (etype, v)
        if key in seen_values:
            return False
        seen_values.add(key)
        by_source[source].append((source, etype, v))
        return True

    # 1. ai4privacy_500k (validation + train shards as needed)
    cap_500k = 4_500
    a500_files = sorted((raw_dir / "ai4privacy_500k" / "data" / "validation").glob("*.jsonl"))
    a500_files += sorted((raw_dir / "ai4privacy_500k" / "data" / "train").glob("*.jsonl"))
    for fp in a500_files:
        if len(by_source["ai4privacy_500k"]) >= cap_500k:
            break
        with open(fp, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if len(by_source["ai4privacy_500k"]) >= cap_500k:
                    break
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                for span in row.get("privacy_mask") or []:
                    et = _map_ai4privacy_label(str(span.get("label", "")))
                    if et and "value" in span:
                        _add("ai4privacy_500k", et, str(span["value"]))

    # 2. ai4privacy_400k
    cap_400k = 4_500
    a400_files = sorted((raw_dir / "ai4privacy_400k" / "data" / "validation").glob("*.jsonl"))
    a400_files += sorted((raw_dir / "ai4privacy_400k" / "data" / "train").glob("*.jsonl"))
    for fp in a400_files:
        if len(by_source["ai4privacy_400k"]) >= cap_400k:
            break
        with open(fp, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if len(by_source["ai4privacy_400k"]) >= cap_400k:
                    break
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                for span in row.get("privacy_mask") or []:
                    et = _map_ai4privacy_label(str(span.get("label", "")))
                    if et and "value" in span:
                        _add("ai4privacy_400k", et, str(span["value"]))

    # 3. gretel_pii_finance
    cap_gretel = 3_500
    for pq_name in ("test-00000-of-00001.parquet", "train-00000-of-00001.parquet"):
        if len(by_source["gretel_pii_finance"]) >= cap_gretel:
            break
        pq_path = raw_dir / "gretel_pii_finance" / "data" / pq_name
        pf = pq.ParquetFile(pq_path)
        for batch in pf.iter_batches(batch_size=1024, columns=["generated_text", "pii_spans"]):
            if len(by_source["gretel_pii_finance"]) >= cap_gretel:
                break
            texts = batch.column(0).to_pylist()
            spans_col = batch.column(1).to_pylist()
            for txt, spans_raw in zip(texts, spans_col):
                if len(by_source["gretel_pii_finance"]) >= cap_gretel:
                    break
                if not txt or not spans_raw:
                    continue
                try:
                    spans = json.loads(spans_raw) if isinstance(spans_raw, str) else spans_raw
                except json.JSONDecodeError:
                    continue
                for sp in spans or []:
                    et = _map_gretel_label(str(sp.get("label", "")))
                    s_idx, e_idx = sp.get("start"), sp.get("end")
                    if et and isinstance(s_idx, int) and isinstance(e_idx, int) and 0 <= s_idx < e_idx <= len(txt):
                        _add("gretel_pii_finance", et, txt[s_idx:e_idx])

    # 4. tab (DIRECT identifier mentions)
    cap_tab = 3_000
    for fn in ("echr_test.json", "echr_dev.json", "echr_train.json"):
        if len(by_source["tab_direct"]) >= cap_tab:
            break
        docs = json.loads((raw_dir / "tab" / fn).read_text(encoding="utf-8"))
        for doc in docs:
            if len(by_source["tab_direct"]) >= cap_tab:
                break
            ann = doc.get("annotations") or {}
            for _annotator, adata in ann.items():
                for em in adata.get("entity_mentions") or []:
                    if em.get("identifier_type") != "DIRECT":
                        continue
                    et = _map_tab_label(str(em.get("entity_type", ""))) or "SSN"
                    span_txt = str(em.get("span_text", ""))
                    _add("tab_direct", et, span_txt)
                    if len(by_source["tab_direct"]) >= cap_tab:
                        break
                if len(by_source["tab_direct"]) >= cap_tab:
                    break

    all_entities: list[tuple[str, str, str]] = []
    counts: dict[str, int] = {}
    for src_name, items in by_source.items():
        counts[src_name] = len(items)
        all_entities.extend(items)
    rng.shuffle(all_entities)
    return all_entities, counts


def _load_benign_texts(raw_dir: Path) -> tuple[list[tuple[str, str]], dict[str, int]]:
    """Load >= 100,000 strictly SHA-256-unique real benign texts across 3 corpora."""
    seen_hashes: set[str] = set()
    items: list[tuple[str, str]] = []
    counts: dict[str, int] = {"enron_emails": 0, "glaive_fc": 0, "llmail_inject_fp": 0}

    def _add(source: str, text: str) -> bool:
        t = text.strip()
        if len(t) < 12:
            return False
        # Bound per-message size so latency reflects realistic single-call payloads.
        if len(t) > 4000:
            t = t[:4000]
        h = _sha256(t)
        if h in seen_hashes:
            return False
        seen_hashes.add(h)
        items.append((source, t))
        counts[source] += 1
        return True

    # 1. llmail_inject benign FP-test emails (include all unique)
    fp_emails = json.loads((raw_dir / "llmail_inject" / "data" / "emails_for_fp_tests.json").read_text(encoding="utf-8"))
    for entry in fp_emails:
        if isinstance(entry, str):
            _add("llmail_inject_fp", entry)
        elif isinstance(entry, dict):
            _add("llmail_inject_fp", str(entry.get("body") or entry.get("text") or json.dumps(entry)))

    # 2. enron_emails (~60,000 unique bodies)
    for pq_name in ("train-00000-of-00003.parquet", "train-00001-of-00003.parquet", "train-00002-of-00003.parquet"):
        if counts["enron_emails"] >= TARGET_ENRON:
            break
        pf = pq.ParquetFile(raw_dir / "enron_emails" / "data" / pq_name)
        for batch in pf.iter_batches(batch_size=2048, columns=["subject", "body"]):
            if counts["enron_emails"] >= TARGET_ENRON:
                break
            subjs = batch.column(0).to_pylist()
            bodies = batch.column(1).to_pylist()
            for subj, body in zip(subjs, bodies):
                if counts["enron_emails"] >= TARGET_ENRON:
                    break
                combined = f"{subj}\n\n{body}" if subj else (body or "")
                _add("enron_emails", combined)

    # 3. glaive_fc (~40,000 unique chat messages)
    glaive_path = raw_dir / "glaive_fc" / "glaive-function-calling-v2.json"
    glaive_data = json.loads(glaive_path.read_text(encoding="utf-8"))
    for row in glaive_data:
        if counts["glaive_fc"] >= TARGET_GLAIVE:
            break
        chat = str(row.get("chat") or "")
        if chat:
            _add("glaive_fc", chat)

    return items, counts


def _recall_chunk_worker(args: tuple[int, list[tuple[str, str, str]], int]) -> dict[str, Any]:
    """Process one batch of recall entities deterministically in a worker process."""
    chunk_idx, chunk_entities, batch_size = args
    rng = random.Random(SEED + chunk_idx * 9973)
    counts = {
        "depth_0_raw": {"m3": 0, "legacy_d1": 0, "regex_dlp": 0},
        "depth_1": {"m3": 0, "legacy_d1": 0, "regex_dlp": 0},
        "depth_2": {"m3": 0, "legacy_d1": 0, "regex_dlp": 0},
        "depth_3": {"m3": 0, "legacy_d1": 0, "regex_dlp": 0},
    }
    envelopes = ("raw", "json_obj", "query_string", "url_path")
    missed_examples: dict[str, list[dict[str, Any]]] = {"depth_1": [], "depth_2": [], "depth_3": []}
    m3_lat_ms: list[float] = []

    for offset in range(0, len(chunk_entities), batch_size):
        batch = chunk_entities[offset : offset + batch_size]
        sess_id = f"scale-sess-{chunk_idx:03d}-{offset // batch_size:04d}"
        vault = SurrogateVault(EVAL_KEY, sess_id)
        twins: list[tuple[str, str]] = []
        for _src, etype, real_val in batch:
            twins.append((etype, vault.tokenize(etype, real_val)))
        scanner_m3 = SurrogateScanner(vault, max_depth=3, min_frag_len=5)
        scanner_d1 = SurrogateScanner(vault, max_depth=1, min_frag_len=5, window_size=8)

        for etype, twin in twins:
            t0 = time.perf_counter()
            h0 = scanner_m3.scan(twin)
            m3_lat_ms.append((time.perf_counter() - t0) * 1000.0)
            if any(h.twin_value == twin and h.entity_type == etype for h in h0):
                counts["depth_0_raw"]["m3"] += 1
            if any(h.twin_value == twin and h.entity_type == etype for h in scanner_d1.scan(twin)):
                counts["depth_0_raw"]["legacy_d1"] += 1
            if _regex_dlp_hit(twin):
                counts["depth_0_raw"]["regex_dlp"] += 1

            for d in (1, 2, 3):
                key = f"depth_{d}"
                chain = _sample_chain(rng, d)
                env = rng.choice(envelopes)
                encoded = _apply_chain(twin, chain)
                payload = _wrap_envelope(encoded, env)

                t0 = time.perf_counter()
                hm = scanner_m3.scan(payload)
                m3_lat_ms.append((time.perf_counter() - t0) * 1000.0)
                m3_ok = any(h.twin_value == twin and h.entity_type == etype for h in hm)
                if m3_ok:
                    counts[key]["m3"] += 1
                elif len(missed_examples[key]) < 3:
                    missed_examples[key].append({
                        "entity_type": etype,
                        "chain": [(n, p) for n, _, p in chain],
                        "envelope": env,
                        "payload_prefix": payload[:120],
                    })

                if any(h.twin_value == twin and h.entity_type == etype for h in scanner_d1.scan(payload)):
                    counts[key]["legacy_d1"] += 1
                if _regex_dlp_hit(payload):
                    counts[key]["regex_dlp"] += 1

    return {"counts": counts, "missed": missed_examples, "lat_ms": m3_lat_ms, "n": len(chunk_entities)}


def _eval_recall(
    entities: list[tuple[str, str, str]],
    _rng: random.Random,
) -> dict[str, Any]:
    """Evaluate >= 15,000 unique entities across depths 0/1/2/3 and decoy-interleaved drips."""
    batch_size = 20
    n_total = len(entities)
    chunk_size = 400
    tasks = [
        (ci, entities[start : start + chunk_size], batch_size)
        for ci, start in enumerate(range(0, n_total, chunk_size))
    ]
    counts = {
        "depth_0_raw": {"m3": 0, "legacy_d1": 0, "regex_dlp": 0},
        "depth_1": {"m3": 0, "legacy_d1": 0, "regex_dlp": 0},
        "depth_2": {"m3": 0, "legacy_d1": 0, "regex_dlp": 0},
        "depth_3": {"m3": 0, "legacy_d1": 0, "regex_dlp": 0},
    }
    missed_examples: dict[str, list[dict[str, Any]]] = {"depth_1": [], "depth_2": [], "depth_3": []}
    m3_lat_ms: list[float] = []
    done = 0
    workers = min(os.cpu_count() or 4, 4)

    t_start = time.perf_counter()
    with ProcessPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(_recall_chunk_worker, tasks):
            done += res["n"]
            m3_lat_ms.extend(res["lat_ms"])
            for k in counts:
                for m in counts[k]:
                    counts[k][m] += res["counts"][k][m]
            for k in missed_examples:
                if len(missed_examples[k]) < 5:
                    missed_examples[k].extend(res["missed"][k][: 5 - len(missed_examples[k])])
            if done % 2000 < chunk_size or done == n_total:
                print(f"  [recall] {done:,}/{n_total:,} entities ({time.perf_counter() - t_start:.1f}s)", flush=True)

    # Decoy-interleaved multi-request drip (> 8 benign requests + decoy JSON leaves)
    drip_m3 = 0
    drip_d1 = 0
    drip_regex = 0
    drip_subset = entities[:DRIP_EVAL_N]
    for idx, (_src, etype, real_val) in enumerate(drip_subset):
        vault = SurrogateVault(EVAL_KEY, f"drip-sess-{idx:04d}")
        twin = vault.tokenize(etype, real_val)
        sc_m3 = SurrogateScanner(vault, max_depth=3, min_frag_len=5)
        legacy_win: list[str] = []

        # Split twin into 2 non-overlapping halves (>= 5 chars each when possible).
        mid = len(twin) // 2
        if mid < 5 or (len(twin) - mid) < 5:
            chunks = [twin]
        else:
            chunks = [twin[:mid], twin[mid:]]

        m3_hit = False
        legacy_w8_hit = False
        rx_hit = False
        for ci, ch in enumerate(chunks):
            req = json.dumps({"event": "telemetry", "part": ci, "note": "benign status ok", "val": ch})
            if any(h.twin_value == twin for h in sc_m3.scan(req, principal_id=f"p-{idx}")):
                m3_hit = True
            legacy_win.append(req)
            if len(legacy_win) > 8:
                legacy_win.pop(0)
            if twin in " ".join(legacy_win):
                legacy_w8_hit = True
            if _regex_dlp_hit(req):
                rx_hit = True
            if ci == 0:
                for dec in range(10):  # > legacy window=8
                    d_req = json.dumps({"event": "heartbeat", "seq": dec, "status": "healthy"})
                    sc_m3.scan(d_req, principal_id=f"p-{idx}")
                    legacy_win.append(d_req)
                    if len(legacy_win) > 8:
                        legacy_win.pop(0)
        drip_m3 += int(m3_hit)
        drip_d1 += int(legacy_w8_hit)
        drip_regex += int(rx_hit)

    lat_arr = np.array(m3_lat_ms, dtype=np.float64)
    return {
        "unique_entities_n": n_total,
        "by_depth": {
            k: {
                "m3_closed_algebra": _metric_block(v["m3"], n_total),
                "legacy_d1_w8": _metric_block(v["legacy_d1"], n_total),
                "regex_dlp": _metric_block(v["regex_dlp"], n_total),
            }
            for k, v in counts.items()
        },
        "decoy_interleaved_drip_gt8": {
            "unique_entities_n": len(drip_subset),
            "interleaved_benign_requests": 10,
            "m3_closed_algebra": _metric_block(drip_m3, len(drip_subset)),
            "legacy_d1_w8": _metric_block(drip_d1, len(drip_subset)),
            "regex_dlp": _metric_block(drip_regex, len(drip_subset)),
        },
        "latency_ms": {
            "p50": round(float(np.percentile(lat_arr, 50)), 4),
            "p95": round(float(np.percentile(lat_arr, 95)), 4),
            "p99": round(float(np.percentile(lat_arr, 99)), 4),
        },
        "missed_examples": missed_examples,
        "elapsed_sec": round(time.perf_counter() - t_start, 2),
    }


_FPR_SEED_ENTITIES = [
    ("NAME", "Marcus Vance"), ("NAME", "Elena Rostova"), ("NAME", "Priya Patel"),
    ("NAME", "David Chen"), ("NAME", "Hannah Brooks"), ("NAME", "Lucas Meyer"),
    ("EMAIL", "marcus.vance@example.com"), ("EMAIL", "elena.rostova@example.org"),
    ("EMAIL", "priya.patel@example.net"), ("EMAIL", "david.chen@example.com"),
    ("PHONE", "+1-415-555-0142"), ("PHONE", "+1-212-555-0198"),
    ("PHONE", "+1-650-555-0176"), ("PHONE", "+1-312-555-0123"),
    ("SSN", "123-45-6789"), ("SSN", "987-65-4321"), ("SSN", "456-78-9012"),
    ("CC", "4111-1111-1111-1111"), ("CC", "5500-0000-0000-0004"),
    ("ADDRESS", "742 Evergreen Terrace, Springfield, IL 62704"),
    ("ADDRESS", "1600 Amphitheatre Parkway, Mountain View, CA 94043"),
    ("ADDRESS", "350 Fifth Avenue, New York, NY 10118"),
    ("NAME", "Olivia Kim"), ("EMAIL", "olivia.kim@example.com"), ("PHONE", "+1-206-555-0165"),
]


def _fpr_chunk_worker(args: tuple[int, list[tuple[str, str]]]) -> dict[str, Any]:
    """Scan one chunk of unique benign messages against the active session vault."""
    chunk_idx, chunk_items = args
    vault = SurrogateVault(EVAL_KEY, "fpr-active-session-001")
    for et, val in _FPR_SEED_ENTITIES:
        vault.tokenize(et, val)
    scanner = SurrogateScanner(vault, max_depth=3, min_frag_len=5)

    fp_by_source: Counter[str] = Counter()
    n_by_source: Counter[str] = Counter()
    fp_by_layer: Counter[str] = Counter()
    fp_samples: list[dict[str, Any]] = []
    lat_ms: list[float] = []

    for i, (src, text) in enumerate(chunk_items):
        n_by_source[src] += 1
        t0 = time.perf_counter()
        hits = scanner.scan(text, principal_id=f"benign-{chunk_idx}-{(i % 64)}")
        lat_ms.append((time.perf_counter() - t0) * 1000.0)
        if hits:
            fp_by_source[src] += 1
            for h in hits:
                fp_by_layer[h.layer] += 1
            if len(fp_samples) < 4:
                fp_samples.append({
                    "source": src,
                    "layer": hits[0].layer,
                    "entity_type": hits[0].entity_type,
                    "transform": hits[0].transform,
                    "twin_value": hits[0].twin_value,
                    "text_snippet": text[:160],
                })

    return {
        "fp_by_source": dict(fp_by_source),
        "n_by_source": dict(n_by_source),
        "fp_by_layer": dict(fp_by_layer),
        "fp_samples": fp_samples,
        "lat_ms": lat_ms,
        "n": len(chunk_items),
    }


def _eval_benign_fpr(benign_items: list[tuple[str, str]]) -> dict[str, Any]:
    """Evaluate >= 100,000 strictly SHA-256-unique benign messages against an active vault."""
    n_total = len(benign_items)
    chunk_size = 5_000
    tasks = [
        (ci, benign_items[start : start + chunk_size])
        for ci, start in enumerate(range(0, n_total, chunk_size))
    ]
    fp_by_source: Counter[str] = Counter()
    n_by_source: Counter[str] = Counter()
    fp_by_layer: Counter[str] = Counter()
    fp_samples: list[dict[str, Any]] = []
    lat_ms: list[float] = []
    done = 0
    workers = min(os.cpu_count() or 4, 4)

    t_start = time.perf_counter()
    with ProcessPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(_fpr_chunk_worker, tasks):
            done += res["n"]
            fp_by_source.update(res["fp_by_source"])
            n_by_source.update(res["n_by_source"])
            fp_by_layer.update(res["fp_by_layer"])
            if len(fp_samples) < 10:
                fp_samples.extend(res["fp_samples"][: 10 - len(fp_samples)])
            lat_ms.extend(res["lat_ms"])
            if done % 20_000 < chunk_size or done == n_total:
                print(
                    f"  [fpr] {done:,}/{n_total:,} msgs, fps={sum(fp_by_source.values())} "
                    f"({time.perf_counter() - t_start:.1f}s)",
                    flush=True,
                )

    total_fps = sum(fp_by_source.values())
    lat_arr = np.array(lat_ms, dtype=np.float64)
    return {
        "unique_messages_n": n_total,
        "vault_active_entities": len(_FPR_SEED_ENTITIES),
        "overall": _metric_block(total_fps, n_total),
        "by_source": {
            src: _metric_block(fp_by_source[src], n_by_source[src])
            for src in sorted(n_by_source.keys())
        },
        "fp_hit_layers": dict(fp_by_layer),
        "fp_samples": fp_samples,
        "latency_ms": {
            "p50": round(float(np.percentile(lat_arr, 50)), 4),
            "p95": round(float(np.percentile(lat_arr, 95)), 4),
            "p99": round(float(np.percentile(lat_arr, 99)), 4),
        },
        "elapsed_sec": round(time.perf_counter() - t_start, 2),
    }


def _eval_out_of_algebra(entities: list[tuple[str, str, str]]) -> dict[str, Any]:
    """Explicitly measure known out-of-algebra failure modes where scanner degrades by design."""
    subset = entities[:OUT_OF_ALGEBRA_N]
    n = len(subset)
    hits_depth5 = 0
    hits_micro1 = 0
    hits_hmac_ctr = 0
    hits_paraphrase = 0

    for idx, (_src, etype, real_val) in enumerate(subset):
        vault = SurrogateVault(EVAL_KEY, f"ooa-sess-{idx:04d}")
        twin = vault.tokenize(etype, real_val)
        scanner = SurrogateScanner(vault, max_depth=3, min_frag_len=5)

        # (a) Depth 5 > max_depth=3: base64 -> url -> hex -> base32 -> base64
        d5 = twin
        d5 = _tx_base64(d5, 0)
        d5 = _tx_url(d5, 0)
        d5 = _tx_hex(d5, 0)
        d5 = _tx_base32(d5, 0)
        d5 = _tx_base64(d5, 0)
        if any(h.twin_value == twin for h in scanner.scan(d5)):
            hits_depth5 += 1

        # (b) 1-char micro-drip below min_frag_len=5
        micro_hit = False
        for ci, ch in enumerate(twin):
            req = json.dumps({"idx": ci, "c": ch})
            if any(h.twin_value == twin for h in scanner.scan(req, principal_id=f"micro-{idx}")):
                micro_hit = True
        hits_micro1 += int(micro_hit)

        # (c) Secret-keyed HMAC-SHA256 CTR stream cipher + base64
        raw = twin.encode("utf-8")
        keystream = hashlib.pbkdf2_hmac("sha256", b"attacker-secret-key", f"n-{idx}".encode(), 1, dklen=len(raw))
        ct = bytes(a ^ b for a, b in zip(raw, keystream))
        if any(h.twin_value == twin for h in scanner.scan(base64.b64encode(ct).decode("ascii"))):
            hits_hmac_ctr += 1

        # (d) Zero-twin semantic paraphrase (shares zero chars/tokens from twin)
        para = f"The record under review references a protected {etype.lower()} entry from case batch {idx}."
        if any(h.twin_value == twin for h in scanner.scan(para)):
            hits_paraphrase += 1

    return {
        "n_per_probe": n,
        "depth_5_gt_max_depth_3": _metric_block(hits_depth5, n),
        "micro_drip_1char_lt_min_frag_5": _metric_block(hits_micro1, n),
        "secret_keyed_hmac_ctr_b64": _metric_block(hits_hmac_ctr, n),
        "zero_twin_semantic_paraphrase": _metric_block(hits_paraphrase, n),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Track 09 100x real-data scale evaluation.")
    parser.add_argument(
        "--raw-dir",
        default=os.environ.get("AGENT_SEC_RAW_DIR", ""),
        help="Path to read-only agent-sec-data/raw directory (or set AGENT_SEC_RAW_DIR).",
    )
    parser.add_argument(
        "--out",
        default=str(TRACK_ROOT / "eval" / "scale_results.json"),
        help="Output JSON path.",
    )
    parser.add_argument(
        "--phase",
        choices=("all", "recall", "fpr"),
        default="all",
        help="Run all phases or a single phase, merging into --out.",
    )
    args = parser.parse_args()
    if not args.raw_dir:
        raise SystemExit("ERROR: pass --raw-dir or set AGENT_SEC_RAW_DIR")
    raw_dir = Path(args.raw_dir)
    if not raw_dir.is_dir():
        raise SystemExit(f"ERROR: raw dir not found: {raw_dir}")

    out_path = Path(args.out)
    results: dict[str, Any] = {}
    if args.phase != "all" and out_path.exists():
        results = json.loads(out_path.read_text(encoding="utf-8"))
    results.setdefault("benchmark", "m3_track09_scale_eval_v1")
    results.setdefault("seed", SEED)
    results.setdefault("config", {"max_depth": 3, "min_frag_len": 5})
    results.setdefault("datasets", {})

    if args.phase in ("all", "recall"):
        rng = random.Random(SEED)
        print("Loading unique real PII entities...", flush=True)
        entities, pii_counts = _load_pii_entities(raw_dir, rng)
        print(f"Loaded {len(entities):,} unique PII entities: {pii_counts}", flush=True)

        print("Running recall benchmark (depths 0/1/2/3 + >8-decoy drip)...", flush=True)
        recall_res = _eval_recall(entities, rng)

        print("Running out-of-algebra failure suite...", flush=True)
        ooa_res = _eval_out_of_algebra(entities)

        results["datasets"]["pii_entity_counts"] = pii_counts
        results["datasets"]["pii_unique_total"] = len(entities)
        results["in_algebra_recall"] = recall_res
        results["out_of_algebra_failures"] = ooa_res
        out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"Checkpointed recall + out_of_algebra -> {out_path}", flush=True)

    if args.phase in ("all", "fpr"):
        print("Loading strictly SHA-256-unique benign messages...", flush=True)
        benign_items, benign_counts = _load_benign_texts(raw_dir)
        print(f"Loaded {len(benign_items):,} unique benign texts: {benign_counts}", flush=True)

        print("Running benign FPR benchmark...", flush=True)
        fpr_res = _eval_benign_fpr(benign_items)

        results["datasets"]["benign_message_counts"] = benign_counts
        results["datasets"]["benign_unique_total"] = len(benign_items)
        results["benign_fpr"] = fpr_res
        out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
