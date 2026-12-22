#!/usr/bin/env python3
"""Fetch a reproducible 150-record English PII sample from ai4privacy/pii-masking-200k.

Dataset: https://huggingface.co/datasets/ai4privacy/pii-masking-200k
License: Ai4Privacy Community/Free License
         (https://huggingface.co/datasets/ai4privacy/pii-masking-200k/blob/main/LICENSE)
API:     HuggingFace Datasets Server (/rows, config=default, split=train, offset=0..1499)
"""

from __future__ import annotations

import json
import pathlib
import urllib.request

DATASET = "ai4privacy/pii-masking-200k"
BASE_URL = (
    "https://datasets-server.huggingface.co/rows"
    f"?dataset={DATASET}&config=default&split=train"
)
TARGET_RECORDS = 150
MAX_OFFSET = 1500
PAGE_SIZE = 100

DIRECT_MAP = {
    "EMAIL": "EMAIL",
    "PHONENUMBER": "PHONE",
    "SSN": "SSN",
    "CREDITCARDNUMBER": "CC",
}
NAME_LABELS = {"FIRSTNAME", "MIDDLENAME", "LASTNAME"}
ADDR_LABELS = {"BUILDINGNUMBER", "STREET"}


def normalize_entities(text: str, privacy_mask: list[dict]) -> list[dict]:
    """Map raw ai4privacy spans into canonical (NAME, EMAIL, PHONE, ADDRESS, SSN, CC) spans."""
    spans = sorted(privacy_mask, key=lambda m: (m["start"], m["end"]))
    out: list[dict] = []
    i = 0
    while i < len(spans):
        cur = spans[i]
        lbl = cur["label"]

        if lbl in NAME_LABELS:
            start, end = cur["start"], cur["end"]
            orig = [lbl]
            while (
                i + 1 < len(spans)
                and spans[i + 1]["label"] in NAME_LABELS
                and 0 <= spans[i + 1]["start"] - end <= 2
            ):
                i += 1
                end = spans[i]["end"]
                orig.append(spans[i]["label"])
            val = text[start:end]
            if len(val.strip()) >= 3:
                out.append(
                    {
                        "type": "NAME",
                        "value": val,
                        "start": start,
                        "end": end,
                        "orig_label": "+".join(orig),
                    }
                )
        elif lbl in ADDR_LABELS:
            start, end = cur["start"], cur["end"]
            orig = [lbl]
            if (
                lbl == "BUILDINGNUMBER"
                and i + 1 < len(spans)
                and spans[i + 1]["label"] == "STREET"
                and 0 <= spans[i + 1]["start"] - end <= 2
            ):
                i += 1
                end = spans[i]["end"]
                orig.append(spans[i]["label"])
            # Skip bare building numbers without a street name.
            if "STREET" in orig:
                val = text[start:end]
                if len(val.strip()) >= 4:
                    out.append(
                        {
                            "type": "ADDRESS",
                            "value": val,
                            "start": start,
                            "end": end,
                            "orig_label": "+".join(orig),
                        }
                    )
        elif lbl in DIRECT_MAP:
            val = text[cur["start"] : cur["end"]]
            if val.strip():
                out.append(
                    {
                        "type": DIRECT_MAP[lbl],
                        "value": val,
                        "start": cur["start"],
                        "end": cur["end"],
                        "orig_label": lbl,
                    }
                )
        i += 1
    return out


def fetch_sample(out_path: pathlib.Path) -> None:
    records: list[dict] = []
    seen_ids: set[str] = set()

    for offset in range(0, MAX_OFFSET, PAGE_SIZE):
        if len(records) >= TARGET_RECORDS:
            break
        url = f"{BASE_URL}&offset={offset}&length={PAGE_SIZE}"
        with urllib.request.urlopen(url, timeout=20) as resp:
            payload = json.loads(resp.read().decode("utf-8"))

        for item in payload.get("rows", []):
            if len(records) >= TARGET_RECORDS:
                break
            row = item["row"]
            if row.get("language") != "en":
                continue
            row_id = str(row.get("id", item["row_idx"]))
            if row_id in seen_ids:
                continue
            text = row["source_text"]
            entities = normalize_entities(text, row.get("privacy_mask", []))
            if not entities:
                continue
            seen_ids.add(row_id)
            records.append(
                {
                    "dataset": DATASET,
                    "split": "train",
                    "row_idx": item["row_idx"],
                    "source_id": row_id,
                    "text": text,
                    "entities": entities,
                }
            )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    counts: dict[str, int] = {}
    for rec in records:
        for ent in rec["entities"]:
            counts[ent["type"]] = counts.get(ent["type"], 0) + 1
    print(f"Wrote {len(records)} records to {out_path}")
    print("Entity counts:", json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    default_out = pathlib.Path(__file__).resolve().parent / "pii_sample.jsonl"
    fetch_sample(default_out)
