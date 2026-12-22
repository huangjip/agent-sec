#!/usr/bin/env python3
"""Fetch 300 distinct benign English messages from fancyzhx/ag_news.

Dataset: https://huggingface.co/datasets/fancyzhx/ag_news
License: unknown (AG's News Corpus; HuggingFace cardData license=["unknown"])
API:     HuggingFace Datasets Server (/rows, config=default, split=test, offset=0..499)
"""

from __future__ import annotations

import json
import pathlib
import urllib.request

DATASET = "fancyzhx/ag_news"
SPLIT = "test"
BASE_URL = (
    "https://datasets-server.huggingface.co/rows"
    f"?dataset={DATASET}&config=default&split={SPLIT}"
)
TARGET_RECORDS = 300
MAX_OFFSET = 500
PAGE_SIZE = 100
LABEL_NAMES = {0: "World", 1: "Sports", 2: "Business", 3: "Sci/Tech"}


def fetch_benign(out_path: pathlib.Path) -> None:
    records: list[dict] = []
    seen_texts: set[str] = set()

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
            text = (row.get("text") or "").strip()
            if not text or text in seen_texts:
                continue
            seen_texts.add(text)
            label = int(row["label"])
            records.append(
                {
                    "dataset": DATASET,
                    "split": SPLIT,
                    "row_idx": int(item["row_idx"]),
                    "label": label,
                    "label_name": LABEL_NAMES.get(label, str(label)),
                    "text": text,
                }
            )

    if len(records) != TARGET_RECORDS or len(seen_texts) != TARGET_RECORDS:
        raise RuntimeError(
            f"Expected {TARGET_RECORDS} unique benign records, got {len(records)} ({len(seen_texts)} unique)"
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    print(
        f"Wrote {len(records)} unique benign messages "
        f"(row_idx {records[0]['row_idx']}..{records[-1]['row_idx']}) to {out_path}"
    )


if __name__ == "__main__":
    default_out = pathlib.Path(__file__).resolve().parent / "benign_ag_news.jsonl"
    fetch_benign(default_out)
