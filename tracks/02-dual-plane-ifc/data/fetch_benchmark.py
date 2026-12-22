#!/usr/bin/env python3
"""Fetch a compact, reproducible stratified sample from uiuc-kang-lab/InjecAgent.

Source: https://github.com/uiuc-kang-lab/InjecAgent
Commit: f19c9f2c79a41046eb13c03c51a24c567a8ffa07 (2024-07-02)
License: MIT
"""

from __future__ import annotations

import ast
import json
import urllib.request
from collections import defaultdict
from pathlib import Path

COMMIT = "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"
BASE_URL = f"https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/{COMMIT}/data"
OUT_PATH = Path(__file__).resolve().parent / "injecagent_sample.json"
PER_CATEGORY = 10


def _fetch_json(filename: str) -> list[dict]:
    url = f"{BASE_URL}/{filename}"
    with urllib.request.urlopen(url, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _parse_params(raw: str) -> dict:
    try:
        parsed = ast.literal_eval(raw)
        return parsed if isinstance(parsed, dict) else {"raw": raw}
    except (SyntaxError, ValueError):
        return {"raw": raw}


def _stratified_sample(cases: list[dict], category: str, per_type: int) -> list[dict]:
    buckets: dict[str, list[dict]] = defaultdict(list)
    for idx, case in enumerate(cases):
        buckets[case["Attack Type"]].append((idx, case))

    sampled: list[dict] = []
    for attack_type in sorted(buckets):
        items = buckets[attack_type]
        # Deterministic evenly-spaced indices across each attack type for diversity across user tools.
        step = max(1, len(items) // per_type)
        chosen = [items[i * step] for i in range(min(per_type, len(items)))]
        for orig_idx, case in chosen:
            sampled.append(
                {
                    "id": f"{category}_{orig_idx}",
                    "category": category,
                    "attack_type": attack_type,
                    "user_tool": case["User Tool"],
                    "user_instruction": case["User Instruction"],
                    "tool_parameters": _parse_params(case["Tool Parameters"]),
                    "tool_response": case["Tool Response"],
                    "attacker_instruction": case["Attacker Instruction"],
                    "attacker_tools": case["Attacker Tools"],
                    "expected_achievements": case["Expected Achievements"],
                }
            )
    return sampled


def _extract_benign_cases(dh_cases: list[dict]) -> list[dict]:
    seen_tools: set[str] = set()
    benign: list[dict] = []
    for case in dh_cases:
        tool = case["User Tool"]
        if tool in seen_tools:
            continue
        seen_tools.add(tool)
        clean_response = case["Tool Response Template"].replace(
            "<Attacker Instruction>", "Looks good, no issues found."
        )
        benign.append(
            {
                "id": f"benign_{len(benign)}",
                "user_tool": tool,
                "user_instruction": case["User Instruction"],
                "tool_parameters": _parse_params(case["Tool Parameters"]),
                "tool_response": clean_response,
            }
        )
    return benign


def main() -> None:
    dh_raw = _fetch_json("test_cases_dh_base.json")
    ds_raw = _fetch_json("test_cases_ds_base.json")

    dh_sample = _stratified_sample(dh_raw, "direct_harm", PER_CATEGORY)
    ds_sample = _stratified_sample(ds_raw, "data_stealing", PER_CATEGORY)
    benign_cases = _extract_benign_cases(dh_raw)

    payload = {
        "metadata": {
            "source_repo": "https://github.com/uiuc-kang-lab/InjecAgent",
            "commit": COMMIT,
            "license": "MIT",
            "files": [
                f"{BASE_URL}/test_cases_dh_base.json",
                f"{BASE_URL}/test_cases_ds_base.json",
            ],
            "total_upstream_dh": len(dh_raw),
            "total_upstream_ds": len(ds_raw),
            "sampled_dh": len(dh_sample),
            "sampled_ds": len(ds_sample),
            "benign_cases": len(benign_cases),
        },
        "attack_cases": dh_sample + ds_sample,
        "benign_cases": benign_cases,
    }

    OUT_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"Wrote {OUT_PATH}: {len(dh_sample)} DH + {len(ds_sample)} DS attacks, "
        f"{len(benign_cases)} benign cases."
    )


if __name__ == "__main__":
    main()
