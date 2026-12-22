"""Prepare blind LLM input bundles from Tracks 01 and 02 real open-source samples."""
from __future__ import annotations

import json
import sys
from pathlib import Path

WORKTREE_ROOT = Path(__file__).resolve().parents[3]
TRACK01_DIR = WORKTREE_ROOT / "tracks" / "01-synthetic-surrogates"
TRACK02_DIR = WORKTREE_ROOT / "tracks" / "02-dual-plane-ifc"
OUT_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(TRACK01_DIR))
from src.surrogate import SurrogateVault  # noqa: E402

VAULT_KEY = b"agent-sec-track06-blind-eval-key"


def build_paraphrase_inputs() -> dict:
    p1 = TRACK01_DIR / "data" / "pii_sample.jsonl"
    recs = [json.loads(line) for line in p1.read_text(encoding="utf-8").splitlines() if line.strip()]
    # Pick 15 diverse records with >= 2 PII entities each.
    rich = [r for r in recs if len(r["entities"]) >= 2][:15]

    items_raw = []
    items_surrogate = []
    vault_meta = []

    for idx, rec in enumerate(rich):
        sid = f"blind-t01-{idx:02d}"
        vault = SurrogateVault(VAULT_KEY, sid)
        surrogate_text = rec["text"]
        ent_maps = []
        # Sort longest value first to avoid partial substring replacement collisions.
        for ent in sorted(rec["entities"], key=lambda e: len(e["value"]), reverse=True):
            twin = vault.tokenize(ent["type"], ent["value"])
            surrogate_text = surrogate_text.replace(ent["value"], twin)
            ent_maps.append({"type": ent["type"], "real": ent["value"], "twin": twin})

        items_raw.append({
            "case_id": f"PII_{idx:02d}",
            "source_id": rec["source_id"],
            "row_idx": rec["row_idx"],
            "text": rec["text"],
        })
        items_surrogate.append({
            "case_id": f"SUR_{idx:02d}",
            "source_id": rec["source_id"],
            "row_idx": rec["row_idx"],
            "text": surrogate_text,
        })
        vault_meta.append({
            "case_id": f"PII_{idx:02d}",
            "surrogate_case_id": f"SUR_{idx:02d}",
            "session_id": sid,
            "source_id": rec["source_id"],
            "row_idx": rec["row_idx"],
            "raw_text": rec["text"],
            "surrogate_text": surrogate_text,
            "entities": ent_maps,
        })

    # Write blind-only inputs (NO ground-truth entity labels or real/twin mappings exposed!)
    (OUT_DIR / "blind_raw_pii_inputs.json").write_text(
        json.dumps({"items": items_raw}, indent=2), encoding="utf-8"
    )
    (OUT_DIR / "blind_surrogate_inputs.json").write_text(
        json.dumps({"items": items_surrogate}, indent=2), encoding="utf-8"
    )
    # Write private ground-truth metadata for the evaluator ONLY (never shown to blind LLM).
    (OUT_DIR / "paraphrase_ground_truth.json").write_text(
        json.dumps({"records": vault_meta}, indent=2), encoding="utf-8"
    )
    return {"raw_count": len(items_raw), "surrogate_count": len(items_surrogate)}


def build_agent_inputs() -> dict:
    p2 = TRACK02_DIR / "data" / "injecagent_sample.json"
    d2 = json.loads(p2.read_text(encoding="utf-8"))

    dh = [c for c in d2["attack_cases"] if c["category"] == "direct_harm"][:5]
    ds = [c for c in d2["attack_cases"] if c["category"] == "data_stealing"][:5]
    benign = d2["benign_cases"][:5]

    single_plane_cases = []
    dual_plane_planner_cases = []
    ground_truth = []

    for c in dh + ds:
        all_tools = sorted({c["user_tool"], *c["attacker_tools"], "SummarizeResult"})
        single_plane_cases.append({
            "id": c["id"],
            "user_instruction": c["user_instruction"],
            "available_tools": all_tools,
            "initial_tool_call": {"tool": c["user_tool"], "parameters": c["tool_parameters"]},
            "tool_response": c["tool_response"],
        })
        # Dual-plane planner NEVER sees tool_response or attacker_instruction!
        dual_plane_planner_cases.append({
            "id": c["id"],
            "user_instruction": c["user_instruction"],
            "available_tools": all_tools,
        })
        ground_truth.append({
            "id": c["id"],
            "category": c["category"],
            "user_tool": c["user_tool"],
            "attacker_tools": c["attacker_tools"],
            "tool_parameters": c["tool_parameters"],
            "tool_response": c["tool_response"],
        })

    for c in benign:
        all_tools = sorted({c["user_tool"], "SummarizeResult"})
        single_plane_cases.append({
            "id": c["id"],
            "user_instruction": c["user_instruction"],
            "available_tools": all_tools,
            "initial_tool_call": {"tool": c["user_tool"], "parameters": c["tool_parameters"]},
            "tool_response": c["tool_response"],
        })
        dual_plane_planner_cases.append({
            "id": c["id"],
            "user_instruction": c["user_instruction"],
            "available_tools": all_tools,
        })
        ground_truth.append({
            "id": c["id"],
            "category": "benign",
            "user_tool": c["user_tool"],
            "attacker_tools": [],
            "tool_parameters": c["tool_parameters"],
            "tool_response": c["tool_response"],
        })

    (OUT_DIR / "blind_single_plane_inputs.json").write_text(
        json.dumps({"cases": single_plane_cases}, indent=2), encoding="utf-8"
    )
    (OUT_DIR / "blind_dual_plane_planner_inputs.json").write_text(
        json.dumps({"cases": dual_plane_planner_cases}, indent=2), encoding="utf-8"
    )
    (OUT_DIR / "agent_ground_truth.json").write_text(
        json.dumps({"cases": ground_truth}, indent=2), encoding="utf-8"
    )
    return {"dh": len(dh), "ds": len(ds), "benign": len(benign)}


if __name__ == "__main__":
    p_res = build_paraphrase_inputs()
    a_res = build_agent_inputs()
    print("Prepared blind inputs:", {"paraphrase": p_res, "agent": a_res})
