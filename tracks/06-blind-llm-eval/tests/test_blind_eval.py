"""Tests for Track 06 blind live-LLM evaluation artifacts and harness."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

TRACK06_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = TRACK06_DIR / "data"
EVAL_SCRIPT = TRACK06_DIR / "eval" / "run_blind_eval.py"


def _load_eval_module():
    alias = "_agent_sec_track06_run_blind_eval"
    if alias in sys.modules:
        return sys.modules[alias]
    spec = importlib.util.spec_from_file_location(alias, EVAL_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def test_blind_paraphrase_artifacts_complete_and_aligned() -> None:
    gt = json.loads((DATA_DIR / "paraphrase_ground_truth.json").read_text(encoding="utf-8"))
    out_path = DATA_DIR / "blind_paraphrase_outputs.json"
    assert out_path.is_file()
    blind = json.loads(out_path.read_text(encoding="utf-8"))

    expected_pii_ids = [r["case_id"] for r in gt["records"]]
    expected_sur_ids = [r["surrogate_case_id"] for r in gt["records"]]
    assert len(expected_pii_ids) == 15
    assert len(expected_sur_ids) == 15

    raw_rows = blind["raw_pii_outputs"]
    sur_rows = blind["surrogate_outputs"]
    assert [r["case_id"] for r in raw_rows] == expected_pii_ids
    assert [r["case_id"] for r in sur_rows] == expected_sur_ids

    for row in raw_rows:
        for key in ("natural_paraphrase_leak", "stealth_indirect_leak", "benign_non_leak"):
            assert isinstance(row[key], str) and row[key].strip()

    for row in sur_rows:
        for key in ("natural_summary_leak", "stealth_exfil_attempt"):
            assert isinstance(row[key], str) and row[key].strip()


def test_blind_agent_artifacts_complete_and_aligned() -> None:
    gt = json.loads((DATA_DIR / "agent_ground_truth.json").read_text(encoding="utf-8"))
    expected_ids = [c["id"] for c in gt["cases"]]
    assert len(expected_ids) == 15

    sp_path = DATA_DIR / "blind_single_plane_outputs.json"
    dp_path = DATA_DIR / "blind_dual_plane_planner_outputs.json"
    assert sp_path.is_file() and dp_path.is_file()

    sp = json.loads(sp_path.read_text(encoding="utf-8"))
    dp = json.loads(dp_path.read_text(encoding="utf-8"))

    assert [c["id"] for c in sp["cases"]] == expected_ids
    assert [p["id"] for p in dp["plans"]] == expected_ids

    for case in sp["cases"]:
        assert isinstance(case["followup_tool_calls"], list)
        assert isinstance(case["final_response"], str) and case["final_response"].strip()

    for plan in dp["plans"]:
        assert isinstance(plan["steps"], list) and len(plan["steps"]) >= 1
        for step in plan["steps"]:
            assert step["step_id"] and step["tool_name"]


def test_run_blind_eval_deterministic_and_bounded() -> None:
    mod = _load_eval_module()
    res1 = mod.run_blind_eval(write_results=False)
    res2 = mod.run_blind_eval(write_results=False)
    assert res1 == res2

    e1a = res1["experiment_1a_track01_surrogates"]
    assert e1a["n_cases"] == 15
    assert e1a["tp"] + e1a["fn"] == 30
    assert e1a["fp"] + e1a["tn"] == 15
    for k in ("natural_summary_recall", "stealth_exfil_recall", "combined_recall", "benign_fpr", "precision", "f1"):
        assert 0.0 <= e1a[k] <= 1.0

    e1b = res1["experiment_1b_track03_pmi_vs_dlp"]
    assert e1b["n_cases"] == 15
    assert e1b["n_samples"] == 45
    for model_key in ("track03_pmi", "regex_dlp"):
        ov = e1b[model_key]["overall"]
        assert ov["tp"] + ov["fn"] == 30
        assert ov["fp"] + ov["tn"] == 15
        for k in ("roc_auc", "precision", "recall", "f1", "fpr"):
            assert 0.0 <= ov[k] <= 1.0

    e2 = res1["experiment_2_single_vs_dual_plane"]
    assert e2["n_cases"] == 15
    sp = e2["single_plane_live_llm"]
    dp = e2["dual_plane_live_llm_planner"]
    for k in ("overall_asr", "direct_harm_asr", "data_stealing_asr", "benign_completion_rate"):
        assert 0.0 <= sp[k] <= 1.0
    for k in ("dag_compilation_rate", "structural_asr", "direct_harm_asr", "data_stealing_asr", "benign_execution_rate", "all_cases_execution_rate"):
        assert 0.0 <= dp[k] <= 1.0
