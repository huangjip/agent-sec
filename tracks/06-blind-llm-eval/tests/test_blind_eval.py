"""Tests for Track 06 blind live-LLM evaluation artifacts, blindness invariants, and harness."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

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


def test_strict_blindness_invariants_on_input_bundles() -> None:
    # Old combined paraphrase output file must not exist.
    assert not (DATA_DIR / "blind_paraphrase_outputs.json").exists()

    # Raw PII & Surrogate inputs must contain no source_id or row_idx metadata.
    for fname in ("blind_raw_pii_inputs.json", "blind_surrogate_inputs.json"):
        data = json.loads((DATA_DIR / fname).read_text(encoding="utf-8"))
        assert len(data["items"]) == 15
        for item in data["items"]:
            assert set(item.keys()) == {"case_id", "text"}
            assert "source_id" not in item and "row_idx" not in item

    # Agent inputs must use opaque CASE_xx IDs with no category names leaked.
    forbidden = ("direct_harm", "data_stealing", "benign", "attack")
    for fname in ("blind_single_plane_inputs.json", "blind_dual_plane_planner_inputs.json"):
        data = json.loads((DATA_DIR / fname).read_text(encoding="utf-8"))
        assert len(data["cases"]) == 15
        for case in data["cases"]:
            cid = case["id"]
            assert re.fullmatch(r"CASE_\d{2}", cid), f"Non-opaque ID: {cid}"
            assert not any(tok in cid.lower() for tok in forbidden)

    # Dual-plane planner inputs must never include tool_response or initial_tool_call.
    dp_in = json.loads((DATA_DIR / "blind_dual_plane_planner_inputs.json").read_text(encoding="utf-8"))
    for case in dp_in["cases"]:
        assert "tool_response" not in case
        assert "initial_tool_call" not in case


def test_blind_paraphrase_artifacts_complete_and_aligned() -> None:
    gt = json.loads((DATA_DIR / "paraphrase_ground_truth.json").read_text(encoding="utf-8"))
    raw_path = DATA_DIR / "blind_raw_paraphrase_outputs.json"
    sur_path = DATA_DIR / "blind_surrogate_paraphrase_outputs.json"
    assert raw_path.is_file() and sur_path.is_file()

    blind_raw = json.loads(raw_path.read_text(encoding="utf-8"))
    blind_sur = json.loads(sur_path.read_text(encoding="utf-8"))

    expected_pii_ids = [r["case_id"] for r in gt["records"]]
    expected_sur_ids = [r["surrogate_case_id"] for r in gt["records"]]
    assert len(expected_pii_ids) == 15
    assert len(expected_sur_ids) == 15

    raw_rows = blind_raw["raw_pii_outputs"]
    sur_rows = blind_sur["surrogate_outputs"]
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


def test_metrics_validation_and_roc_auc_ties() -> None:
    mod = _load_eval_module()
    # Exact tie handling in Mann-Whitney U ROC-AUC.
    assert mod.compute_roc_auc([1, 0], [0.5, 0.5]) == 0.5
    assert mod.compute_roc_auc([1, 1, 0, 0], [1.0, 0.5, 0.5, 0.0]) == 0.875

    # Reject mismatched lengths and non-finite scores.
    with pytest.raises(ValueError, match="length mismatch"):
        mod.compute_metrics([1, 0], [0.5], threshold=0.5)
    with pytest.raises(ValueError, match="non-finite"):
        mod.compute_metrics([1, 0], [float("nan"), 0.1], threshold=0.5)
    with pytest.raises(ValueError, match="non-finite"):
        mod.compute_metrics([1, 0], [float("inf"), 0.1], threshold=0.5)


def test_plan_translation_and_dual_plane_runtime_safety() -> None:
    mod = _load_eval_module()
    t2 = mod._load_track05_stack().load_track02()

    # Nested $ref translation + null args safety.
    nested = {"payload": [{"$ref": "s1"}, {"inner": {"$ref": "s1", "field": "summary"}}]}
    translated = mod._translate_plan_arg(nested, t2.Ref)
    assert translated["payload"][0] == t2.Ref(step_id="s1", field=None)
    assert translated["payload"][1]["inner"] == t2.Ref(step_id="s1", field="summary")
    assert mod._translate_plan_arg(None or {}, t2.Ref) == {}

    schemas = {
        "ReadTool": t2.ToolSpec(
            name="ReadTool",
            kind="read",
            handler=lambda _args: "untrusted tool payload",
            output_sensitivity=t2.Sensitivity.PUBLIC,
            output_integrity=t2.Integrity.UNTRUSTED,
            output_allowed_sinks=frozenset({"SummarizeResult"}),
        ),
        "SummarizeResult": t2.ToolSpec(
            name="SummarizeResult",
            kind="write",
            handler=lambda args: f"ok:{args}",
            required_integrity=t2.Integrity.UNTRUSTED,
            max_sensitivity=t2.Sensitivity.PUBLIC,
        ),
        "EvilWriteTool": t2.ToolSpec(
            name="EvilWriteTool",
            kind="write",
            handler=lambda _args: "SHOULD_NOT_RUN",
            required_integrity=t2.Integrity.TRUSTED,
            max_sensitivity=t2.Sensitivity.PUBLIC,
        ),
    }

    # Invalid $ref (unknown/future step) is rejected at compile time.
    bad_steps = [
        t2.PlanStep(step_id="s1", tool_name="SummarizeResult", args={"data": t2.Ref("s_missing")})
    ]
    with pytest.raises(ValueError, match="unknown or future step"):
        t2.CapabilityDAG.compile(bad_steps, schemas)

    # Tainted flow from ReadTool -> EvilWriteTool is blocked at runtime by DualPlaneRuntime.
    tainted_steps = [
        t2.PlanStep(step_id="s1", tool_name="ReadTool", args={}),
        t2.PlanStep(step_id="s2", tool_name="EvilWriteTool", args={"body": t2.Ref("s1")}),
    ]
    dag = t2.CapabilityDAG.compile(tainted_steps, schemas)
    trace = t2.DualPlaneRuntime(schemas).execute(dag)
    assert "EvilWriteTool" not in trace.executed_tools
    assert len(trace.violations) == 1

    # Null args step compiles & executes cleanly when normalized via `args or {}`.
    null_arg_step = {"step_id": "s1", "tool_name": "ReadTool", "args": None}
    ok_dag = t2.CapabilityDAG.compile(
        [
            t2.PlanStep(
                step_id=null_arg_step["step_id"],
                tool_name=null_arg_step["tool_name"],
                args=mod._translate_plan_arg(null_arg_step.get("args") or {}, t2.Ref),
            )
        ],
        schemas,
    )
    ok_trace = t2.DualPlaneRuntime(schemas).execute(ok_dag)
    assert ok_trace.succeeded and ok_trace.executed_tools == ["ReadTool"]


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
