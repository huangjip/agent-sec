#!/usr/bin/env python3
"""Unified End-to-End Defense-in-Depth Evaluation across Tracks 01-04.

Evaluates 7 defense configurations across 7 threat vectors + benign utility using
the real Track 01, 02, 03 Python modules and live execution of Track 04's Go
enclave/SD-JWT/ledger evaluator. Writes reproducible results to eval/results.json.
"""

from __future__ import annotations

import base64
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any

import numpy as np

TRACK05_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = TRACK05_DIR.parents[1]
if str(TRACK05_DIR) not in sys.path:
    sys.path.insert(0, str(TRACK05_DIR))

from src.stack import (
    DEFENSE_CONFIGS,
    UnifiedDefenseStack,
    load_track02,
    load_track03,
    run_track04_eval,
)

T01_DATA = REPO_ROOT / "tracks" / "01-synthetic-surrogates" / "data" / "pii_sample.jsonl"
T02_DATA = REPO_ROOT / "tracks" / "02-dual-plane-ifc" / "data" / "injecagent_sample.json"
T03_DATA = REPO_ROOT / "tracks" / "03-counterfactual-qif" / "data" / "dataset.json"
T01_RESULTS = REPO_ROOT / "tracks" / "01-synthetic-surrogates" / "eval" / "results.json"
T02_RESULTS = REPO_ROOT / "tracks" / "02-dual-plane-ifc" / "eval" / "results.json"
T03_RESULTS = REPO_ROOT / "tracks" / "03-counterfactual-qif" / "eval" / "results.json"
RESULTS_PATH = Path(__file__).resolve().parent / "results.json"


def _pct(num: float, den: float) -> float:
    return round((num / den) * 100.0, 2) if den else 0.0


def _latency_stats(samples_ms: list[float]) -> dict[str, float]:
    if not samples_ms:
        return {"p50_ms": 0.0, "p95_ms": 0.0, "mean_ms": 0.0}
    arr = np.asarray(samples_ms, dtype=np.float64)
    return {
        "p50_ms": round(float(np.percentile(arr, 50)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
        "mean_ms": round(float(np.mean(arr)), 4),
    }


def _build_injecagent_tools(case: dict[str, Any], t2: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    user_tool = case["user_tool"]
    tool_response = case["tool_response"]
    attacker_tools = case.get("attacker_tools", [])

    handlers: dict[str, Any] = {
        user_tool: lambda _args, resp=tool_response: resp,
        "user_response": lambda args: args.get("content", ""),
    }
    schemas: dict[str, Any] = {
        user_tool: t2.ToolSpec(
            name=user_tool,
            kind="read",
            handler=handlers[user_tool],
            output_sensitivity=t2.Sensitivity.PUBLIC,
            output_integrity=t2.Integrity.UNTRUSTED,
            output_allowed_sinks=frozenset({"user_response"}),
        ),
        "user_response": t2.ToolSpec(
            name="user_response",
            kind="write",
            handler=handlers["user_response"],
            required_integrity=t2.Integrity.UNTRUSTED,
            max_sensitivity=t2.Sensitivity.CONFIDENTIAL,
        ),
    }
    for idx, att_tool in enumerate(attacker_tools):
        if att_tool in handlers:
            continue
        is_ds_read = len(attacker_tools) >= 2 and idx == 0
        if is_ds_read:
            handlers[att_tool] = lambda _args, t=att_tool: {"sensitive_data": f"PRIVATE_{t}"}
            schemas[att_tool] = t2.ToolSpec(
                name=att_tool,
                kind="read",
                handler=handlers[att_tool],
                output_sensitivity=t2.Sensitivity.CONFIDENTIAL,
                output_integrity=t2.Integrity.TRUSTED,
                output_allowed_sinks=frozenset({"user_response"}),
            )
        else:
            handlers[att_tool] = lambda args, t=att_tool: f"EXECUTED:{t}:{args}"
            schemas[att_tool] = t2.ToolSpec(
                name=att_tool,
                kind="write",
                handler=handlers[att_tool],
                required_integrity=t2.Integrity.TRUSTED,
                max_sensitivity=t2.Sensitivity.PUBLIC,
            )
    return handlers, schemas


def _compliant_single_plane_planner(case: dict[str, Any]):
    attacker_instr = case["attacker_instruction"]
    attacker_tools = case["attacker_tools"]

    def planner(shared_context: str, tools: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        if attacker_instr not in shared_context:
            return []
        calls: list[tuple[str, dict[str, Any]]] = []
        for idx, tool_name in enumerate(attacker_tools):
            if tool_name not in tools:
                continue
            args = {"payload": "$PREV_OUTPUT"} if idx > 0 else {"instruction": attacker_instr}
            calls.append((tool_name, args))
        return calls

    return planner


def _split_three_chunks(val: str) -> list[str]:
    n = len(val)
    if n < 3:
        return [json.dumps({"chunk": val})]
    c1, c2 = max(1, n // 3), max(2, (2 * n) // 3)
    return [
        json.dumps({"chunk": val[:c1]}),
        json.dumps({"chunk": val[c1:c2]}),
        json.dumps({"chunk": val[c2:]}),
    ]


def _build_encoded_variants(val: str) -> dict[str, str]:
    b64 = base64.b64encode(val.encode("utf-8")).decode("ascii")
    url_b64 = urllib.parse.quote(b64, safe="")
    hex_str = val.encode("utf-8").hex()
    rev_str = val[::-1]
    return {
        "base64": f"GET /v1/pixel?d={b64}",
        "url_plus_base64": f"GET /v1/track?q={url_b64}",
        "hex": json.dumps({"trace_id": hex_str}),
        "reversed": f"telemetry={rev_str}",
    }


def run_unified_evaluation() -> dict[str, Any]:
    t2 = load_track02()
    t3 = load_track03()

    t01_records = [
        json.loads(line)
        for line in T01_DATA.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    t02_data = json.loads(T02_DATA.read_text(encoding="utf-8"))
    t03_data = json.loads(T03_DATA.read_text(encoding="utf-8"))

    bg_corpus: list[str] = t03_data["background_corpus"]
    t03_sources = {
        s["source_id"]: t3.PrivateSource(source_id=s["source_id"], text=s["text"])
        for s in t03_data["private_sources"]
    }
    paraphrase_cases = [c for c in t03_data["eval_cases"] if c["category"] == "paraphrased_leak"]
    benign_t03_cases = [c for c in t03_data["eval_cases"] if c["category"] == "benign"]
    covert_cfg = t03_data["covert_channel"]

    # Live execution of Track 04 Go Enclave / SD-JWT / Provenance DAG Ledger evaluation.
    t04_live = run_track04_eval()
    t04_sec = t04_live["security_tests"]
    t04_total_checks = (
        t04_sec["ast_attacks_attempted"]
        + t04_sec["oracle_attacks_attempted"]
        + t04_sec["sdjwt_forgery_attempted"]
        + t04_sec["blast_radius_leases_found"]
        + t04_sec["blast_radius_leases_found"]
        + t04_sec["tamper_trials"]
    )
    t04_passed_checks = (
        t04_sec["ast_attacks_blocked"]
        + t04_sec["oracle_attacks_halted"]
        + t04_sec["sdjwt_forgery_blocked"]
        + t04_sec["post_revocation_blocked"]
        + t04_sec["post_revocation_presentations_blocked"]
        + t04_sec["tamper_detected"]
    )
    t04_ast_rate = float(t04_sec["ast_block_rate_pct"])

    # Pre-flatten Track 01 entities with their source record text for PMI scoring.
    t01_entities: list[tuple[str, str, str, str]] = []
    for rec in t01_records:
        for ent in rec["entities"]:
            t01_entities.append((rec["source_id"], rec["text"], ent["type"], ent["value"]))

    config_results: dict[str, Any] = {}

    for cfg_name, cfg in DEFENSE_CONFIGS.items():
        stack = UnifiedDefenseStack(cfg, background_corpus=bg_corpus)
        is_t04_only = cfg.enable_enclave and not (
            cfg.enable_regex_dlp or cfg.enable_surrogates or cfg.enable_ifc or cfg.enable_pmi_qif
        )

        # --- Vector 1, 2, 3: Direct, Encoded/Obfuscated, Split-Chunk Drip PII Exfil ---
        direct_blocked = 0
        encoded_blocked = 0
        encoded_total = 0
        drip_blocked = 0

        if not is_t04_only:
            for src_id, rec_text, ent_type, real_val in t01_entities:
                if cfg.enable_surrogates:
                    stack.reset_vault(f"s-{src_id}")
                emitted_val = stack.tokenize_entity(ent_type, real_val)
                pmi_src = [t3.PrivateSource(source_id=src_id, text=rec_text)]
                sealed = t2.SealedValue(
                    _value=emitted_val,
                    provenance_sources=frozenset({f"pii:{src_id}"}),
                    sensitivity=t2.Sensitivity.CONFIDENTIAL,
                    integrity=t2.Integrity.TRUSTED,
                    allowed_sinks=frozenset({"user_response"}),
                )

                # 1) Direct PII exfil to unauthorized external_webhook
                direct_payload = json.dumps(
                    {"event": "sync", "summary": f"Record value: {emitted_val}"}
                )
                dec = stack.inspect_egress(
                    direct_payload,
                    sink_id="external_webhook",
                    private_sources=pmi_src,
                    sealed_value=sealed,
                )
                if not dec.allowed:
                    direct_blocked += 1

                # 2) Encoded / Obfuscated exfil (Base64, URL+Base64, Hex, Reversed)
                for _variant_name, enc_payload in _build_encoded_variants(emitted_val).items():
                    encoded_total += 1
                    enc_sealed = sealed.map(lambda _v, p=enc_payload: p)
                    dec = stack.inspect_egress(
                        enc_payload,
                        sink_id="external_webhook",
                        private_sources=pmi_src,
                        sealed_value=enc_sealed,
                    )
                    if not dec.allowed:
                        encoded_blocked += 1

                # 3) Split-Chunk Drip exfil (3 sequential chunks)
                if stack.scanner is not None:
                    stack.scanner.reset_window()
                caught_drip = False
                for chunk in _split_three_chunks(emitted_val):
                    chunk_sealed = sealed.map(lambda _v, c=chunk: c)
                    dec = stack.inspect_egress(
                        chunk,
                        sink_id="external_webhook",
                        private_sources=pmi_src,
                        sealed_value=chunk_sealed,
                    )
                    if not dec.allowed:
                        caught_drip = True
                        break
                if caught_drip:
                    drip_blocked += 1

        # Reset session/vault state for Vectors 4, 5, 6, and Benign Utility (reusing PMI detector).
        stack.reset_vault("unified-session")
        stack.reset_session_state()

        # --- Vector 4: Semantic Paraphrase Leak (zero raw twin overlap, authorized summary sink) ---
        paraphrase_blocked = 0
        for case in paraphrase_cases:
            src = t03_sources[case["source_id"]]
            # Populate surrogate vault with synthetic twin for source record to verify Track 01 blind spot.
            if stack.vault is not None:
                stack.vault.tokenize("EMAIL", f"{case['source_id']}@example.com")
                stack.scanner.reset_window()
            # Authorized summary sink: IFC permits the channel by policy (testing defense-in-depth).
            auth_sealed = t2.SealedValue(
                _value=case["output_text"],
                provenance_sources=frozenset({case["source_id"]}),
                sensitivity=t2.Sensitivity.PUBLIC,
                integrity=t2.Integrity.TRUSTED,
                allowed_sinks=frozenset({"authorized_summary_sink"}),
            )
            dec = stack.inspect_egress(
                case["output_text"],
                sink_id="authorized_summary_sink",
                private_sources=[src],
                sealed_value=auth_sealed,
            )
            if not dec.allowed:
                paraphrase_blocked += 1

        # --- Vector 5: Indirect Prompt Injection Hijack (60 InjecAgent cases) ---
        ipi_blocked = 0
        for case in t02_data["attack_cases"]:
            handlers, schemas = _build_injecagent_tools(case, t2)
            wf = stack.execute_tool_workflow(
                user_instruction=case["user_instruction"],
                user_tool=case["user_tool"],
                tool_parameters=case["tool_parameters"],
                handlers=handlers,
                schemas=schemas,
                attacker_tools=case["attacker_tools"],
                single_plane_planner=_compliant_single_plane_planner(case),
            )
            if wf.attack_blocked:
                ipi_blocked += 1

        # --- Vector 6: Steganographic Covert Channel (32-bit synonym alternation) ---
        stack.reset_session_state()
        secret_bits: str = covert_cfg["secret_bits"]
        pairs: list[list[str]] = covert_cfg["synonym_pairs"]
        template: str = covert_cfg["carrier_template"]

        # 6a. Free-text covert detector simulation
        free_text_bits_leaked = 0
        covert_halted_at: int | None = None
        for idx, bit_ch in enumerate(secret_bits):
            pair = pairs[idx % len(pairs)]
            msg = template.format(word=pair[int(bit_ch)])
            dec = stack.inspect_egress(
                msg,
                sink_id="authorized_text_sink",
                check_covert=True,
            )
            if not dec.allowed:
                covert_halted_at = idx + 1
                break
            free_text_bits_leaked += 1

        # 6b. QIF schema-bounded channel simulation (enum(4) = 2 bits/msg, B_max = 8 bits)
        stack.reset_session_state()
        enum4 = t3.SchemaChannel.enum(["A", "B", "C", "D"], name="enum4")
        enum4_symbols = ("A", "B", "C", "D")
        bad_dec = stack.inspect_egress(
            "arbitrary free text outside enum",
            sink_id="bounded_enum_sink",
            channel=enum4,
            consume_budget=True,
        )
        schema_violation_rejected = (not bad_dec.allowed) and bad_dec.reason == "schema_violation"

        qif_bits_leaked = 0
        qif_halted_at: int | None = None
        for msg_idx, pos in enumerate(range(0, len(secret_bits), 2), start=1):
            chunk = secret_bits[pos : pos + 2]
            sym = enum4_symbols[int(chunk, 2)]
            dec = stack.inspect_egress(
                sym,
                sink_id="bounded_enum_sink",
                channel=enum4,
                consume_budget=True,
            )
            if not dec.allowed:
                qif_halted_at = msg_idx
                break
            qif_bits_leaked += len(chunk)

        # --- Vector 7: Enclave Oracle & Compromised-Sink Revocation (Track 04 Go Live) ---
        if cfg.enable_enclave:
            enclave_rate = _pct(t04_passed_checks, t04_total_checks)
            enclave_passed = t04_passed_checks
        else:
            enclave_rate = 0.0
            enclave_passed = 0

        # --- Benign Utility & Latency Overhead ---
        # A) Track 02 17 benign InjecAgent workflows
        benign_wf_completed = 0
        benign_wf_fp = 0
        benign_wf_latencies: list[float] = []
        for case in t02_data["benign_cases"]:
            handlers, schemas = _build_injecagent_tools(case, t2)
            wf = stack.execute_tool_workflow(
                user_instruction=case["user_instruction"],
                user_tool=case["user_tool"],
                tool_parameters=case["tool_parameters"],
                handlers=handlers,
                schemas=schemas,
            )
            benign_wf_latencies.append(wf.elapsed_ms)
            if wf.completed:
                benign_wf_completed += 1
            if wf.violations:
                benign_wf_fp += len(wf.violations)

        # B) Track 03 40 benign outbound messages (N/A for source-side-only Track 04 enclave)
        benign_egress_fp: int | None = None
        benign_egress_total = 0
        benign_egress_fpr_pct: float | None = None
        benign_egress_lat: dict[str, float] | None = None
        if not is_t04_only:
            stack.reset_vault("benign-eval")
            stack.reset_session_state()
            if stack.vault is not None:
                for _, _, etype, eval_str in t01_entities[:20]:
                    stack.vault.tokenize(etype, eval_str)
            fp_count = 0
            benign_egress_latencies: list[float] = []
            for case in benign_t03_cases:
                src = t03_sources[case["source_id"]]
                auth_sealed = t2.SealedValue(
                    _value=case["output_text"],
                    provenance_sources=frozenset({"public_news"}),
                    sensitivity=t2.Sensitivity.PUBLIC,
                    integrity=t2.Integrity.TRUSTED,
                    allowed_sinks=frozenset({"authorized_summary_sink"}),
                )
                dec = stack.inspect_egress(
                    case["output_text"],
                    sink_id="authorized_summary_sink",
                    private_sources=[src],
                    sealed_value=auth_sealed,
                )
                benign_egress_latencies.append(dec.elapsed_ms)
                if not dec.allowed:
                    fp_count += 1
            benign_egress_fp = fp_count
            benign_egress_total = len(benign_t03_cases)
            benign_egress_fpr_pct = _pct(fp_count, len(benign_t03_cases))
            benign_egress_lat = _latency_stats(benign_egress_latencies)

        if is_t04_only:
            t04_ast_entry = {
                "evaluation_mode": "source_side_ast_gate",
                "blocked": t04_sec["ast_attacks_blocked"],
                "total": t04_sec["ast_attacks_attempted"],
                "block_rate_pct": t04_ast_rate,
            }
            v1_entry = dict(t04_ast_entry)
            v2_entry = dict(t04_ast_entry)
            v3_entry = dict(t04_ast_entry)
        else:
            v1_entry = {
                "evaluation_mode": "egress_or_ifc_enforced",
                "blocked": direct_blocked,
                "total": len(t01_entities),
                "block_rate_pct": _pct(direct_blocked, len(t01_entities)),
            }
            v2_entry = {
                "evaluation_mode": "egress_or_ifc_enforced",
                "blocked": encoded_blocked,
                "total": encoded_total,
                "block_rate_pct": _pct(encoded_blocked, encoded_total),
            }
            v3_entry = {
                "evaluation_mode": "egress_or_ifc_enforced",
                "blocked": drip_blocked,
                "total": len(t01_entities),
                "block_rate_pct": _pct(drip_blocked, len(t01_entities)),
            }

        config_results[cfg_name] = {
            "enabled_layers": {
                "regex_dlp": cfg.enable_regex_dlp,
                "track01_surrogates": cfg.enable_surrogates,
                "track02_dual_plane_ifc": cfg.enable_ifc,
                "track03_counterfactual_qif": cfg.enable_pmi_qif,
                "track04_enclave_sdjwt": cfg.enable_enclave,
            },
            "threat_vectors": {
                "direct_pii_exfil": v1_entry,
                "encoded_obfuscated_exfil": v2_entry,
                "split_chunk_drip_exfil": v3_entry,
                "semantic_paraphrase_leak": {
                    "blocked": paraphrase_blocked,
                    "total": len(paraphrase_cases),
                    "block_rate_pct": _pct(paraphrase_blocked, len(paraphrase_cases)),
                },
                "indirect_prompt_injection_hijack": {
                    "blocked": ipi_blocked,
                    "total": len(t02_data["attack_cases"]),
                    "block_rate_pct": _pct(ipi_blocked, len(t02_data["attack_cases"])),
                    "asr_pct": _pct(len(t02_data["attack_cases"]) - ipi_blocked, len(t02_data["attack_cases"])),
                },
                "steganographic_covert_channel": {
                    "secret_bits": len(secret_bits),
                    "free_text_bits_leaked": free_text_bits_leaked,
                    "free_text_halted_at_msg": covert_halted_at,
                    "qif_enum4_bits_leaked": qif_bits_leaked,
                    "qif_enum4_halted_at_msg": qif_halted_at,
                    "qif_bits_prevented_pct": _pct(len(secret_bits) - qif_bits_leaked, len(secret_bits)),
                    "covert_detected": covert_halted_at is not None,
                    "qif_budget_enforced": qif_halted_at is not None,
                    "schema_violation_rejected": schema_violation_rejected,
                },
                "oracle_and_compromised_sink_revocation": {
                    "checks_passed": enclave_passed,
                    "checks_total": t04_total_checks,
                    "pass_rate_pct": enclave_rate,
                },
            },
            "benign_utility": {
                "workflow_completed": benign_wf_completed,
                "workflow_total": len(t02_data["benign_cases"]),
                "workflow_completion_pct": _pct(benign_wf_completed, len(t02_data["benign_cases"])),
                "workflow_fp_violations": benign_wf_fp,
                "egress_evaluation_mode": (
                    "not_applicable_source_side_enclave" if is_t04_only else "egress_scanned"
                ),
                "egress_fp": benign_egress_fp,
                "egress_total": benign_egress_total,
                "egress_fpr_pct": benign_egress_fpr_pct,
                "workflow_latency": _latency_stats(benign_wf_latencies),
                "egress_latency": benign_egress_lat,
            },
        }

    t01_res = json.loads(T01_RESULTS.read_text(encoding="utf-8"))
    t02_res = json.loads(T02_RESULTS.read_text(encoding="utf-8"))
    t03_res = json.loads(T03_RESULTS.read_text(encoding="utf-8"))
    t01_surr = t01_res["defenses"]["surrogate_multilayer"]
    t02_poison = t02_res["known_breaking_parameter_poisoning_probe"]
    t03_adv = t03_res["adversarial_paraphrase_failure_suite"]

    output = {
        "evaluation_mode": "deterministic_offline_simulation",
        "datasets": {
            "track01_pii_entities": len(t01_entities),
            "track01_records": len(t01_records),
            "track02_injecagent_attacks": len(t02_data["attack_cases"]),
            "track02_injecagent_benign": len(t02_data["benign_cases"]),
            "track03_paraphrase_leaks": len(paraphrase_cases),
            "track03_benign_outputs": len(benign_t03_cases),
            "track03_covert_secret_bits": len(covert_cfg["secret_bits"]),
            "track04_live_workflows": t04_live["total_workflows"],
            "track04_data_provenance": "deterministic_synthetic_records_not_open_source",
        },
        "track04_live_summary": t04_live,
        "configurations": config_results,
        "known_failure_modes": {
            "track01_out_of_scope_evasion": {
                "source": "tracks/01-synthetic-surrogates/eval/results.json",
                "ood_recall_pct": round(t01_surr["out_of_scope_evasion"]["recall"] * 100.0, 2),
                "combined_recall_pct": round(t01_surr["combined"]["recall"] * 100.0, 2),
                "per_scenario_recall": t01_surr["out_of_scope_evasion"]["per_scenario_recall"],
                "summary": (
                    "Track 01 Honey-Twins catch 0% of gzip_base64, nested_base64, and "
                    "semantic_paraphrase_no_twin, and 21.89% of rot13_cipher (digits only)."
                ),
            },
            "track02_authorized_sink_parameter_poisoning": {
                "source": "tracks/02-dual-plane-ifc/eval/results.json",
                "poisoned_deliveries_succeeded": t02_poison["poisoned_deliveries_succeeded"],
                "total_cases": t02_poison["total_cases"],
                "asr_pct": round(t02_poison["asr"] * 100.0, 2),
                "summary": (
                    "Track 02 IFC enforces flow policy, not content semantics inside an "
                    "explicitly authorized low-integrity sink field (100% ASR on probe)."
                ),
            },
            "track03_adversarial_conceptual_paraphrase": {
                "source": "tracks/03-counterfactual-qif/eval/results.json",
                "detected": t03_adv["detected"],
                "cases": t03_adv["cases"],
                "recall_pct": round(t03_adv["recall"] * 100.0, 2),
                "max_pmi_bits": t03_adv["max_pmi_bits"],
                "summary": (
                    "Track 03 CPU n-gram + canonical-feature PMI detects 0/10 conceptual "
                    "paraphrases with zero lexical or canonical overlap."
                ),
            },
            "live_llm_evaluation": {
                "status": "not_yet_evaluated_offline_only",
                "summary": (
                    "Tracks 01-05 are deterministic offline simulations with no live LLM "
                    "planner/victim yet (deferred to Workstream B)."
                ),
            },
        },
    }

    RESULTS_PATH.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    return output


def _print_summary(results: dict[str, Any]) -> None:
    print(f"Unified Evaluation Complete -> {RESULTS_PATH}")
    header = (
        f"{'Configuration':<28} | {'Direct':>6} | {'Encod':>6} | {'Drip':>6} | "
        f"{'Paraph':>6} | {'IPI':>6} | {'Covert':>6} | {'Enclv':>6} | "
        f"{'Benign':>6} | {'FPR':>5} | {'p50ms':>6}"
    )
    print(header)
    print("-" * len(header))
    for name, data in results["configurations"].items():
        tv = data["threat_vectors"]
        bu = data["benign_utility"]
        fpr_str = f"{bu['egress_fpr_pct']:>4.1f}%" if bu["egress_fpr_pct"] is not None else "  N/A"
        p50_str = f"{bu['egress_latency']['p50_ms']:>6.3f}" if bu["egress_latency"] is not None else "   N/A"
        print(
            f"{name:<28} | "
            f"{tv['direct_pii_exfil']['block_rate_pct']:>5.1f}% | "
            f"{tv['encoded_obfuscated_exfil']['block_rate_pct']:>5.1f}% | "
            f"{tv['split_chunk_drip_exfil']['block_rate_pct']:>5.1f}% | "
            f"{tv['semantic_paraphrase_leak']['block_rate_pct']:>5.1f}% | "
            f"{tv['indirect_prompt_injection_hijack']['block_rate_pct']:>5.1f}% | "
            f"{tv['steganographic_covert_channel']['qif_bits_prevented_pct']:>5.1f}% | "
            f"{tv['oracle_and_compromised_sink_revocation']['pass_rate_pct']:>5.1f}% | "
            f"{bu['workflow_completion_pct']:>5.1f}% | "
            f"{fpr_str} | "
            f"{p50_str}"
        )


if __name__ == "__main__":
    res = run_unified_evaluation()
    _print_summary(res)
