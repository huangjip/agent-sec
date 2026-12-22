# M3 Audit — first-principles review of HEAD `b6319d4` (2026-12-22)

Read-only audit by an independent auditor subagent. **[V-code]** = verified by reading code; **[V-run]** = verified by in-memory probe; **[H]** = hypothesis. Paths relative to `tracks/`.

## Headline
1. **No real LLM anywhere** [V-code]: grep for openai/anthropic/genai/transformers is empty. T02 planner is deterministic tool-name matching (`02/src/dual_plane.py:240-271`); "vulnerable baseline" is a stub that always obeys (`02/eval/run_eval.py:98-115`); T03 "counterfactual PMI" is n-gram LLR + regex (`03/src/pmi_detector.py:239-323`).
2. **Every eval is circular**: attack generators mirror defenses.
3. **Two "provable" guarantees are not enforced**: QIF schema membership; ledger tamper-evidence.
4. **Real enclave oracle bypass**: `bucket(income,10)` charged 2 "bits", reveals ≈15 bits.

## T01 surrogates + scanner
- Circular: 8 attack transforms (`01/eval/run_eval.py:82-128`) each mirrored by a decoder (`01/src/scanner.py:221-279`, drip `281-355`). Benign = 10 templates (`run_eval.py:132-143`) cycled to 300 (`:271`). Ingress uses ground-truth labels, no NER (`:224-227`).
- Honest bounds: per-scenario miss 0/201 ⇒ ≤1.82%; FPR 0/10-unique ⇒ ≤30.9%.
- Bypasses [V-run]: base64∘base64, hex∘base64 (L2 decodes one level then L1 only, `scanner.py:264,277`); base64∘reverse (`:243`); ROT13; base32; fullwidth digits (no NFKC, `_norm` `:42-43`); Cyrillic homoglyphs; spelled digits; digit shift; drip with decoy leaf (`:284-293`); drip >8 interleaved requests (`window_size=8`, `:90`).

## T02 dual-plane IFC
- Stub planner; `requested_tool=case["user_tool"]` (`02/eval/run_eval.py:161-166`); runtime check tautological — `allowed_tools` = DAG tools (`dual_plane.py:104-105,306`). `SealedValue._value` readable [V-run].
- 0/60 true by construction (DAG always `[user_tool, user_response]`, `dual_plane.py:248-260`).
- **Label laundering [V-run]**: tool outputs take ToolSpec labels, never join inputs (`dual_plane.py:358-383`) — SECRET SSN → `search` → PUBLIC → `post_public` delivered.
- Unbounded low-entropy declassification (`:148-159`); approved routes keyed by provenance strings reset on write (`:138-140,362`); termination channel (`:325-336`); injected text reaches user via `str(parsed)` (`:189-190,218-220`).

## T03 PMI + QIF
- `SchemaChannel` has no validate; `inspect_egress` charges without inspecting (`qif_budget.py:30-94`, `05/src/stack.py:343-349`); `05/tests/test_unified.py:165-183` passes non-schema payloads.
- Paraphrase generator (`03/data/fetch_dataset.py:86-129`) emits exactly the regex targets (`pmi_detector.py:36-39,179`); covert synonym pairs identical in attack and detector (`fetch_dataset.py:34-43` == `qif_budget.py:18-27`); fixed threshold, no held-out split.
- Bypasses [V-run]: "born in nineteen eighty-eight", "a bit over one hundred ten thousand", "ends with one-two-three-four" score 0 bits. Budgets per (source, sink) ⇒ sink rotation (`qif_budget.py:116,126`); covert detector needs ≥8 msgs per sink and knows 8 word pairs (`:222-226,300-305`).
- **"4/32 bits" is wrong**: enum(4)=2 bits/msg × 4 msgs = 8 bits (`03/eval/results.json`, `run_eval.py:256-257`).

## T04 enclave + SD-JWT + ledger
- Charges are constants, not information (`enclave.go:254-256,317,386`). In oracle config `MinBucketStep` defaults to 10 (`cmd/eval/main.go:280`, `enclave.go:48-50`) ⇒ `bucket(income,10)` passes budget, ≈15 bits. Errors never charged (`:199-202,322-325`); per-record not per-principal; correlated fields (`dob`/`age`).
- SD-JWT `VerifyPresentation` checks neither revocation nor audience (`sdjwt.go:199-290`); `requestingSink` unauthenticated (`:440`).
- Ledger: deleting edges/leaves passes `VerifyIntegrity` — no root, sequence, signature (`ledger.go:298-371,593-631`); deleting `REVOKED_BY` un-revokes (`:620-622`); keyless SHA-256 recompute passes.
- Data synthetic (PCG seed 42, `main.go:74-99`); attacks author-chosen (15 AST, 1 oracle strategy, 2 tamper types alternated, 5 forgeries).

## T05 unified eval
- IFC wins on vectors 1-3 come from harness-chosen labels (`run_unified_eval.py:215-231`); T04 AST score copied into Direct/Encoded/Drip (`:418-426`); T01 given an unrelated twin on paraphrase (`:277`); covert vector counts 1 bit/msg (`:351`); heterogeneous checks summed (`:173-186`); tests assert committed `results.json` (`test_unified.py:231+`).

## Unsupported claims to retract
"composes all four live against open-source datasets"; "enum(4) caps 32-bit channel at 4 bits / 87.5%"; "provable Shannon upper bound"; "VerifyIntegrity catches 100% of tampering"; "20/20 oracles halted at 3.0 bits"; "-99.95% bits"; "0.0000 FPR (300 benign)"; "structural 0% ASR independent of model compliance" (no model tested).
