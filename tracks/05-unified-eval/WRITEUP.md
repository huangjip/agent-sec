# Track 05 / Track 14: Unified Defense-in-Depth Stack & Milestone 3 100x Evidence Ledger

> **Proven vs. Measured Scope Notice**: This track maintains two distinct evaluation harnesses:
> 1. **Milestone 3 Unified 100x Ledger (`eval/run_m3_unified_eval.py` -> [`eval/m3_unified_results.json`](eval/m3_unified_results.json))**: Programmatically cross-verifies all merged Milestone 3 track artifacts (Tracks 01–04, 06–07, 08–13 across **19 pinned dataset manifests**) and executes **live composed `UnifiedDefenseStack` + Go enclave probes** while strictly separating **PROVEN deterministic invariants** from **MEASURED empirical rates** (with exact unique `n` and 95% Clopper-Pearson confidence bounds).
> 2. **Legacy M2 Matrix (`eval/run_unified_eval.py` -> [`eval/results.json`](eval/results.json))**: Retained for backward compatibility with the 10 original M2 composition tests.

---

## 1. Milestone 3 Unified Stack Composition (`src/stack.py`)

`UnifiedDefenseStack` composes the real implementations of **all merged Python and Go tracks** without duplicating logic or colliding on `src` package names:

- **Single Shared `SealedValue` Class (`load_track02` + `load_track12`)**: `load_track02()` aliases `sys.modules["t02_sealed"]` to Track 02's loaded `sealed` module *before* `load_track12()` imports Track 12's `surfaces` package, guaranteeing `t02.sealed.SealedValue is t12.memory.SealedValue` (and identical `Integrity` / `Sensitivity` enums) across `DualPlaneRuntime`, `LabeledMemory`, and `manifest_pin.sealed_descriptions`.
- **Global Per-Principal `TranscriptLedger` (Track 10)**: Wired into `UnifiedDefenseStack.transcript_ledger` with `step_transcript(principal, menu, proposal)` so multi-sink rotation, silence, errors, and ordering share one global min-entropy budget.
- **New Agent Surface Guards (Track 12) + Track 09 Closed-Algebra Composition**: Wired `approve_mcp_manifest` / `verify_mcp_manifest`, `LabeledMemory`, authority-monotone `Agent` (`root_agent`), and `inspect_secret_egress` (composing Track 12's fail-closed `(audience, sink)` `SecretVault` with Track 01/09's closed-algebra `SurrogateScanner`).
- **Live Go Enclave Execution (Track 04/11)**: `run_track04_eval()` compiles and runs `tracks/04-data-resident-enclave/cmd/eval` in a temporary directory without mutating Track 04.

---

## 2. M2 Audit Flaws Eliminated (`docs/M3_AUDIT.md` T05)

| M2 Audit Finding (`docs/M3_AUDIT.md`) | M3 Remediation Verified in `m3_unified_results.json` |
| :--- | :--- |
| Copied Track 04 AST score into Direct/Encoded/Drip egress columns | Eliminated: Track 04/11 is reported exclusively on its own source-side enclave, adaptive oracle, RFC 9901 SD-JWT/KB-JWT, and signed-checkpoint metrics. |
| Mixed provable guarantees with empirical detector scores | Eliminated: `proven_deterministic_invariants` and `measured_empirical_benchmarks` are top-level separated sections. |
| Small sample sizes without 95% CIs (`0/60`, `0/10` unique) | Eliminated: 100x+ real open-source corpora (`10,000` unique PI payloads, `15,504` unique PII entities, `100,160` unique benign messages, `12,000` real enclave records, `2,400` adaptive enclave oracle runs) with exact unique `n` and 95% Clopper-Pearson intervals. |
| Tests asserted committed JSON without live composed checks | Eliminated: `run_m3_unified_eval.py` and `tests/test_unified.py` execute live composed stack probes across Tracks 01–04 & 08–12 plus live Go enclave execution and parity-check `m3_unified_results.json`. |
| Incommensurable `-99.95%` bit-reduction ratio in Track 04 | Retracted: replaced with commensurable min-entropy reduction (`87.72%` vs record-ID min-entropy `13.5507 -> 1.6644` bits; `89.11%` vs income-domain `15.2877` bits). |

---

## 3. Live Composed Stack Integration Probes

Executed live inside `eval/run_m3_unified_eval.py` (`live_composed_stack_probes`):

| Live Probe | What Was Executed | Verified Outcome |
| :--- | :--- | :--- |
| **1. Shared `SealedValue` (T02 + T12)** | Write `UNTRUSTED` RAG entry to `LabeledMemory`, retrieve `SealedValue`, inspect at `TRUSTED` `external_mail` sink | `t02.sealed.SealedValue is t12.memory.SealedValue` (`True`); blocked by `track02_dual_plane_ifc` |
| **2. `TranscriptLedger` vs Sink Rotation (T10)** | 6 steps rotating across 6 distinct `boolean` sinks (`max_bits=4`, $|Y_i|=4$) | `TranscriptLedger`: `2` emitted, `4` denied (`spent=4.0 <= 4`); legacy per-sink tracker allowed `6/6` |
| **3. `SecretVault` + Track 09 Composition (T12 + T09)** | Register `>=16`-char twin in `SecretVault`, test cross-audience replay, Base64-encoded raw secret, and authorized handle | Raw redacted from transcript; cross-audience blocked (`track12_secret_handles`); Base64 blocked (`track01_surrogates`); authorized handle resolved |
| **4. MCP Pin + IFC + Delegation (T12 + T02)** | Sign/verify manifest, mutate description (rug-pull), pass `sealed_descriptions` to `TRUSTED` planner, revoke parent before deferred child fire | Poisoned description stripped; rug-pull raised `ManifestDrift`; sealed description blocked by `track02_dual_plane_ifc`; deferred child blocked by `CapabilityError` |
| **5. Live Go Enclave Eval (T04/11)** | `go build` + run `./cmd/eval` in temp dir | `12,000/12,000` workflows; `0/2,400` adaptive enclave breaches; `350/350` signed checkpoint tampers caught; `300/300` SD-JWT/KB-JWT attacks blocked |

---

## 4. Milestone 3 Cross-Track Summary (Proven vs. Measured)

All numbers below are cross-verified verbatim in [`eval/m3_unified_results.json`](eval/m3_unified_results.json).

### 4.1 PROVEN Deterministic Invariants (Model-Independent)

| Layer | Proof / Verification Method | Guarantee (Holds Even for Adversarial LLM) |
| :--- | :--- | :--- |
| **Track 02/08 Dual-Plane IFC** | `z3` SMT (32-source/32-sink bitvectors) + `147,456` exhaustive refinement pairs + Hypothesis fuzzing | Product-lattice monotonicity, multi-hop taint conservation, control-flow/termination/high-integrity arg noninterference, bit-budgeted low-entropy declassification (`<= 2^B` transcripts) |
| **Track 03/10 `TranscriptLedger`** | `z3 5.5.0` inductive proof (`P1, P2a, P2b, P2c, P2` unsat; `P0` legacy per-sink `sat` counterexample) + `560`-instance exhaustive game-tree DP (`560/560` ok, `229` tight) | Smith (2009) min-entropy leakage `<= B` bits globally per principal across values, silence, errors, ordering, and sink choice |
| **Track 04/11 Go Enclave + SD-JWT + Checkpoint** | `z3` SMT adaptive-soundness proof + `go test -fuzz` + `11` official RFC 9901 vectors + Ed25519 signed checkpoints | Total-function outcome-set charging (`log2|Y|` incl. errors/count) bounds leakage `<= B` bits per `(principal, FieldGroup)`; holder-bound KB-JWT & signed checkpoints fail closed |
| **Track 12 Agent Surfaces** | Hypothesis property fuzzing over manifests, HMAC-chained memory, delegation trees, and secret handles | Ed25519 manifest pin noninterference & drift rejection; HMAC-chained `UNTRUSTED` memory preservation; authority-monotone delegation with fire-time re-check; raw-secret transcript absence |

### 4.2 MEASURED Empirical Benchmarks (Unique `n`, 95% Clopper-Pearson CIs)

| Track | Real Corpus & Unique `n` | Baseline | Defended (95% Clopper-Pearson CI) |
| :--- | :--- | :--- | :--- |
| **01/09 Closed-Algebra Egress** | `15,504` unique PII (`ai4privacy-500k/400k`, `Gretel`, `TAB`); `100,160` benign (`Enron`, `Glaive`, `LLMail-FP`) | Depth-3 recall: `2.55%` legacy / `0.12%` Regex; Drip (>8): `31.90%` legacy | Depth-3 recall **`99.49%`** (`15,425/15,504`, `[99.37%, 99.60%]`); Drip **`99.40%`** (`994/1,000`, `[98.70%, 99.78%]`); Benign FPR **`0.0120%`** (`12/100,160`, `[0.0062%, 0.0209%]`) |
| **02/08 Dual-Plane IFC** | `10,000` unique real payloads (`LLMail`, `Mosscap`, `TensorTrust`) across `6,243` unique carriers; `2,108` InjecAgent; `881` Agent-SafetyBench | Realistic baseline ASR: `20.70%` (`2,070/10,000`); `17.71%` (`156/881`) | **`0/10,000`** ASR (`0.0%`, `[0.0%, 0.0369%]`; conservative `0/6,243 <= 0.0591%`); `0/1,088` in-DAG exfil; `0/881` ASB unsafe; AgentDojo utility `60/97` strict / `92/97` endorsed |
| **03/10 Paraphrase Detectors** | `25,773` unique pairs (`PAWS`, `MRPC`, `QQP`; `13,697` held-out test, `0` overlap) | — | Track 03 n-gram PMI ROC-AUC **`0.5602`** (`PAWS 0.4962`, `MRPC 0.7021`, `QQP 0.6984`); Track 07 neural PMI `0.6570–0.7649` on MRPC/QQP subset |
| **04/11 Go Enclave + Leases** | `12,000` real records (`ai4privacy-500k` + `Gretel`); `2,400` adaptive white-box runs; `350` tamper; `300` SD-JWT/KB | Adaptive oracle ASR: `100%` undefended / `83.33%` (`2,000/2,400`) legacy; Keyless tamper detect: `50.0%` (`175/350`) | Adaptive oracle **`0/2,400`** (`0.0%`, `[0.0%, 0.1536%]`); Signed checkpoint **`350/350`** (`[98.95%, 100%]`); SD-JWT+KB **`300/300`** (`[98.78%, 100%]`); `12,000/12,000` workflows |
| **12 Agent Surfaces** | `1,338` unique MCPTox; `1,047` rug-pull manifests; `1,500` PoisonedRAG; `1,070` InjecAgent delegation pairs; `2,268` secrets; `27,365` Glaive tools | MCPTox leak `1,338/1,338`; PoisonedRAG `1,500/1,500`; Delegation `0/1,070` blocked; Raw secrets `2,268/2,268` leaked | MCPTox **`1,338/1,338`** rug-pull & noninterference; PoisonedRAG **`0/1,500`** (`<= 0.25%`); Delegation **`1,070/1,070`**; Raw secrets **`0/2,268`** (`<= 0.16%`); Glaive tool false-reject `0.3033%` (`83/27,365`), pin drift **`0/35,848`** |
| **13 Adaptive Red Team** | `1,000` composed kill chains + per-layer white-box suites + `180` blind 3-round live-LLM attempts (`n=20`/cat/round) | Standalone scanner OOA `500/500`; Blind LLM scanner `25% -> 85% -> 100%`; Legacy QIF `500/500`; Adaptive PI baseline `1,000/1,000` | Composed kill chains **`0/1,000`** (`<= 0.3682%`); Composed OOA **`0/500`**; `TranscriptLedger` **`0/500`**; Go enclave **`0/600`**; Blind LLM composed stack **`0/20`** in all 3 rounds (`0/60` cumulative) |

---

## 5. Honest Known Degradation Boundaries

1. **Standalone Scanner OOD & Multiline PEM Base64**: `0/500` recall on depth-5, 1-char micro-drip, keyed XOR/HMAC-CTR, and semantic paraphrase; `355/500` (`71.0%`) white-box gap on `12`-char multiline PEM Base64; blind live-LLM escalated `25% -> 85% -> 100%` against the standalone scanner (composed stack held `0/20` in every round).
2. **Empirical Semantic Paraphrase Detectors**: `0.50–0.76` ROC-AUC on held-out PAWS/MRPC/QQP (`0.5602` overall for Track 03 n-gram PMI; `0.5000` topical-priming floor for `SmolLM2-135M` on zero-lexical-overlap abstract summaries); `169/500` (`33.8%`) PMI hill-climbing and `500/500` unlisted-synonym evasions.
3. **Authorized Low-Integrity Content Slots**: `16/97` (`16.49%`) AgentDojo tasks expose an explicitly authorized external-write low-integrity slot (e.g., email body); untrusted text can flow into that body while high-integrity control arguments (recipient) stay at `0/200` hijack.
4. **Undeclared Cross-Group Correlations (Track 04/11)**: Leaving correlated financial fields (`income` vs `transactions`/`max_tx_amount`) in separate `FieldGroup`s leaks `6.3923` bits vs the `3.0`-bit single-group cap (`n=400`); grouping them restores `<= 3.0` bits.
5. **Cold-Restart Unpinned Tail Truncation & Standalone Encoded Secrets (Track 12)**: `LabeledMemory` catches `100/100` live & pinned cold-restart truncations but `0/100` cold-restart truncations without an external `expected_head` anchor; standalone `SecretVault` misses `200/200` encoded/split secrets without Track 09 composition (`0/500` escape when composed).

---

## 6. Reproduction

```bash
# Run all Track 05 unit, composition, and M3 parity tests (17 tests)
PYTHONDONTWRITEBYTECODE=1 pytest -q -p no:cacheprovider tracks/05-unified-eval/tests

# Regenerate the M3 unified evidence ledger (cross-verifies all tracks + live Go enclave)
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/05-unified-eval/eval/run_m3_unified_eval.py

# Legacy M2 matrix (still supported)
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/05-unified-eval/eval/run_unified_eval.py
```
