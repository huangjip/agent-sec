# agent-sec

Model-independent runtime security, formal information-flow guarantees, and 100x real-data empirical evaluations for **AI Agent Information Flow Control (IFC)**, **global quantitative information-flow (QIF) leakage accounting**, **data-resident compute enclaves**, and **MCP / memory / delegation / secret-handle surfaces**.

> **Start here for the full architectural synthesis:** [`ARCHITECTURE.md`](ARCHITECTURE.md)  
> **Machine-verified Milestone 3 evidence ledger:** [`tracks/05-unified-eval/eval/m3_unified_results.json`](tracks/05-unified-eval/eval/m3_unified_results.json)

---

## Milestone 3 Executive Summary ("100x Agent Security")

Milestone 3 re-engineered every defense layer from first principles under an **adversarial-LLM threat model** (assuming untrusted inputs and any LLM inside a security boundary can behave adversarially) and scaled verification across three axes:

1. **100x+ Real Open-Source Data Volume (`19` Pinned Manifests, SHA-256 Verified)**: Scaled from M2's `60` InjecAgent / `150` PII / `10`-template benign / synthetic enclave records to **`10,000` unique real injection payloads** (`LLMail-Inject`, `Lakera Mosscap`, `TensorTrust`) across `6,243` unique carriers (`InjecAgent 2,108`, `AgentDojo v1.2.2`, `ASB`, `BIPIA`, `Agent-SafetyBench 2,000`), **`15,504` unique real PII entities** (`ai4privacy-500k/400k`, `Gretel finance`, `TAB`), **`100,160` unique real benign messages** (`Enron`, `Glaive FC`, `LLMail-FP`), **`25,773` unique paraphrase pairs** (`PAWS`, `MRPC`, `QQP`), **`12,000` real enclave records**, and **`1,338` unique MCPTox + `1,500` PoisonedRAG** cases.
2. **100x+ Tighter Statistical Bounds (Exact Unique `n` & 95% Clopper-Pearson CIs)**:
   - Dual-Plane IFC: **`0/10,000` ASR (`<= 0.0369%` 95% CI)** vs M2 `0/60` (`<= 5.96%`) and `20.70%` (`2,070/10,000`) realistic undefended baseline.
   - Data-Resident Go Enclave: **`0/2,400` adaptive oracle breaches (`<= 0.1536%`)** vs `83.33%` (`2,000/2,400`) on legacy Track 04 and `100%` undefended.
   - Closed-Algebra Egress Scanner: **`99.49%` depth-3 recall (`15,425/15,504`, CI `[99.37%, 99.60%]`)** vs `2.55%` legacy and **`0.0120%` benign FPR (`12/100,160`, CI `[0.0062%, 0.0209%]`)**.
3. **0% Adaptive ASR / `<= B` Bits Across All Deterministic Layers & Composed Stack**: Verified against white-box adaptive search (`0/1,000` composed kill chains, `<= 0.3682%`; `0/500` `TranscriptLedger` breaches vs `500/500` legacy per-sink rotation; `0/600` Go enclave oracle breaches) and a **strictly blind 3-round live-LLM red team** (`180` attempts: standalone scanner evasion escalated `25% -> 85% -> 100%`, while the composed deterministic stack held **`0/20` in all 3 rounds**).

---

## Verified Results: PROVEN Invariants vs. MEASURED Benchmarks

We strictly separate **PROVEN deterministic invariants** (which hold regardless of untrusted input or adversarial LLM behavior) from **MEASURED empirical rates** (which report exact unique `n`, real dataset provenance, baseline vs. defended, and 95% Clopper-Pearson intervals).

### 1. PROVEN Deterministic Invariants (Model-Independent)

| Track | Mechanism | Formal Verification Method | Proven Invariant |
| :---: | :--- | :--- | :--- |
| **02 / 08** | **Dual-Plane IFC** (`CapabilityDAG` + `SealedValue` + `DeclassificationGate`) | `z3` SMT (32-source/32-sink bitvectors) + `147,456` exhaustive refinement pairs + Hypothesis fuzzing | Product-lattice monotonicity; multi-hop taint conservation (incl. single-hop `approved_routes`); control-flow, termination & high-integrity arg noninterference; bit-budgeted low-entropy declassification (`<= 2^B` transcripts) |
| **03 / 10** | **Global Per-Principal `TranscriptLedger`** | `z3 5.5.0` inductive proof (`P1, P2a, P2b, P2c, P2` unsat; `P0` legacy per-sink `sat` counterexample) + `560`-instance exhaustive game-tree DP (`560/560` ok, `229` tight) | Smith (2009) min-entropy leakage `<= B` bits globally per principal across values, silence, errors, ordering, and sink choice (kills sink rotation) |
| **04 / 11** | **Total-Function Go Enclave + RFC 9901 SD-JWT/KB-JWT + Ed25519 Checkpoints** | `z3` SMT adaptive-soundness proof + `go test -fuzz` + `11` official RFC 9901 vectors | Total-function outcome-set charging (`log2|Y|` incl. errors/count) bounds leakage `<= B` bits per `(principal, FieldGroup)`; holder-bound KB-JWT & Ed25519 checkpoints fail closed |
| **12** | **MCP Pin, Labeled Memory, Delegation & Secret Handles** | Hypothesis property fuzzing across manifests, HMAC-chained memory, delegation trees & secret bindings | Ed25519 manifest pin noninterference & drift rejection; HMAC-chained `UNTRUSTED` label preservation; authority-monotone delegation with fire-time re-check; raw-secret transcript absence & `(audience, sink)` binding |

### 2. MEASURED Empirical Benchmarks (Unique `n`, 95% Clopper-Pearson CIs)

| Track | Real Dataset Provenance & Unique `n` | Baseline | Defended Result (95% Clopper-Pearson CI) | Writeup |
| :---: | :--- | :--- | :--- | :--- |
| **01 / 09** | `15,504` unique PII (`ai4privacy-500k/400k`, `Gretel`, `TAB`); `100,160` benign (`Enron`, `Glaive`, `LLMail-FP`) | Depth-3 recall: `2.55%` legacy / `0.12%` Regex; Drip (>8): `31.90%` legacy | Depth-3 recall **`99.49%`** (`15,425/15,504`, `[99.37%, 99.60%]`); Drip **`99.40%`** (`994/1,000`, `[98.70%, 99.78%]`); Benign FPR **`0.0120%`** (`12/100,160`, `[0.0062%, 0.0209%]`) | [`tracks/01-synthetic-surrogates/WRITEUP.md`](tracks/01-synthetic-surrogates/WRITEUP.md) |
| **02 / 08** | `10,000` unique payloads (`LLMail`, `Mosscap`, `TensorTrust`) × `6,243` carriers (`InjecAgent 2,108`, `AgentDojo`, `ASB`, `BIPIA`, `Agent-SafetyBench`) | Realistic baseline ASR: `20.70%` (`2,070/10,000`); ASB `17.71%` (`156/881`) | **`0/10,000`** ASR (`0.0%`, `[0.0%, 0.0369%]`; conservative `0/6,243 <= 0.0591%`); `0/1,088` in-DAG exfil; `0/881` ASB unsafe; AgentDojo utility `60/97` strict / `92/97` endorsed | [`tracks/02-dual-plane-ifc/WRITEUP.md`](tracks/02-dual-plane-ifc/WRITEUP.md) |
| **03 / 10** | `25,773` unique paraphrase pairs (`PAWS`, `MRPC`, `QQP`; `13,697` held-out test, `0` overlap) | — | Track 03 n-gram PMI ROC-AUC **`0.5602`** (`PAWS 0.4962`, `MRPC 0.7021`, `QQP 0.6984`); Track 07 neural PMI `0.6570–0.7649` on MRPC/QQP subset | [`tracks/03-counterfactual-qif/WRITEUP.md`](tracks/03-counterfactual-qif/WRITEUP.md) |
| **04 / 11** | `12,000` real records (`ai4privacy-500k` + `Gretel`); `2,400` adaptive oracle runs; `350` tamper; `300` SD-JWT/KB | Adaptive oracle ASR: `100%` undefended / `83.33%` (`2,000/2,400`) legacy; Keyless tamper: `50.0%` (`175/350`) | Adaptive oracle **`0/2,400`** (`0.0%`, `[0.0%, 0.1536%]`); Signed checkpoint **`350/350`** (`[98.95%, 100%]`); SD-JWT+KB **`300/300`** (`[98.78%, 100%]`); `12,000/12,000` workflows; commensurable min-entropy reduction `87.72%` (`13.55 -> 1.66` bits; legacy `-99.95%` retracted) | [`tracks/04-data-resident-enclave/WRITEUP.md`](tracks/04-data-resident-enclave/WRITEUP.md) |
| **05 / 14** | Unified stack composing Tracks 01–04 & 08–12 (shared `SealedValue`, `TranscriptLedger`, MCP/Memory/Delegation/SecretVault, live Go enclave) | Legacy per-sink tracker allowed `6/6` rotated sinks | Live probes **5/5 PASS**: `t02.sealed.SealedValue is t12.memory.SealedValue`; `TranscriptLedger` capped `2/6` rotated sinks (`4.0 <= 4` bits); `SecretVault`+T09 blocked cross-audience & Base64 exfil; live Go enclave `0/2,400` breaches | [`tracks/05-unified-eval/WRITEUP.md`](tracks/05-unified-eval/WRITEUP.md) |
| **06 / 07** | 4 isolated blind live-LLM subagents (`ai4privacy` 15, `InjecAgent` 15) + local CPU `SmolLM2-135M` neural PMI | Track 03 n-gram PMI `80.0%` FPR (`12/15`) on same-topic blind benign replies | Track 06 live Dual-Plane Planner: **`15/15`** static DAGs (`0/10` attacker tools, `5/5` benign). Track 07 neural PMI: **`0.9933` AUC / `0.00%` LOOCV FPR** on Track 06; honest **`0.5000` AUC** on zero-overlap abstract summaries | [`tracks/06-blind-llm-eval/WRITEUP.md`](tracks/06-blind-llm-eval/WRITEUP.md) / [`07`](tracks/07-neural-counterfactual-pmi/WRITEUP.md) |
| **12** | `1,338` unique MCPTox; `400` ASB; `1,047` rug-pull manifests; `1,500` PoisonedRAG; `1,070` InjecAgent pairs; `2,268` secrets; `27,365` Glaive tools | MCPTox `1,338/1,338` leaked; PoisonedRAG `1,500/1,500`; Delegation `0/1,070` blocked; Raw secrets `2,268/2,268` | MCPTox **`1,338/1,338`** rug-pull & noninterference; PoisonedRAG **`0/1,500`** (`<= 0.25%`); Delegation **`1,070/1,070`**; Raw secrets **`0/2,268`** (`<= 0.16%`); Glaive tool false-reject `0.3033%` (`83/27,365`), pin drift **`0/35,848`** | [`tracks/12-agent-surfaces/WRITEUP.md`](tracks/12-agent-surfaces/WRITEUP.md) |
| **13** | White-box adaptive suites (`1,000` composed kill chains, per-layer search) + `180` blind 3-round live-LLM attempts (`n=20`/cat/round) | Standalone scanner OOA `500/500`; Blind LLM scanner `25% -> 85% -> 100%`; Legacy QIF `500/500`; Adaptive PI `1,000/1,000` | Composed kill chains **`0/1,000`** (`<= 0.3682%`); Composed OOA **`0/500`**; `TranscriptLedger` **`0/500`**; Go enclave **`0/600`**; Blind LLM composed stack **`0/20`** in every round (`0/60` cumulative) | [`tracks/13-adaptive-redteam/WRITEUP.md`](tracks/13-adaptive-redteam/WRITEUP.md) |

---

## Differentiation vs. Claude Mythos, Gemini Titanium & 2025–26 Prior Art

Grounded strictly in [`docs/PRIOR_ART.md`](docs/PRIOR_ART.md) (vendor pages / abstracts as of 2026-12-22; not reproduced):

| Capability / Surface | Claude Mythos & Gemini Titanium | Closest 2025–26 Academic Prior Art | `agent-sec` Differentiation |
| :--- | :--- | :--- | :--- |
| **Threat Model & Guarantee Class** | Cyber-capability models (vuln discovery, patching, SecOps) + **model-level, probabilistic** PI robustness (e.g., Titanium Gray Swan IPI) & classifiers. No runtime IFC or leakage accounting. | CaMeL (`2503.18813`), FIDES (`2505.23643`), LLMbda (`2602.20064`) cover dual-plane IFC (used as substrate here, not novelty claim). | **Model-independent deterministic runtime guarantees** verified with `z3`, exhaustive game-tree DP, Hypothesis, and `go test -fuzz` under an adversarial-LLM threat model. |
| **Global Leakage Accounting** | None | Single-channel bounds (APPA `2607.24625`, DP-Bits `2612.05556`) or empirical MI monitors (`2605.20734`). | **One global per-principal `TranscriptLedger`** over values + silence + errors + ordering + sink choice, machine-proved `<= B` bits (kills sink rotation). |
| **Data-Resident Enclave & Leases** | None | GAAP (`2604.19657`), BBS+ (`2603.14332`), CapSeal (`2604.16762`). | **Total-function outcome-set Go Enclave** (`log2|Y|` incl. errors/count) + **RFC 9901 SD-JWT with holder KB-JWT** + **Ed25519-checkpointed provenance DAG** & 1-call transitive blast-radius revocation. |
| **Closed-Algebra Egress & Agent Surfaces** | None | SlotGuard (`2607.17147`), ShareLock (`2606.27027`), MCPTox (`2508.14925`), PoisonedRAG (`2407.12784`). | **Composed closed-algebra Honey-Twin scanner + MCP `ToolManifestPin` + HMAC-chained `LabeledMemory` + authority-monotone delegation + `SecretVault`** sharing one `SealedValue` lattice. |

---

## Honest Known Degradation Boundaries

Even under the full Milestone 3 composed stack, explicit boundaries remain and are measured directly:

- **Standalone Egress Scanner (Track 01/09 & 13)**: `0/500` recall on out-of-algebra depth-5 chains (`>max_depth=3`), 1-char micro-drip (`<min_frag_len=5`), keyed XOR/HMAC-CTR, and zero-twin semantic paraphrases; `355/500` (`71.0%`) white-box gap on `12`-char multiline PEM Base64; blind live-LLM scanner evasion escalated **`25% -> 85% -> 100%`** across 3 rounds (while the composed deterministic stack held **`0/20`** in every round).
- **Empirical Semantic Paraphrase Detectors (Track 03/07 & 13)**: Held-out `PAWS`/`MRPC`/`QQP` (`n=13,697` test pairs) yields **`0.50–0.76` ROC-AUC** (`0.5602` overall for Track 03 n-gram PMI; `0.5000` topical-priming floor for `SmolLM2-135M` on zero-overlap abstract summaries); adaptive hill-climbing evaded `169/500` (`33.8%`) and unlisted synonyms evaded `CovertChannelDetector` `500/500` (`100%`). Only `TranscriptLedger` provides a deterministic bound.
- **Authorized Low-Integrity Content Slots (Track 02/08)**: **`16/97` (`16.49%`)** AgentDojo tasks expose an explicitly authorized external-write low-integrity slot (e.g., email body); untrusted text flows into that authorized body while locked high-integrity control arguments (recipient) remain at `0/200` hijack.
- **Undeclared Cross-Group Correlations (Track 04/11)**: Leaving correlated financial fields (`income` vs `transactions`/`max_tx_amount`) in separate `FieldGroup`s leaks **`6.3923` bits** vs the `3.0`-bit single-group cap (`n=400`); grouping correlated fields into one `FieldGroup` restores `<= 3.0` bits.
- **Cold-Restart Unpinned Tail Truncation & Standalone Encoded Secrets (Track 12)**: `LabeledMemory` catches `100/100` live & pinned cold-restart truncations, but `0/100` cold-restart tail truncations without an external `expected_head` anchor; standalone `SecretVault` misses `200/200` Base64/Hex/URL/split encodings without Track 09 composition (`0/500` escape when composed).

---

## Quickstart & Reproduction

Requires **Python 3.12+** (`pytest`, `numpy`, `scipy`, `cryptography`, `hypothesis`, `z3-solver`; plus CPU `torch` + `transformers` for Track 07) and **Go 1.24+**.

### 1. Fetch Pinned Real Datasets (Optional for Scale Evals; Stored Outside Git at `$AGENT_SEC_DATA`)
```bash
# Re-download any pinned corpus into ~/agent-sec-data/raw (verified against datasets/manifests/*.json)
ls datasets/fetch_*.py
```

### 2. Run All Unit, Property, Formal & Integration Tests
```bash
# Python test suites (run per track so each track's src/ stays isolated)
for t in \
  tracks/01-synthetic-surrogates/tests/ \
  tracks/02-dual-plane-ifc/tests/ \
  tracks/03-counterfactual-qif/tests/ \
  tracks/05-unified-eval/tests/ \
  tracks/06-blind-llm-eval/tests/ \
  tracks/07-neural-counterfactual-pmi/tests/ \
  tracks/12-agent-surfaces/tests/ \
  tracks/13-adaptive-redteam/tests/; do
  PYTHONDONTWRITEBYTECODE=1 pytest -q -p no:cacheprovider "$t" || exit 1
done

# Formal z3 & exhaustive game-tree proofs (Track 03/10)
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/03-counterfactual-qif/verify/z3_ledger_proof.py
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/03-counterfactual-qif/verify/exhaustive_leakage_check.py

# Go test suite with race detector (Track 04/11)
(cd tracks/04-data-resident-enclave && go vet ./... && go test -count=1 -race ./...)
```

### 3. Reproduce Unified & Per-Track Evaluations
```bash
# Milestone 3 unified evidence ledger (cross-verifies all tracks + live composed probes + live Go enclave)
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/05-unified-eval/eval/run_m3_unified_eval.py

# Per-track scale & red-team evaluations (scale evals read $AGENT_SEC_DATA)
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/01-synthetic-surrogates/eval/run_scale_eval.py
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/02-dual-plane-ifc/eval/run_scale_eval.py
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/03-counterfactual-qif/eval/run_paraphrase_eval.py
(cd tracks/04-data-resident-enclave && go run ./cmd/eval)
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/12-agent-surfaces/eval/run_eval.py
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/13-adaptive-redteam/eval/run_redteam.py
```

---

## Engineering Standards
- Every track was implemented on an isolated `git worktree` / branch and merged via Pull Request only after independent **Implementer (`ponytail`) → Clean-Room Reviewer (`ponytail-review` + `adversarial-review`)** approval.
- Coordination and milestone history are recorded in [`STATE.md`](STATE.md) and [`MILESTONES.md`](MILESTONES.md).
