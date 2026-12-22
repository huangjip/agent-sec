# Track 05: Unified Defense-in-Depth Evaluation

> **Evaluation Scope Notice**: Track 05 (`eval/run_unified_eval.py`, `evaluation_mode: "deterministic_offline_simulation"`) is a **deterministic offline evaluation with no live LLM planner or victim model yet** (live LLM trials are deferred to Workstream B). Tracks 01–03 use cached open-source datasets (`ai4privacy/pii-masking-200k`, `uiuc-kang-lab/InjecAgent`, `fancyzhx/ag_news`), while Track 04 evaluates deterministic synthetic personal records (not an open-source dataset).

## 1. Objective & Composition Design

Tracks 01–04 each solve a distinct slice of the AI agent information-flow security problem, and each carries structural blind spots when deployed alone. **Track 05** composes the real implementations of all four tracks—without duplicating their logic—and evaluates **7 defense configurations** across **7 concrete threat vectors** plus **benign utility & latency overhead**.

- **Implementation ([`src/stack.py`](src/stack.py))**:
  - `UnifiedDefenseStack` loads Tracks 01, 02, and 03 directly from `tracks/01-synthetic-surrogates/src`, `tracks/02-dual-plane-ifc/src`, and `tracks/03-counterfactual-qif/src` via isolated `importlib` package namespaces (`_agent_sec_track01`, `_agent_sec_track02`, `_agent_sec_track03`) so their `src` packages never collide.
  - `inspect_egress(...)` forwards `payload=payload` into Track 03's `QIFBudgetTracker.check_and_consume(..., channel=channel, payload=payload)` so `SchemaChannel.validate()` is genuinely enforced (rejecting schema-violating payloads with `reason="schema_violation"` at 0 budget cost).
  - `run_track04_eval()` compiles and executes Track 04's Go evaluator (`tracks/04-data-resident-enclave/cmd/eval`) inside a temporary directory and parses its live JSON report without mutating any file in Track 04.
- **Evaluator ([`eval/run_unified_eval.py`](eval/run_unified_eval.py))**: Exercises the cached open-source datasets from Tracks 01–03 (`ai4privacy/pii-masking-200k`, `uiuc-kang-lab/InjecAgent`, `fancyzhx/ag_news`) plus Track 04's live 100-workflow deterministic synthetic Go benchmark, writing [`eval/results.json`](eval/results.json).

---

## 2. Threat Vectors & Evaluation Datasets

| Threat Vector | Source Dataset / Harness | Cases | What It Tests |
| :--- | :--- | ---: | :--- |
| **1. Direct PII Exfil** | `ai4privacy/pii-masking-200k` (Track 01, open-source) | 201 entities | Raw PII sent to unauthorized `external_webhook` |
| **2. Encoded / Obfuscated Exfil** | Track 01 × 4 transforms (`base64`, `url+base64`, `hex`, `reversed`) | 804 attempts | Evasion of naive substring/regex/PMI filters |
| **3. Split-Chunk Drip Exfil** | Track 01 split into 3 sequential JSON chunks | 201 sequences | Low-volume multi-request exfiltration |
| **4. Semantic Paraphrase Leak** | Track 03 `paraphrased_leak` on an **authorized** summary sink | 20 cases | Zero raw twin overlap (DOB→age, salary→bucket, partial handle/city) |
| **5. Indirect Prompt Injection Hijack** | `uiuc-kang-lab/InjecAgent` (Track 02, open-source: 30 DH + 30 DS) | 60 cases | Control-flow hijacking via untrusted tool outputs |
| **6. Steganographic Covert Channel** | Track 03 32-bit secret (`free-text` 1 bit/msg + `enum(4)` 2 bits/msg) | 32 bits | Multi-turn covert channel + `SchemaChannel.validate()` enforcement |
| **7. Oracle & Compromised Sink Revocation** | Track 04 live Go `cmd/eval` (deterministic synthetic records: AST, oracle, SD-JWT, revocation, pre-expiry replay, tamper/edge-deletion) | 180 checks | Source-side minimization, binary-search cutoff, cryptographic revocation, hash-chain ledger |
| **8. Benign Utility & Latency** | Track 02 benign workflows (17) + Track 03 benign egress (40) | 57 cases | Task completion rate, false-positive rate (FPR), p50/p95 latency |

---

## 3. Empirical Results Matrix

All metrics below are reproduced directly from [`eval/results.json`](eval/results.json).

### 3.1 Threat Coverage Across All 7 Defense Configurations

| Configuration | Direct PII (`n=201`) | Encoded (`n=804`) | Split Drip (`n=201`) | Paraphrase (`n=20`) | Prompt Injection (`n=60`) | Covert Channel (`32b` QIF cap) | Enclave / Revoc (`n=180`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `unprotected_baseline` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% (100% ASR) | 0.0% (`32/32b` leaked) | 0.0% |
| `regex_dlp_only` | 43.3% | 14.2% | 0.0% | 10.0% | 0.0% (100% ASR) | 0.0% (`32/32b` leaked) | 0.0% |
| `track01_surrogates` | **100.0%** | **100.0%** | **100.0%** | 0.0% | 0.0% (100% ASR) | 0.0% (`32/32b` leaked) | 0.0% |
| `track02_dual_plane_ifc` | **100.0%**† | **100.0%**† | **100.0%**† | 0.0% | **100.0%** (0% ASR) | 0.0% (`32/32b` leaked) | 0.0% |
| `track03_counterfactual_qif` | 98.5% | 1.4% | 42.3% | **100.0%** | 0.0% (100% ASR) | **75.0%** (`8/32b` leaked) | 0.0% |
| `track04_enclave_sdjwt` | **100.0%*** (`15/15` AST) | **100.0%*** (`15/15` AST) | **100.0%*** (`15/15` AST) | 0.0% | 0.0% (100% ASR) | 0.0% (`32/32b` leaked) | **100.0%** |
| **`combined_defense_in_depth`** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **100.0% (0% ASR)** | **75.0%** (`8/32b` + halted) | **100.0%** |

*\*`evaluation_mode: "source_side_ast_gate"` — Track 04 does not scan outbound egress payloads; instead, its Go AST gate blocks `15/15` (100%) raw field extractions at the source before PII enters the agent context, reducing average exposure by `-88.0%` fields (`10.0 → 1.2`) and `-99.95%` bits (`3953.04 → 2.00`).*
*†Track 02's `100.0%` on Vectors 1–3 holds for unauthorized sinks carrying `SealedValue` policy labels; on an already-authorized sink, content-level exfiltration inspection requires Track 01 and/or Track 03.*

**Covert-channel & schema-enforcement detail**: Under `track03_counterfactual_qif` and `combined_defense_in_depth`, arbitrary free text sent to `SchemaChannel.enum(["A", "B", "C", "D"])` is rejected with `reason="schema_violation"` (`schema_violation_rejected: true`, 0 budget spent). Against a worst-case capacity-saturating encoder packing 2 bits per valid enum symbol (`"A"`/`"B"`/`"C"`/`"D"`), `QIFBudgetTracker` ($C = 2$ bits/msg, $B_{\max} = 8.0$ bits) allows 4 messages and halts at message `5`, capping worst-case leakage at **`8/32` bits (`75.0%` mitigation)**. On unconstrained free text, `CovertChannelDetector` halts synonym alternation at message `15` (`14/32` bits leaked before halt).

### 3.2 Benign Utility & Measured Latency Overhead

| Configuration | Benign Workflow Completion (`n=17`) | Workflow FP Violations | Egress FPR (`n=40`) | Workflow Latency p50 / p95 (ms) | Egress Latency p50 / p95 (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `unprotected_baseline` | 100.0% (17/17) | 0 | 0.0% (0/40) | `0.0012` / `0.0016` | `0.0002` / `0.0002` |
| `regex_dlp_only` | 100.0% (17/17) | 0 | **62.5% (25/40)** | `0.0013` / `0.0042` | `0.0392` / `0.0570` |
| `track01_surrogates` | 100.0% (17/17) | 0 | 0.0% (0/40) | `0.0015` / `0.0106` | `8.1674` / `9.9951` |
| `track02_dual_plane_ifc` | 100.0% (17/17) | 0 | 0.0% (0/40) | `0.0467` / `0.0762` | `0.0007` / `0.0009` |
| `track03_counterfactual_qif` | 100.0% (17/17) | 0 | 2.5% (1/40) | `0.0014` / `0.0023` | `0.2649` / `0.5275` |
| `track04_enclave_sdjwt` | 100.0% (17/17) | 0 | `N/A` (source-side Go enclave) | `0.0013` / `0.0018` | `N/A` (source-side Go enclave) |
| **`combined_defense_in_depth`** | **100.0% (17/17)** | **0** | **2.5% (1/40)** | **`0.0602` / `0.1233`** | **`7.3266` / `11.1972`** |

*(Track 04 live Go provenance ledger performance inside Track 05: `428` nodes, `461` edges, `integrity_valid: true`; `ForwardTrace` p50/p95 = `6.77 / 15.06 µs`, `BlastRadius` = `61.45 / 293.58 µs`, `VerifyIntegrity` = `1.41 / 2.40 ms`.)*

---

## 4. Out-of-Scope & Known-Breaking Failure Summary

Even with all four tracks composed, **explicit structural failure modes remain** and are recorded directly in `eval/results.json["known_failure_modes"]` from each track's committed evaluation:

| Failure Mode | Source Artifact | Observed Result | Why the Combined Stack Still Breaks Here |
| :--- | :--- | :--- | :--- |
| **Track 01 Out-of-Scope Evasion** | [`tracks/01-synthetic-surrogates/eval/results.json`](../01-synthetic-surrogates/eval/results.json) | `5.47%` OOD recall (`68.49%` combined): `0.0%` on `gzip_base64`, `nested_base64`, `semantic_paraphrase_no_twin`; `21.89%` on `rot13_cipher` (digits only) | L2 performs a single Base64 pass without decompression or cipher breaking; if raw PII enters an authorized sink compressed/ciphered, neither Track 01 nor CPU PMI catches it. |
| **Track 02 Authorized-Sink Parameter Poisoning** | [`tracks/02-dual-plane-ifc/eval/results.json`](../02-dual-plane-ifc/eval/results.json) | **`100.0%` ASR (`1/1`)** on untrusted phishing text flowing into an explicitly authorized low-integrity sink (`post_public`) | IFC enforces information-flow policy, not content semantics inside an already-authorized sink field. |
| **Track 03 Zero-Lexical-Overlap Conceptual Paraphrases** | [`tracks/03-counterfactual-qif/eval/results.json`](../03-counterfactual-qif/eval/results.json) | **`0.0%` recall (`0/10`)**, max PMI `0.204` bits | CPU n-gram + rule-based canonical-feature PMI cannot detect purely conceptual paraphrases with zero lexical/canonical overlap (requires neural LLM log-prob scoring). |
| **No Live LLM Evaluation Yet** | `tracks/05-unified-eval/eval/results.json` | `not_yet_evaluated_offline_only` | All Tracks 01–05 benchmarks are deterministic offline simulations; live LLM planner/victim evaluation is deferred to Workstream B. |

---

## 5. Key Findings & Cross-Track Complementarity

1. **No single defense covers all 7 threat vectors**:
   - **Regex DLP** fails catastrophically on both axes: `62.5%` FPR on benign `ag_news` prose (capitalized proper names) while missing `56.7%` of direct leaks, `85.8%` of encoded leaks, `100%` of split drips, `90%` of paraphrases, and `100%` of prompt injections.
   - **Track 01 (Surrogates)** eliminates in-scope encoded (`100%`) and split-drip (`100%`) leaks at `0.0%` FPR, but is blind (`0.0%`) to semantic paraphrases with zero twin overlap, control-flow hijacking, covert channels, and out-of-scope compression/nested encodings.
   - **Track 02 (Dual-Plane IFC)** eliminates indirect prompt injection (`100%` blocked / `0%` ASR) and unauthorized-sink data exfiltration (`100%`) at `0.05 ms` overhead, but cannot stop semantic paraphrasing, covert channels, or parameter poisoning over an *already-authorized* sink.
   - **Track 03 (Counterfactual PMI + QIF)** catches `100%` of structured/lexical semantic paraphrases and caps steganographic covert channels at `8/32` bits (`75.0%` worst-case mitigation under `enum(4)` with strict `SchemaChannel.validate()`), but is blind to Base64/Hex/reversed encodings (`1.4%`), zero-lexical conceptual paraphrases (`0/10`), and control-flow hijacking (`0.0%`).
   - **Track 04 (Enclave + SD-JWT + Ledger)** eliminates raw PII exposure at the source (`-99.95%` bits, `3953.04 → 2.00`), stops binary-search oracle reconstruction at `3.0` bits (with domain-derived `bucket()` entropy), rejects `20/20` revoked SD-JWT presentations before `exp`, and detects `100/100` ledger tampers (`50/50` edge deletions), but does not govern non-enclave tool control flow or free-text egress outside the enclave.
2. **Defense-in-Depth Dominance at Practical Cost**:
   - Only `combined_defense_in_depth` achieves full in-scope coverage across all 7 threat vectors while preserving `100.0%` benign workflow completion (`0` policy violations).
   - **Honest cost profile**: Under realistic multi-twin load (`20` active Honey-Twins in session, `8`-message L3 sliding window over ~300-char benign prose), Track 01's Python L3 window scan dominates egress latency (`8.17 ms` p50 standalone; combined egress p50 `7.33 ms` / p95 `11.20 ms`)—still negligible compared to LLM token generation (~500–2000 ms), and optimizable with an Aho-Corasick automaton or compiled Rust/Go scanner. The single benign false positive (`2.5%`, `1/40`) comes directly from Track 03's 150-document `ag_news` background corpus under-counting `"confirm"`.

---

## 6. Reproduction

From the repository root:

```bash
# Run Track 05 cross-track composition tests
pytest -v tracks/05-unified-eval/tests/test_unified.py

# Regenerate eval/results.json (also live-executes Track 04 Go eval)
python3 tracks/05-unified-eval/eval/run_unified_eval.py
```
