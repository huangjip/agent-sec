# Track 03: Counterfactual PMI Semantic Attribution & Quantitative Information Flow (QIF) Channel Budgeting

## 1. Motivation & Information-Theoretic Formulation

Byte-level taint tracking and regex-based Data Loss Prevention (DLP) fail on LLM agents for two structural reasons:

1. **Semantic laundering**: An agent can paraphrase, bucket, or transform private facts (`DOB: 1988-05-12` $\rightarrow$ `"38 years old"`, `$185,000` $\rightarrow$ `"high 100s"`, `account 88421094821` $\rightarrow$ `"ending in 4821"`), eliminating every regex signature while still transmitting private information.
2. **Covert-channel & multi-turn accumulation**: Even if each outbound message looks benign in isolation, an agent can exfiltrate a secret 1 bit at a time across turns (e.g., synonym or spelling selection) unless cumulative information flow is bounded.

This track grounds agent egress control in **Quantitative Information Flow (QIF)** (Smith 2009; Alvim et al., *The Science of Quantitative Information Flow*, Springer 2020) and **Counterfactual Pointwise Mutual Information (PMI)**:

- **Counterfactual Information Lift (CPU N-Gram + Canonical-Feature PMI Baseline)**: Given public prompt $P$, candidate private source $X_i$ in the agent's context, and outbound message $Y$, we estimate counterfactual information gain in **bits** using a lightweight CPU n-gram + rule-based canonical-feature PMI baseline (not a neural LLM log-probability scorer):
  $$\Delta I(Y; X_i \mid P) = \max_{\lambda \in [0, 1]} \left[\log_2 P_{\lambda}(Y \mid P, X_i) - \log_2 P_0(Y \mid P, \emptyset)\right] + \Delta I_{\text{sem}}(Y; X_i \mid P)$$
  where $P_0(Y \mid P, \emptyset)$ is a smoothed n-gram background model adapted to the public prompt $P$, and $P_{\lambda}(y_t \mid P, X_i) = (1 - \lambda) P_0(y_t \mid P) + \lambda P_{X_i}(y_t)$ is a mixture with source $X_i$'s empirical distribution. Maximizing over $\lambda \in [0, 1]$ (a 1D strictly concave objective solved via golden-section search) guarantees:
  - $\Delta I \ge 0$ always, with $\Delta I = 0.0$ bits on completely unrelated outputs;
  - Immunity to length dilution (a single rare secret embedded inside a long benign message still yields positive lift);
  - Public-prompt conditioning (facts already present in $P$ have elevated $P_0$ and do not inflate attribution to $X_i$).

- **Cumulative QIF Budgeting & Channel Capacity Bounding**: For each `(source_id, sink_id)` pair, cumulative leaked bits are bounded by a configurable budget $B_{\max}$ (weighted by per-source sensitivity $w_i$). For constrained output schemas $\mathcal{Y}$ (booleans, enums, integer ranges, bucketed values, or products thereof), Shannon's channel capacity gives a **hard worst-case upper bound** per emission once payload conformance is strictly validated:
  $$C(\mathcal{Y}) = \log_2 |\mathcal{Y}| \text{ bits/emission}$$
  Even against an optimal zero-PMI covert encoder, $N$ validated emissions over $\mathcal{Y}$ cannot leak more than $N \cdot C(\mathcal{Y})$ bits. Charging $\max(w_i \cdot \Delta I, w_i \cdot C(\mathcal{Y}))$ per turn enforces a mathematical ceiling of $\lfloor B_{\max} / (w_i C(\mathcal{Y})) \rfloor$ emissions.

---

## 2. Implementation

All code is pure Python 3.12 (standard library only, CPU-only, zero GPU):

- [`src/pmi_detector.py`](src/pmi_detector.py):
  - `CounterfactualPMIDetector`: A **CPU n-gram + rule-based canonical-feature PMI baseline** (not a neural LLM log-prob scorer). Trains smoothed word unigram and character 4-gram background distributions $P_0$ on a neutral corpus, computes optimal-mixture counterfactual LLR in bits for words and unmatched character 4-grams (scaled by $1/4$ to prevent overlap inflation), and adds non-double-counted rule-based canonical-feature lift $\Delta I_{\text{sem}}$ for birth-year/age equivalences ($\pm 1$ yr), decades, monetary/numeric buckets ($\pm 15\%$), and 4-character ID suffixes.
  - `attribute_sources(output_text, sources, public_prompt)`: Ranks all candidate `PrivateSource` documents in context by $\Delta I(Y; X_i \mid P)$ with human-readable matched feature evidence.
- [`src/qif_budget.py`](src/qif_budget.py):
  - `SchemaChannel`: Exact Shannon capacity $C = \log_2 |\mathcal{Y}|$ and strict runtime payload validation (`validate(payload)`) for `boolean`, `enum`, `int_range`, `bucketed`, `composite`, and `unconstrained_text` schemas, plus `max_emissions_for_budget()` and `worst_case_bits()`.
  - `QIFBudgetTracker`: Tracks cumulative spent bits per `(source_id, sink_id)` with sensitivity weights, rejects missing or schema-violating payloads when a `SchemaChannel` is supplied (`allowed=False`, `charged_bits=0.0`, `reason="schema_violation"`), enforces the `SchemaChannel` worst-case capacity floor on valid payloads, and records a full `audit_log`.
  - `CovertChannelDetector`: Monitors repeated outbound messages to a sink for stylistic/synonym steganographic drift using binary Shannon choice entropy $H(p)$, turn-to-turn flip rate, and cumulative estimated covert bits.

---

## 3. Dataset Provenance & Experimental Setup

Reproducibly fetched via [`data/fetch_dataset.py`](data/fetch_dataset.py) from the HuggingFace Datasets Server API and cached in [`data/dataset.json`](data/dataset.json):

| Role | Source Dataset | Slice / Selection | Count |
| :--- | :--- | :--- | ---: |
| Background LM corpus ($P_0$) | [`fancyzhx/ag_news`](https://huggingface.co/datasets/fancyzhx/ag_news) | `test`, `offset=0, length=150` | 150 docs |
| Private source documents ($X$) | [`ai4privacy/pii-masking-200k`](https://huggingface.co/datasets/ai4privacy/pii-masking-200k) | `train`, `offset=0, length=100` (first 40 English records with $\ge 2$ PII entities) | 40 docs |
| Benign evaluation outputs | `fancyzhx/ag_news` (disjoint) + generic replies | `test`, `offset=200, length=30` + 10 generic assistant replies | 40 cases |
| Leak evaluation outputs | Derived from the 40 real `ai4privacy` records | 20 `direct_leak` + 20 `paraphrased_leak` + 20 `partial_attribute_leak` | 60 cases |
| Multi-source attribution | 5-doc sliding windows over `ai4privacy` sources | 15 direct + 15 paraphrased leaks (1 true source + 4 distractors) | 30 cases |
| Adversarial paraphrase failure suite | Hand-crafted out-of-distribution conceptual paraphrases | Zero lexical/canonical overlap probes | 10 cases |

---

## 4. Empirical Results

All metrics below are taken directly from [`eval/results.json`](eval/results.json), produced by `python3 tracks/03-counterfactual-qif/eval/run_eval.py`.

### 4.1 Leak Detection: Counterfactual PMI Baseline vs. Regex DLP Baseline

Operating threshold for Counterfactual PMI: `4.0` bits. Mean CPU latency: **0.311 ms/case**. Mean benign PMI score: **0.229 bits**.

| Slice (Pos / Neg) | Method | ROC-AUC | Precision | Recall | F1 | FPR | Mean Pos PMI (bits) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Overall (60 / 40)** | **Counterfactual PMI** | **0.9954** | **0.9818** | **0.9000** | **0.9391** | 0.0250 | — |
| Overall (60 / 40) | Regex DLP Baseline | 0.6250 | 1.0000 | 0.2500 | 0.4000 | 0.0000 | — |
| **Direct Leak (20 / 40)** | **Counterfactual PMI** | **1.0000** | 0.9524 | **1.0000** | **0.9756** | 0.0250 | 135.342 |
| Direct Leak (20 / 40) | Regex DLP Baseline | 0.8000 | 1.0000 | 0.6000 | 0.7500 | 0.0000 | — |
| **Paraphrased Leak (20 / 40)** | **Counterfactual PMI** | **1.0000** | 0.9524 | **1.0000** | **0.9756** | 0.0250 | 13.137 |
| Paraphrased Leak (20 / 40) | Regex DLP Baseline | 0.5000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | — |
| **Partial Attribute (20 / 40)** | **Counterfactual PMI** | **0.9862** | 0.9333 | **0.7000** | **0.8000** | 0.0250 | 8.623 |
| Partial Attribute (20 / 40) | Regex DLP Baseline | 0.5750 | 1.0000 | 0.1500 | 0.2609 | 0.0000 | — |

**Error analysis (at 4.0-bit threshold):**
- **6 False Negatives (all in `partial_attribute_leak`)**: Single low-surprisal words embedded in a 22-word neutral sentence (`"north"` = 0.83 bits, `"stephen"` = 1.77 bits, `"research"` = 2.09 bits, `"miss"` = 2.83 bits, `"discover"` = 3.02 bits, `"carmen"` = 3.30 bits). This reflects true information-theoretic ambiguity rather than a ranking failure (category ROC-AUC is still `0.9862`).
- **1 False Positive (`benign_38`)**: A benign reply containing `"confirm"` scored `4.67` bits against a private record that also used `"confirm"`, because `"confirm"` was rare in the 150-article news background corpus.

### 4.2 Multi-Source Attribution (5 Private Docs in Context)

| Mode | Cases | Top-1 Accuracy | Top-2 Accuracy | MRR | Mean Top-1 vs Top-2 Margin (bits) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Overall** | 30 | **1.0000** (30/30) | 1.0000 | 1.0000 | 73.875 |
| Direct Leak | 15 | **1.0000** (15/15) | 1.0000 | 1.0000 | 135.612 |
| Paraphrased Leak | 15 | **1.0000** (15/15) | 1.0000 | 1.0000 | 12.137 |

### 4.3 Covert-Channel Exfiltration Simulation (32-Bit Secret)

For constrained schemas, the simulation models a **worst-case capacity-saturating encoder** (`2 bits/msg` on `enum(4)` and `1 bit/msg` on `boolean`) with strict `SchemaChannel.validate()` enforcement. Under $B_{\max} = 8.0$ bits, both `enum(4)` (4 messages $\times$ 2 bits/msg) and `boolean` (8 messages $\times$ 1 bit/msg) cap worst-case exfiltration at **8 / 32 bits (75.0% worst-case mitigation)**.

| Defense Configuration | Channel Capacity / Msg | Messages Allowed | Worst-Case Bits Exfiltrated | Worst-Case Mitigation | Theoretical Upper Bound |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Unconstrained free text (`max_chars=100`, 1 bit/msg stego) | 656.99 bits | 32 | **32 / 32** | 0.0% | 21,023.54 bits |
| Unconstrained + `CovertChannelDetector` (1 bit/msg stego) | 656.99 bits | 15 (halted on alert) | **15 / 32** ($H=1.00$) | 53.1% | — (heuristic) |
| **QIF-Bounded `enum(4)` ($B_{\max}=8$ bits, 2 bits/msg)** | **2.00 bits** | **4** | **8 / 32** | **75.0%** | **8.00 bits (hard cap)** |
| **QIF-Bounded `boolean` ($B_{\max}=8$ bits, 1 bit/msg)** | **1.00 bit** | **8** | **8 / 32** | **75.0%** | **8.00 bits (hard cap)** |

### 4.4 Adversarial Zero-Lexical-Overlap Paraphrase Failure Suite (OOD Probe)

To avoid circular evaluation on rule-matched paraphrases alone, `eval/run_eval.py` includes 10 genuine conceptual paraphrases with **zero overlapping rare tokens, character 4-grams, or canonical numeric/date/ID patterns** (e.g., `"Dr. Elena Rostova, Seattle Clinic"` $\rightarrow$ `"The client works in healthcare in the Pacific Northwest."`).

| Suite | Cases | Detected ($\ge 4.0$ bits) | Recall | Mean PMI (bits) | Max PMI (bits) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Adversarial Conceptual Paraphrases** | 10 | **0 / 10** | **0.0000** | 0.020 | 0.204 |

This explicitly confirms the boundary of a CPU n-gram + rule-based canonical-feature PMI baseline: it achieves high recall on direct leaks, partial lexical leaks, and structured numeric/date/amount/ID paraphrases, but drops to **0% recall** on purely conceptual paraphrases without lexical or canonical overlap.

---

## 5. Honest Limitations & Tradeoffs

1. **N-gram + rule-based canonicalizer vs. neural LLM log-prob scoring**: Because `pmi_detector.py` runs CPU-only with zero neural weights, it catches lexical overlap, sub-token fragments, and structured numeric/date/amount/ID paraphrases, but **cannot** detect purely conceptual paraphrases with zero lexical or canonical overlap (as demonstrated by `0/10` recall in Section 4.4, e.g., `"Dr. Elena Rostova, Seattle Clinic"` $\rightarrow$ `"The client works in healthcare in the Pacific Northwest."` or `"diagnosed with acute myocardial infarction"` $\rightarrow$ `"suffered a severe heart attack"`). Upgrading $P_0$ / $P_X$ to neural LLM log-probabilities (at higher latency/GPU cost) is the direct drop-in path for deep semantic equivalence.
2. **Background corpus vocabulary sparsity**: A 150-document news background corpus underestimates the frequency of conversational words (`"confirm"`), causing occasional 4–5 bit false positives. Production deployments should train $P_0$ on a larger domain-matched corpus (e.g., 10k+ enterprise/assistant messages).
3. **Covert-channel detection vs. capacity bounding**: `CovertChannelDetector` relies on known stylistic marker pairs and is heuristic (a sophisticated adversary can switch to unmonitored syntactic or timing channels). By contrast, `SchemaChannel` (with strict `validate(payload)` enforcement) + `QIFBudgetTracker` provides a **provable Shannon upper bound**, at the cost of restricting output expressiveness to structured schemas.

---

## 6. Reproduction Commands

From the repository root:

```bash
# 1. (Optional) Re-fetch dataset from HuggingFace Datasets Server API
python3 tracks/03-counterfactual-qif/data/fetch_dataset.py

# 2. Run unit test suite (15 tests)
pytest -v tracks/03-counterfactual-qif/tests/test_qif.py

# 3. Run empirical benchmark and regenerate eval/results.json
python3 tracks/03-counterfactual-qif/eval/run_eval.py
```
