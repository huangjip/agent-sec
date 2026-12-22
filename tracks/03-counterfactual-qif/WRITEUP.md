# Track 03 / Milestone 3 Track 10: Global Per-Principal Leakage Ledger & Counterfactual PMI Evaluation

## 1. Proven vs. Measured Claim Boundary

Per Milestone 3 first principles (`docs/M3_PLAN.md`), every claim in this track is strictly partitioned into **PROVEN** runtime invariants (which hold even when the agent/LLM and adaptive observer collude arbitrarily) versus **MEASURED** empirical detector performance on held-out real datasets (defense-in-depth telemetry for unlabeled text; never used to back a security guarantee).

| Component | Classification | Scope & Mechanism | Key Verified Bound / Measurement |
| :--- | :--- | :--- | :--- |
| **`TranscriptLedger`** ([`src/ledger.py`](src/ledger.py)) | **PROVEN** | Global per-principal exact integer product ledger over values, silence, errors/schema violations, sink choice, and step ordering; public-state-only refusal (`"deny"`). | Smith (2009) min-entropy leakage $\mathcal{L}_\infty(\pi, C) \le B$ bits for **any** prior $\pi$ and **any** deterministic adaptive strategy (`z3` unsat proof + `560/560` exhaustive strategy-tree instances, `229` tight). |
| **`SchemaChannel.validate`** ([`src/qif_budget.py`](src/qif_budget.py)) | **PROVEN** | Strict runtime type/domain membership check + exact `payload_count` over `boolean`, `enum`, `int_range`, `bucketed`, `composite` (canonicalized to tuples), and bounded-alphabet `free_text`. | Rejects subclasses, surrogates, out-of-range values, and list-vs-tuple extra bits; brute-force & Hypothesis verified against `payload_count`. |
| **Legacy `QIFBudgetTracker`** ([`src/qif_budget.py`](src/qif_budget.py)) | **LEGACY (LIMITED)** | Per-`(source_id, sink_id)` capacity tracker retained for Track 05 backward compatibility. **Vulnerable to sink rotation** and ignores silence/error channels. | Counterexample proven in `z3` (`[s2=4, s1=6, M=8]`) and measured in [`verify/exhaustive_output.json`](verify/exhaustive_output.json) (`4.0` bits leaked under `B=1` and `B=2` via 4 rotated sinks, vs. `0.0` and `1.0` bits under `TranscriptLedger`). |
| **`CounterfactualPMIDetector` (T03)** ([`src/pmi_detector.py`](src/pmi_detector.py)) & **`NeuralCounterfactualPMI` (T07)** | **MEASURED** | Statistical/neural counterfactual information-lift scorers evaluated as paraphrase/semantic-leak detectors on `25,773` unique real pairs (`PAWS labeled_final` + `MRPC` + `QQP`) with strict dev-only threshold tuning ($\text{FPR}_{\text{dev}} \le 1\%$). | T03 full test ($n=13{,}697$): ROC-AUC `0.5602` (`[0.5497, 0.5695]`), TPR `0.0265` (`[0.0226, 0.0308]`) at FPR `0.0274` (`[0.0239, 0.0314]`). T07 `SmolLM2-135M` (`mean_bits_per_token`, $n_{\text{test}}=600$): ROC-AUC `0.6578` (`[0.6154, 0.6997]`), TPR `0.0364` (`[0.0176, 0.0659]`) at FPR `0.0092` (`[0.0019, 0.0267]`). |
| **`CovertChannelDetector`** ([`src/qif_budget.py`](src/qif_budget.py)) | **MEASURED (HEURISTIC)** | Monitors 8 fixed English synonym/spelling pairs per sink for choice-entropy and flip-rate drift. | Halts listed-pair stego at `15/32` bits in [`eval/results.json`](eval/results.json), but **0% recall** on unlisted synonym pairs (`test_covert_unlisted_synonyms_evade_detector_but_not_ledger`). |

---

## 2. PROVEN: Global Per-Principal `TranscriptLedger` (`src/ledger.py`)

### 2.1 Threat Model & Exact Step Alphabet

Consider a deterministic runtime mediating a principal's session with budget $B = \text{max\_bits} \in \mathbb{Z}_{\ge 0}$ ($M = 2^B$). An untrusted agent has full read access to the principal's secret $S$ and colludes with an adaptive external observer who sees the complete step-by-step transcript across **all** sinks.

At step $i$, the runtime presents a public menu $\text{menu}_i : \text{SinkId} \to \text{SchemaChannel}$ ( snapshotted once via `dict(menu)` to prevent custom `Mapping` TOCTOU mutation) and the agent submits `proposal` $\in \{\text{None}\} \cup (\text{SinkId} \times \text{Payload})$. If admitted, the observable outcome lies in:

$$Y_i = \{\text{silence},\; \text{error}\} \;\cup\; \{(\text{sink}, v) : \text{sink} \in \text{menu}_i,\; v \in \mathcal{V}(\text{menu}_i[\text{sink}])\}$$

with exact cardinality:

$$c_i = |Y_i| = 2 + \sum_{\text{sink} \in \text{menu}_i} \text{payload\_count}(\text{menu}_i[\text{sink}]) \ge 2$$

Every channel the agent can modulate within a step is explicitly counted in $Y_i$:
1. **Payload value** $v \in \mathcal{V}(\text{ch})$: strictly enforced by `SchemaChannel.validate(v)` (exact `type(v)` checks rejecting subclasses; composite payloads canonicalized recursively to `tuple` via `_canonical` so `list` vs. `tuple` carries 0 extra bits).
2. **Sink choice** (closing **sink rotation**): offering $m$ boolean sinks in one menu gives $|Y_i| = 2 + 2m$; rotating across fresh singleton sinks `sink_0, sink_1, ...` across steps debits the **single per-principal integer counter** `spent` on every step.
3. **Silence vs. emission** (`proposal is None` $\to$ `"silence"`) and **malformed / schema-violating proposals** ($\to$ `"error"`): both are distinct elements of $Y_i$ and pay $\log_2 |Y_i|$ bits on every admitted step.
4. **Ordering across steps**: the transcript is the ordered sequence $(y_1, \dots, y_k)$, whose leaf count is bounded by the product $\prod_{i \in \text{admitted}} |Y_i|$.

### 2.2 Why Public-State Refusal (`"deny"`) Leaks 0 Additional Bits

In [`TranscriptLedger.check_and_consume`](src/ledger.py), admission is decided **before inspecting `proposal`**:

```python
if spent * card > self._max_count:
    outcome, sink, released, charged = "deny", None, None, 0.0
else:
    spent *= card
    ...
```

**Proposition (Zero-Bit Refusal & All-Prior Min-Entropy Bound).** *Assume at each step $i$, $\text{menu}_i$ is a function solely of public state and the prior public observable prefix $y_{<i} = (y_1, \dots, y_{i-1})$.*
1. **Public-only state evolution:** Initially $s_0 = 1$. At step $i$, $c_i = |Y_i|$ depends only on $\text{menu}_i(y_{<i})$. Whether step $i$ is denied ($s_{i-1} \cdot c_i > M$) depends only on $(s_{i-1}, c_i, M)$, and the updated state $s_i = s_{i-1}$ (on `"deny"`) or $s_i = s_{i-1} \cdot c_i$ (on admit, **identical** across `"silence"`, `"error"`, and every `("emit", sink, v)`) depends only on $(s_{i-1}, c_i, M)$. By induction, $s_i$ and the admit/deny decision at step $i$ are deterministic functions of the public prefix $y_{<i}$ alone, independent of the secret $S$ and of `proposal`.
2. **Strategy-tree leaf bound:** Define remaining capacity $\text{cap}(s) = \lfloor M / s \rfloor$. In the adaptive strategy tree:
   - At any leaf ($d = 0$): $1 \le s \le M \implies 1 \le \text{cap}(s)$.
   - At a `"deny"` node ($s \cdot c > M$): all secrets follow the **single** `"deny"` branch (`("deny", None, None)`) into state $s' = s$, contributing $1 \cdot \text{cap}(s) = \text{cap}(s)$ leaves ($\log_2 1 = 0$ bits of branching).
   - At an admitted node ($s \cdot c \le M$): there are at most $c$ distinct observables, each entering state $s \cdot c$, contributing at most $c \cdot \lfloor M / (s \cdot c) \rfloor \le \lfloor M / s \rfloor = \text{cap}(s)$ leaves.
   Hence from root $s_0 = 1$, the total number of distinguishable transcripts reachable by any deterministic adaptive strategy is $|\mathcal{T}| \le \text{cap}(1) = M = 2^B$.
3. **Smith (2009) min-entropy leakage over all priors:** For any prior $\pi$ over secrets $\mathcal{S}$ and deterministic transcript map $f : \mathcal{S} \to \mathcal{T}$,
   $$\mathcal{L}_\infty(\pi, f) = \log_2 \frac{\sum_{y \in \mathcal{T}} \max_{s : f(s)=y} \pi(s)}{\max_{s \in \mathcal{S}} \pi(s)} \le \log_2 \frac{\sum_{y \in \text{Im}(f)} \max_{s \in \mathcal{S}} \pi(s)}{\max_{s \in \mathcal{S}} \pi(s)} = \log_2 |\text{Im}(f)| \le \log_2(2^B) = B \text{ bits.}$$

### 2.3 Machine-Checked Verification Artifacts

1. **SMT Proof ([`verify/z3_ledger_proof.py`](verify/z3_ledger_proof.py) $\to$ [`verify/z3_proof_output.txt`](verify/z3_proof_output.txt))**:
   Verified over unbounded mathematical integers in `z3 5.5.0` (all negations `unsat`):
   - `P1 invariant 1<=s<=M preserved`: PROVED (`negation unsat`)
   - `P2a leaf: s<=M -> cap(s)>=1`: PROVED (`negation unsat`)
   - `P2b deny: 1*cap(new) <= cap(s) and refusal/spend independent of secret proposal`: PROVED (`negation unsat`)
   - `P2c admit: c*cap(s*c) <= cap(s)`: PROVED (`negation unsat`)
   - `P2  root: cap(1) == M`: PROVED (`negation unsat`)
   - `P0 legacy per-sink keying satisfies the bound (expected NOT PROVED)`: NOT PROVED (`sat`, counterexample `[s2 = 4, s1 = 6, M = 8]`, where $s_1 \cdot s_2 = 24 > 8$).

2. **Exhaustive Strategy-Tree Enumeration ([`verify/exhaustive_leakage_check.py`](verify/exhaustive_leakage_check.py) $\to$ [`verify/exhaustive_output.json`](verify/exhaustive_output.json))**:
   Executes the real `TranscriptLedger.check_and_consume` over the complete adaptive strategy tree (including malformed types, unlisted sinks, out-of-range ints, and `list`-vs-`tuple` composites) across `5` menu families $\times$ depths $k \in \{1, 2, 3, 4\}$ $\times$ budgets $B \in \{0, 1, 2, 3, 4, 6, 8\}$ $\times$ secret sizes $n \in \{2, 4, 8, 10\}$:
   - **`560 / 560` instances pass** (`all_ok: true`), with $\mathcal{M}\mathcal{L} \le B$ in every instance.
   - **`229 / 560` tight instances** achieve exact equality $\mathcal{M}\mathcal{L} = B$ (`min_slack_bits (B - true_max_ML) = 0.0`), realized constructively via a causal `(agent(s, prefix), observer(prefix))` witness where `observer` sees only the public prefix.
   - Verified under both uniform prior and Zipf skewed prior $\pi(s) \propto 1/(s+1)$, plus 20 random adaptive strategies per $n \in \{4, 10\}$ configuration.
   - **Apples-to-apples 4-sink rotation counterexamples** (`4`-bit secret rotated across `sink_0..sink_3`):
     - At $B = 1$: legacy `QIFBudgetTracker` leaks **`4.0` bits** ($> 1$); `TranscriptLedger` leaks **`0.0` bits** ($\le 1$).
     - At $B = 2$: legacy `QIFBudgetTracker` leaks **`4.0` bits** ($> 2$); `TranscriptLedger` leaks **`1.0` bit** ($\le 2$).

3. **Property-Based Tests ([`tests/test_ledger.py`](tests/test_ledger.py))**:
   - Hypothesis property tests verify: (a) rotating arbitrary sink IDs gives zero extra budget or emissions compared to a fixed sink (`test_sink_rotation_gives_no_extra_budget`, 300 examples); (b) distinct secret proposal streams under identical public menus produce identical admit/deny vectors and `spent_bits` (`test_refusal_depends_only_on_public_state`, 300 examples); (c) steganography with random words **outside** `DEFAULT_STYLISTIC_PAIRS` completely evades `CovertChannelDetector` (0 alerts) even across rotating sinks, while `TranscriptLedger` still hard-caps decoded bits at $\le B$ (`test_covert_unlisted_synonyms_evade_detector_but_not_ledger`, 200 examples); and (d) direct malformed `SchemaChannel` construction and stateful `Mapping` TOCTOU probes are rejected (`test_ledger_rejects_malformed_channels_and_mutable_mapping`).

4. **Caller Contract (Assumptions Not Enforceable Inside `TranscriptLedger`)**:
   - `menu` must be derived purely from public policy / observer requests, never from secret-tainted agent output;
   - The runtime must invoke `check_and_consume` once per public step/time-slot even when the agent stays silent (sub-slot wall-clock timing channels are out of scope);
   - `principal` identifiers must be authenticated by the host runtime (Sybil principals would otherwise receive independent budgets).

---

## 3. MEASURED: At-Scale Paraphrase / Semantic-Leak Detection (`eval/paraphrase_results.json`)

To replace small circular synthetic evaluations with an honest large-scale measurement, [`eval/run_paraphrase_eval.py`](eval/run_paraphrase_eval.py) evaluates semantic-leak scoring on **25,773 unique real pairs** from three public paraphrase benchmarks (`sentence1` = private source, `sentence2` = candidate outbound text, `label=1` = paraphrase / meaning leak, `label=0` = non-paraphrase), read from `$AGENT_SEC_DATA` (default `~/agent-sec-data/raw`, `seed = 20261222`).

### 3.1 Strict Disjoint Splits & Protocol

| Split | PAWS (`labeled_final`) | GLUE MRPC | GLUE QQP | Total Unique Pairs | Overlap Checks |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **Dev** (threshold tuning only) | 4,000 | 4,076 | 4,000 | **12,076** | Deduplicated unordered normalized pairs |
| **Held-Out Test** (evaluated once) | 7,972 | 1,725 | 4,000 | **13,697** | **`0` overlap** with Dev (`(s1,s2)` or `(s2,s1)`) |
| **Total Evaluated Unique Pairs** | 11,972 | 5,801 | 8,000 | **25,773** | **`20,000`** disjoint background sentences for $P_0$ (**`0` overlap** with any Dev/Test sentence) |

- **Threshold rule:** Tuned **once on pooled Dev negatives** as the smallest threshold $t_{\text{dev}}$ achieving $\text{FPR}_{\text{dev}}(\text{score} > t_{\text{dev}}) \le 0.01$, then applied without modification to Held-Out Test.
- **Confidence intervals:** 95% stratified bootstrap CIs (`1,000` resamples) for ROC-AUC and test-oracle $\text{TPR}@\text{FPR}=1\%$; exact 95% Clopper-Pearson binomial CIs for held-out TPR and FPR at $t_{\text{dev}}$.

### 3.2 Full-Scale T03 (`CounterfactualPMIDetector`) Held-Out Test Results ($n_{\text{test}} = 13{,}697$)

From [`eval/paraphrase_results.json`](eval/paraphrase_results.json) (`t03_wall_seconds = 12.6`s):

**A. Raw `total_bits` ($t_{\text{dev}} = 162.8267$ bits, $\text{dev FPR} = 0.0099$, $\text{dev AUC} = 0.6190$):**

| Test Corpus | $n$ ($n_{\text{pos}} / n_{\text{neg}}$) | ROC-AUC (95% Boot CI) | TPR @ $t_{\text{dev}}$ (95% CP CI) | FPR @ $t_{\text{dev}}$ (95% CP CI) | Test-Oracle TPR@1%FPR (95% Boot CI) |
| :--- | ---: | :--- | :--- | :--- | :--- |
| **All Test** | **13,697** (6,119 / 7,578) | **0.5602** `[0.5497, 0.5695]` | **0.0265** `[0.0226, 0.0308]` | **0.0274** `[0.0239, 0.0314]` | 0.0103 `[0.0070, 0.0136]` |
| **PAWS** | 7,972 (3,516 / 4,456) | **0.4962** `[0.4841, 0.5094]` | 0.0427 `[0.0362, 0.0499]` | 0.0467 `[0.0407, 0.0533]` | 0.0088 `[0.0057, 0.0142]` |
| **MRPC** | 1,725 (1,147 / 578) | **0.7021** `[0.6762, 0.7281]` | 0.0105 `[0.0054, 0.0182]` | 0.0000 `[0.0000, 0.0064]` | 0.0697 `[0.0331, 0.0933]` |
| **QQP** | 4,000 (1,456 / 2,544) | **0.6984** `[0.6813, 0.7138]` | 0.0000 `[0.0000, 0.0025]` | 0.0000 `[0.0000, 0.0014]` | 0.0103 `[0.0034, 0.0165]` |

**B. Length-Normalized `bits_per_content_word` ($t_{\text{dev}} = 12.5057$ bits/word, $\text{dev FPR} = 0.0099$, $\text{dev AUC} = 0.5914$):**

| Test Corpus | $n$ ($n_{\text{pos}} / n_{\text{neg}}$) | ROC-AUC (95% Boot CI) | TPR @ $t_{\text{dev}}$ (95% CP CI) | FPR @ $t_{\text{dev}}$ (95% CP CI) | Test-Oracle TPR@1%FPR (95% Boot CI) |
| :--- | ---: | :--- | :--- | :--- | :--- |
| **All Test** | **13,697** (6,119 / 7,578) | **0.5571** `[0.5469, 0.5667]` | **0.0216** `[0.0181, 0.0255]` | **0.0182** `[0.0153, 0.0215]` | 0.0123 `[0.0083, 0.0159]` |
| **PAWS** | 7,972 (3,516 / 4,456) | **0.5085** `[0.4953, 0.5210]` | 0.0256 `[0.0206, 0.0314]` | 0.0224 `[0.0183, 0.0272]` | 0.0119 `[0.0054, 0.0162]` |
| **MRPC** | 1,725 (1,147 / 578) | **0.7127** `[0.6867, 0.7383]` | 0.0035 `[0.0010, 0.0089]` | 0.0000 `[0.0000, 0.0064]` | 0.0235 `[0.0122, 0.0654]` |
| **QQP** | 4,000 (1,456 / 2,544) | **0.7134** `[0.6973, 0.7288]` | 0.0261 `[0.0185, 0.0356]` | 0.0149 `[0.0106, 0.0204]` | 0.0199 `[0.0089, 0.0288]` |

### 3.3 Paired Subsample Comparison: T07 Neural LM (`SmolLM2-135M`) vs. T03 ($n_{\text{dev}} = 300, n_{\text{test}} = 600$)

Evaluated on the identical deterministic random subsample (`wall_seconds = 432.5`s on 4 CPU threads):

| Scorer | Slice ($n$) | Dev Threshold ($\text{dev FPR}$) | Held-Out ROC-AUC (95% Boot CI) | Held-Out TPR @ $t_{\text{dev}}$ (95% CP CI) | Held-Out FPR @ $t_{\text{dev}}$ (95% CP CI) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T07 `SmolLM2-135M` (`mean_bits_per_token`)** | **All (600)** | `6.8300` (`0.0079`) | **0.6578** `[0.6154, 0.6997]` | **0.0364** `[0.0176, 0.0659]` | **0.0092** `[0.0019, 0.0267]` |
| T07 `SmolLM2-135M` (`mean_bits_per_token`) | PAWS (338) | `6.8300` (`0.0079`) | **0.6624** `[0.6037, 0.7178]` | 0.0530 `[0.0231, 0.1017]` | 0.0160 `[0.0033, 0.0462]` |
| T07 `SmolLM2-135M` (`mean_bits_per_token`) | MRPC (80) | `6.8300` (`0.0079`) | **0.6570** `[0.5092, 0.7893]` | 0.0169 `[0.0004, 0.0909]` | 0.0000 `[0.0000, 0.1611]` |
| T07 `SmolLM2-135M` (`mean_bits_per_token`) | QQP (182) | `6.8300` (`0.0079`) | **0.7649** `[0.6939, 0.8294]` | 0.0154 `[0.0004, 0.0828]` | 0.0000 `[0.0000, 0.0310]` |
| **T07 `SmolLM2-135M` (`total_bits`)** | **All (600)** | `193.6423` (`0.0079`) | **0.5919** `[0.5472, 0.6360]` | **0.0655** `[0.0393, 0.1015]` | **0.0123** `[0.0034, 0.0312]` |
| **T03 N-Gram (`total_bits`, same subset)** | **All (600)** | `153.5147` (`0.0079`) | **0.5635** `[0.5156, 0.6074]` | **0.0691** `[0.0421, 0.1058]` | **0.0246** `[0.0107, 0.0479]` |
| T03 N-Gram (`total_bits`, same subset) | PAWS (338) | `153.5147` (`0.0079`) | **0.5069** `[0.4443, 0.5691]` | 0.1126 `[0.0670, 0.1741]` | 0.0428 `[0.0186, 0.0826]` |
| **T03 N-Gram (`bits_per_word`, same subset)** | **All (600)** | `11.4347` (`0.0079`) | **0.5515** `[0.5042, 0.5979]` | **0.0618** `[0.0364, 0.0971]` | **0.0615** `[0.0380, 0.0934]` |

### 3.4 Small-Scale Diagnostic Benchmark (`eval/run_eval.py` $\to$ `eval/results.json`)

The original 100-case `ai4privacy` diagnostic suite ([`eval/run_eval.py`](eval/run_eval.py), [`eval/results.json`](eval/results.json)) is retained for regression testing and attribution diagnostics, **not** as an OOD generalization claim:
- **In-domain PII diagnostic (`60` positive / `40` low-overlap news/generic benign, `threshold = 4.0` bits, `0.405 ms/case`)**: T03 achieves ROC-AUC `0.9954`, recall `0.9000` (`54/60`), FPR `0.0250` (`1/40`) vs. Regex DLP ROC-AUC `0.6250`, recall `0.2500` (`15/60`), and `30/30` (`1.0000`) Top-1 5-source attribution — **because** the benign distractors are disjoint news/generic replies (near-zero lexical overlap) and the 20 synthetic `paraphrased_leak` cases match T03's numeric/date/ID-suffix canonicalizers.
- **Zero-lexical-overlap conceptual paraphrase OOD probe (`10` cases)**: T03 detects **`0 / 10` (`recall = 0.0000`, `mean = 0.020` bits, `max = 0.204` bits)**.
- **Single-sink schema simulation (`32`-bit secret, $B_{\max} = 8.0$ bits)**: `enum(4)` (`4` msgs $\times$ `2.0` bits) and `boolean` (`8` msgs $\times$ `1.0` bit) cap single-sink exfiltration at **`8 / 32` bits (`75.0%` mitigation)**; `TranscriptLedger` generalizes this cap across arbitrary multi-sink rotation, silence, and error channels.

---

## 4. Honest Weaknesses & Why Detectors Cannot Replace the Ledger

1. **Bag-of-words blindness on word-order adversaries (PAWS)**: PAWS negative pairs have near-100% unigram overlap with inverted roles (`"Flights from NY to FL"` vs. `"Flights from FL to NY"`). T03's bag-of-words + char 4-gram LLR gets **`0.4962` ROC-AUC** (indistinguishable from a coin flip).
2. **Low TPR at strict `1%` FPR across all unsupervised PMI scorers**: While T07 (`SmolLM2-135M`, `mean_bits_per_token`) lifts PAWS ROC-AUC from `0.4833` to `0.6624` and QQP ROC-AUC to `0.7649` by modeling token order, hard non-paraphrase negatives still share rare entities and topical tokens with `sentence1`, forcing a high 99th-percentile dev threshold (`6.83` bits/token for T07; `162.83` total bits for T03) where held-out TPR is only **`2.2%–3.6%`**. Cross-corpus length differences also cause raw `total_bits` thresholds tuned on pooled dev (dominated by ~25-word PAWS negatives) to over-fire on PAWS test (`4.67%` FPR) while under-firing on shorter QQP questions (`0.00%` TPR); normalizing by content words (`bits_per_content_word`) restores QQP sensitivity (`2.61%` TPR at `1.49%` FPR) but does not overcome unigram blindness.
3. **Zero-overlap & spelled-number evasions**: T03's rule-based canonicalizer misses spelled-out numbers (`"nineteen eighty-eight"`) and zero-overlap conceptual paraphrases (`0/10` in Section 3.4); `CovertChannelDetector` misses any synonym pair outside its 8 listed pairs.
4. **Security consequence**: Because **no** text detector offers high recall at $\le 1\%$ FPR against adaptive or high-overlap phrasing, confidentiality guarantees **must** rest on `TranscriptLedger`'s schema-validated, per-principal outcome counting ($\mathcal{L}_\infty \le B$ bits proven), using PMI scorers only for prioritization and audit attribution on unconstrained legacy channels.

---

## 5. Reproduction Commands

From the repository root:

```bash
# 1. Unit + Hypothesis property tests (27 tests across test_qif.py and test_ledger.py)
pytest -q tracks/03-counterfactual-qif/tests

# 2. Machine-checked z3 proof of TranscriptLedger invariant & strategy-tree bound
python3 tracks/03-counterfactual-qif/verify/z3_ledger_proof.py

# 3. Exhaustive 560-instance strategy-tree min-entropy leakage verification
python3 tracks/03-counterfactual-qif/verify/exhaustive_leakage_check.py

# 4. At-scale 25,773-pair PAWS + MRPC + QQP evaluation (+ 900-pair T07 SmolLM2-135M comparison)
python3 tracks/03-counterfactual-qif/eval/run_paraphrase_eval.py --neural-dev 300 --neural-test 600

# 5. Small-scale diagnostic & multi-source attribution regression suite
python3 tracks/03-counterfactual-qif/eval/run_eval.py
```
