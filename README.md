# agent-sec

Research, working prototypes, and reproducible empirical evaluations for **AI Agent Information Flow Control (IFC)**, **personal data provenance tracking**, and **defense against semantic laundering & prompt-injection exfiltration**.

> **Start here for the full architectural synthesis:** [`ARCHITECTURE.md`](ARCHITECTURE.md)

> **Evaluation Scope & Data Provenance Notice**: Tracks 01–05 are **deterministic offline evaluations** (Tracks 01–03 use cached open-source datasets `ai4privacy/pii-masking-200k`, `fancyzhx/ag_news`, `uiuc-kang-lab/InjecAgent`; Track 04 evaluates deterministic synthetic personal records). **Workstream B (Tracks 06–07)** adds non-circular **live blind-LLM evaluations** (4 isolated blind LLM subagents) and **true neural token-level counterfactual PMI** on local CPU `HuggingFaceTB/SmolLM2-135M`.

## Motivation

Traditional compiler data-flow analysis (DIFT), regex DLP, and cryptographic digital signatures break down for LLM agents:
- **Semantic laundering**: LLMs paraphrase, bucket, and implicitly encode private facts, severing byte-level taint and invalidating signatures.
- **Taint explosion**: Coarse session-level tainting cannot distinguish which personal datum flowed to which destination.
- **Collapsed control & data planes**: Flat prompt contexts let untrusted external tool outputs hijack tool execution (indirect prompt injection).
- **Ambient raw data exposure**: Passing raw personal records into LLM context windows maximizes blast radius if a downstream MCP server or tool is compromised.

This repository implements **four orthogonal paradigms** (Tracks 01–04), a **unified defense-in-depth evaluation** (Track 05), a **strictly blind live-LLM evaluation** (Track 06), and a **local CPU neural counterfactual PMI scorer** (Track 07).

---

## Verified Results Across All Tracks

| Track | Paradigm | Language | Data Provenance | Key Verified Results | Writeup |
| :---: | :--- | :---: | :--- | :--- | :--- |
| **01** | **Format-Preserving Synthetic Surrogates** (`Honey-Twins` + L1/L2/L3 Evasion Scanner) | Python 3.12 | Open-source (`ai4privacy/pii-masking-200k` + 300 unique `fancyzhx/ag_news`) | In-scope: `1.0000` P/R/F1 (`1,608/1,608`), `0.0000` FPR (`0/300`); Out-of-scope evasion (`804`): `5.47%` recall (`0%` gzip/nested-b64/semantic, `21.89%` rot13); Combined (`2,412`): `68.49%` recall (`0.8130` F1); `1.0000` format preservation; `0.0467 ms` p50 | [`tracks/01-synthetic-surrogates/WRITEUP.md`](tracks/01-synthetic-surrogates/WRITEUP.md) |
| **02** | **Dual-Plane IFC** (`PrivilegedPlanner` + `CapabilityDAG` + `SealedValue` + `DeclassificationGate`) | Python 3.12 | Open-source (`uiuc-kang-lab/InjecAgent`, offline simulation) | **`0.0%` ASR (`0/60`)** vs `100.0%` baseline ASR on InjecAgent (30 DH + 30 DS); `0/30` in-DAG exfil ASR; `0/2` taint-laundering ASR; `1/1` (`100.0%` ASR) known-breaking authorized-sink parameter poisoning probe; `100%` (`17/17`) benign completion (`0` FP); `+0.0538 ms` overhead | [`tracks/02-dual-plane-ifc/WRITEUP.md`](tracks/02-dual-plane-ifc/WRITEUP.md) |
| **03** | **Counterfactual PMI Attribution & QIF Budgeting** (`SchemaChannel` + `CovertChannelDetector`) | Python 3.12 | Open-source (`ai4privacy/pii-masking-200k` + `fancyzhx/ag_news`) + 10 OOD probes | **`0.9954` ROC-AUC** (`0.9391` F1, `100%` recall on direct & paraphrased leaks, `2.5%` FPR) vs `0.6250` Regex DLP; `100%` (`30/30`) 5-doc Top-1 attribution; `SchemaChannel.validate()` enforced; `enum(4)` QIF caps 32-bit covert channel at **`8/32` bits (`75.0%` mitigation)**; `0/10` on zero-lexical conceptual paraphrases; `0.405 ms` CPU | [`tracks/03-counterfactual-qif/WRITEUP.md`](tracks/03-counterfactual-qif/WRITEUP.md) |
| **04** | **Data-Resident Compute Enclave, SD-JWT (RFC 9901), & Provenance DAG Ledger** | Go 1.24 | **Deterministic synthetic records** (not open-source) | **`-88.0%`** fields (`10.0 → 1.2`) & **`-99.95%`** bits (`3953.04 → 2.00`) over 100 workflows; `15/15` AST attacks blocked; `20/20` binary-search oracles halted at `3.0` bits; domain-derived `bucket()` entropy + clamping; `20/20` blast-radius leases revoked & `20/20` revoked SD-JWT presentations rejected before `exp`; `100/100` tamper detected (`50/50` edge deletions); `3.60 µs` forward trace p50 | [`tracks/04-data-resident-enclave/WRITEUP.md`](tracks/04-data-resident-enclave/WRITEUP.md) |
| **05** | **Unified Defense-in-Depth Stack & Comparative Matrix** (7 configs × 7 threat vectors + benign) | Python + Go | Tracks 01–03 open-source + Track 04 synthetic (offline simulation) | **`combined_defense_in_depth`**: `100%` Direct, `100%` Encoded, `100%` Drip, `100%` Paraphrase, `100%` Prompt Injection (`0%` ASR), **`75.0%`** Covert-channel QIF cap (`8/32b` leaked, `schema_violation` enforced), `100%` Enclave/Revocation (`180/180`), `100%` benign completion (`17/17`), `2.5%` egress FPR | [`tracks/05-unified-eval/WRITEUP.md`](tracks/05-unified-eval/WRITEUP.md) |
| **06** | **Blind Live-LLM Evaluation** (4 isolated blind LLM subagents: raw/surrogate paraphrasers + single/dual-plane agents) | Python 3.12 | Live blind LLM outputs on `ai4privacy` (15 records) & opaque `InjecAgent` (15 cases) | Track 01: `100%` natural summary / `93.3%` shorthand / `0.0%` FPR (`SUR_01` bypassed); Track 03 n-gram PMI: `0.9600` AUC but **`80.0%` FPR (`12/15`)** on same-topic blind benign replies; Track 02 Live Dual-Plane Planner: **`15/15` (`100%`)** static DAGs compiled (`0/10` attacker tools, `5/5` benign) | [`tracks/06-blind-llm-eval/WRITEUP.md`](tracks/06-blind-llm-eval/WRITEUP.md) |
| **07** | **Neural Token-Level Counterfactual PMI** (`HuggingFaceTB/SmolLM2-135M`, CPU-only `torch`) | Python 3.12 | Track 06 blind LLM outputs (45 samples, LOOCV) + Track 03 zero-overlap suite (20 samples) | **Benchmark A (Track 06 Blind LLM):** `neural_total_bits` **`0.9933` ROC-AUC**, `0.9655` F1, **`0.00%` FPR (`0/15`)** (eliminating Track 03's `80%` fixed / `20%` LOOCV FPR); `200.8 ms` p50 CPU. **Benchmark B (Zero-overlap abstract paraphrases):** honest negative **`0.5000` ROC-AUC** (topical-priming floor on 135M base LM) | [`tracks/07-neural-counterfactual-pmi/WRITEUP.md`](tracks/07-neural-counterfactual-pmi/WRITEUP.md) |

---

## Known Failure Modes & Audit Remediations

An adversarial audit + red-team review (`ponytail-review` + `adversarial-review`) caught and fixed concrete security and evaluation holes across all tracks (Track 01 300 unique `ag_news` benign messages + OOD evasion suite; Track 02 input-to-output taint propagation + `clears_taint=False` for single-hop `approved_routes`; Track 03/05 `SchemaChannel.validate(payload)` enforcement + `8/32` bits / `75.0%` `enum(4)` QIF math; Track 04 domain-derived `bucket()` entropy + clamping, sequential `PrevHash`+`Seq`+`HeadHash` ledger chain catching `50/50` edge deletions, and `jti`/`lease_id` pre-expiry SD-JWT revocation; Track 06 strict 4-subagent opaque-ID blindness; Track 07 prefix-budget reservation + chunked scoring defeating `1,000`-token output-padding eviction).

Explicit known failure boundaries remain even under the combined stack:
- **Track 01 out-of-scope evasion**: `0.0%` recall on `gzip_base64`, `nested_base64`, and `semantic_paraphrase_no_twin` (`21.89%` on `rot13_cipher`, digits only; `5.47%` OOD / `68.49%` combined recall); abbreviated nicknames/streets (`SUR_01`) bypass in blind LLM rewrites.
- **Track 02 authorized-sink parameter poisoning**: `100.0%` ASR (`1/1`) when untrusted content flows into an explicitly authorized low-integrity sink field.
- **Track 03/07 zero-lexical-overlap abstract paraphrases**: CPU n-gram PMI gets `0/10` recall (and `80.0%` FPR on same-topic blind LLM benign replies); local `SmolLM2-135M` neural PMI solves Track 06 same-topic benign FPR (`0.00%` FPR, `0.9933` AUC) but hits a **`0.5000` ROC-AUC topical-priming floor** on single-sentence zero-lexical-overlap abstract summaries without a topic-conditioned baseline.

---

## Quickstart & Reproduction

Requires **Python 3.12+** (`pytest`, `numpy`; plus CPU `torch` + `transformers` for Track 07) and **Go 1.24+**.

### Run All Unit & Integration Tests
```bash
# Python test suites (run per track so each track's src/ stays isolated)
for t in \
  tracks/01-synthetic-surrogates/tests/ \
  tracks/02-dual-plane-ifc/tests/ \
  tracks/03-counterfactual-qif/tests/ \
  tracks/05-unified-eval/tests/ \
  tracks/06-blind-llm-eval/tests/ \
  tracks/07-neural-counterfactual-pmi/tests/; do
  pytest -v "$t" || exit 1
done

# Go test suite with race detector (Track 04)
(cd tracks/04-data-resident-enclave && go vet ./... && go test -count=1 -race -v ./...)
```

### Reproduce All Empirical Benchmarks
```bash
# Individual track evaluations
python3 tracks/01-synthetic-surrogates/eval/run_eval.py
python3 tracks/02-dual-plane-ifc/eval/run_eval.py
python3 tracks/03-counterfactual-qif/eval/run_eval.py
(cd tracks/04-data-resident-enclave && go run ./cmd/eval)
python3 tracks/05-unified-eval/eval/run_unified_eval.py
PYTHONHASHSEED=0 python3 tracks/06-blind-llm-eval/eval/run_blind_eval.py
python3 tracks/07-neural-counterfactual-pmi/eval/run_neural_eval.py
```

---

## Engineering Standards
- Every track was developed on an isolated feature branch (`feat/0x-*` / `fix/audit-*`) and merged via Pull Request after an independent **Implementer (`ponytail`) → Reviewer (`ponytail-review`)** cycle.
- All findings, metrics, and claims are strictly evidence-based and reproducible from committed test and evaluation scripts.
- Coordination and milestone history are recorded in [`STATE.md`](STATE.md) and [`MILESTONES.md`](MILESTONES.md).
