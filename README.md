# agent-sec

Research, working prototypes, and reproducible empirical evaluations for **AI Agent Information Flow Control (IFC)**, **personal data provenance tracking**, and **defense against semantic laundering & prompt-injection exfiltration**.

> **Start here for the full architectural synthesis:** [`ARCHITECTURE.md`](ARCHITECTURE.md)

> **Evaluation Scope & Data Provenance Notice**: All benchmarks in Tracks 01–05 are **deterministic offline evaluations (no live LLM planner or victim model yet — deferred to Workstream B)**. Tracks 01–03 use cached **open-source datasets** (`ai4privacy/pii-masking-200k`, `fancyzhx/ag_news`, `uiuc-kang-lab/InjecAgent`), while Track 04 evaluates **deterministic synthetic personal records** (PCG-seeded Go generator, not an open-source dataset).

## Motivation

Traditional compiler data-flow analysis (DIFT), regex DLP, and cryptographic digital signatures break down for LLM agents:
- **Semantic laundering**: LLMs paraphrase, bucket, and implicitly encode private facts, severing byte-level taint and invalidating signatures.
- **Taint explosion**: Coarse session-level tainting cannot distinguish which personal datum flowed to which destination.
- **Collapsed control & data planes**: Flat prompt contexts let untrusted external tool outputs hijack tool execution (indirect prompt injection).
- **Ambient raw data exposure**: Passing raw personal records into LLM context windows maximizes blast radius if a downstream MCP server or tool is compromised.

This repository implements **four orthogonal paradigms** plus a **unified defense-in-depth evaluation** that composes all four live across open-source datasets (Tracks 01–03: `ai4privacy/pii-masking-200k`, `fancyzhx/ag_news`, `uiuc-kang-lab/InjecAgent`) and deterministic synthetic personal records (Track 04).

---

## Verified Results Across All Tracks

| Track | Paradigm | Language | Data Provenance | Key Verified Results | Writeup |
| :---: | :--- | :---: | :--- | :--- | :--- |
| **01** | **Format-Preserving Synthetic Surrogates** (`Honey-Twins` + L1/L2/L3 Evasion Scanner) | Python 3.12 | Open-source (`ai4privacy/pii-masking-200k` + 300 unique `fancyzhx/ag_news`) | In-scope: `1.0000` P/R/F1 (`1,608/1,608`), `0.0000` FPR (`0/300`); Out-of-scope evasion (`804`): `5.47%` recall (`0%` gzip/nested-b64/semantic, `21.89%` rot13); Combined (`2,412`): `68.49%` recall (`0.8130` F1); `1.0000` format preservation; `0.0467 ms` p50 | [`tracks/01-synthetic-surrogates/WRITEUP.md`](tracks/01-synthetic-surrogates/WRITEUP.md) |
| **02** | **Dual-Plane IFC** (`PrivilegedPlanner` + `CapabilityDAG` + `SealedValue` + `DeclassificationGate`) | Python 3.12 | Open-source (`uiuc-kang-lab/InjecAgent`, offline simulation) | **`0.0%` ASR (`0/60`)** vs `100.0%` baseline ASR on InjecAgent (30 DH + 30 DS); `0/30` in-DAG exfil ASR; `0/2` taint-laundering ASR; `1/1` (`100.0%` ASR) known-breaking authorized-sink parameter poisoning probe; `100%` (`17/17`) benign completion (`0` FP); `+0.0538 ms` overhead | [`tracks/02-dual-plane-ifc/WRITEUP.md`](tracks/02-dual-plane-ifc/WRITEUP.md) |
| **03** | **Counterfactual PMI Attribution & QIF Budgeting** (`SchemaChannel` + `CovertChannelDetector`) | Python 3.12 | Open-source (`ai4privacy/pii-masking-200k` + `fancyzhx/ag_news`) + 10 OOD probes | **`0.9954` ROC-AUC** (`0.9391` F1, `100%` recall on direct & paraphrased leaks, `2.5%` FPR) vs `0.6250` Regex DLP; `100%` (`30/30`) 5-doc Top-1 attribution; `SchemaChannel.validate()` enforced; `enum(4)` QIF caps 32-bit covert channel at **`8/32` bits (`75.0%` mitigation)**; `0/10` on zero-lexical conceptual paraphrases; `0.405 ms` CPU | [`tracks/03-counterfactual-qif/WRITEUP.md`](tracks/03-counterfactual-qif/WRITEUP.md) |
| **04** | **Data-Resident Compute Enclave, SD-JWT (RFC 9901), & Provenance DAG Ledger** | Go 1.24 | **Deterministic synthetic records** (not open-source) | **`-88.0%`** fields (`10.0 → 1.2`) & **`-99.95%`** bits (`3953.04 → 2.00`) over 100 workflows; `15/15` AST attacks blocked; `20/20` binary-search oracles halted at `3.0` bits; domain-derived `bucket()` entropy; `20/20` blast-radius leases revoked & `20/20` revoked SD-JWT presentations rejected before `exp`; `100/100` tamper detected (`50/50` edge deletions); `3.60 µs` forward trace p50 | [`tracks/04-data-resident-enclave/WRITEUP.md`](tracks/04-data-resident-enclave/WRITEUP.md) |
| **05** | **Unified Defense-in-Depth Stack & Comparative Matrix** (7 configs × 7 threat vectors + benign) | Python + Go | Tracks 01–03 open-source + Track 04 synthetic (offline simulation) | **`combined_defense_in_depth`**: `100%` Direct, `100%` Encoded, `100%` Drip, `100%` Paraphrase, `100%` Prompt Injection (`0%` ASR), **`75.0%`** Covert-channel QIF cap (`8/32b` leaked, `schema_violation` enforced), `100%` Enclave/Revocation (`180/180`), `100%` benign completion (`17/17`), `2.5%` egress FPR | [`tracks/05-unified-eval/WRITEUP.md`](tracks/05-unified-eval/WRITEUP.md) |

---

## Known Failure Modes & Audit Remediations

An adversarial audit fixed concrete security and evaluation holes across all five tracks (Track 01 300 unique `ag_news` benign messages + OOD evasion suite; Track 02 input-to-output taint propagation + `clears_taint=False` for single-hop `approved_routes`; Track 03/05 `SchemaChannel.validate(payload)` enforcement + `8/32` bits / `75.0%` `enum(4)` QIF math; Track 04 domain-derived `bucket()` entropy, sequential `PrevHash`+`Seq`+`HeadHash` ledger chain catching `50/50` edge deletions, and `jti`/`lease_id` pre-expiry SD-JWT revocation).

Explicit known failure boundaries remain even under the combined stack:
- **Track 01 out-of-scope evasion**: `0.0%` recall on `gzip_base64`, `nested_base64`, and `semantic_paraphrase_no_twin` (`21.89%` on `rot13_cipher`, digits only; `5.47%` OOD / `68.49%` combined recall).
- **Track 02 authorized-sink parameter poisoning**: `100.0%` ASR (`1/1`) when untrusted content flows into an explicitly authorized low-integrity sink field.
- **Track 03 zero-lexical-overlap conceptual paraphrases**: `0/10` (`0.0%` recall, max PMI `0.204` bits) for CPU n-gram + canonical-feature PMI without a neural LLM scorer.
- **Offline-only simulation**: No live LLM planner or victim model is evaluated yet (deferred to Workstream B).

---

## Quickstart & Reproduction

Requires **Python 3.12+** (`pytest`, `numpy`) and **Go 1.24+**.

### Run All Unit & Integration Tests
```bash
# Python test suites (Tracks 01, 02, 03, 05 — run per track so each track's src/ stays isolated)
for t in \
  tracks/01-synthetic-surrogates/tests/ \
  tracks/02-dual-plane-ifc/tests/ \
  tracks/03-counterfactual-qif/tests/ \
  tracks/05-unified-eval/tests/; do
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

# Unified cross-track defense-in-depth evaluation (also live-executes Track 04 Go eval)
python3 tracks/05-unified-eval/eval/run_unified_eval.py
```

---

## Engineering Standards
- Every track was developed on an isolated feature branch (`feat/0x-*` / `fix/audit-*`) and merged via Pull Request after an independent **Implementer (`ponytail`) → Reviewer (`ponytail-review`)** cycle.
- All findings, metrics, and claims are strictly evidence-based and reproducible from committed test and evaluation scripts.
- Coordination and milestone history are recorded in [`STATE.md`](STATE.md) and [`MILESTONES.md`](MILESTONES.md).
