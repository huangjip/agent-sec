# agent-sec

Research, working prototypes, and reproducible empirical evaluations for **AI Agent Information Flow Control (IFC)**, **personal data provenance tracking**, and **defense against semantic laundering & prompt-injection exfiltration**.

> **Start here for the full architectural synthesis:** [`ARCHITECTURE.md`](ARCHITECTURE.md)

## Motivation

Traditional compiler data-flow analysis (DIFT), regex DLP, and cryptographic digital signatures break down for LLM agents:
- **Semantic laundering**: LLMs paraphrase, bucket, and implicitly encode private facts, severing byte-level taint and invalidating signatures.
- **Taint explosion**: Coarse session-level tainting cannot distinguish which personal datum flowed to which destination.
- **Collapsed control & data planes**: Flat prompt contexts let untrusted external tool outputs hijack tool execution (indirect prompt injection).
- **Ambient raw data exposure**: Passing raw personal records into LLM context windows maximizes blast radius if a downstream MCP server or tool is compromised.

This repository implements **four orthogonal paradigms** plus a **unified defense-in-depth evaluation** that composes all four live against open-source datasets (`ai4privacy/pii-masking-200k`, `uiuc-kang-lab/InjecAgent`, `fancyzhx/ag_news`).

---

## Verified Results Across All Tracks

| Track | Paradigm | Language | Key Verified Results | Writeup |
| :---: | :--- | :---: | :--- | :--- |
| **01** | **Format-Preserving Synthetic Surrogates** (`Honey-Twins` + L1/L2/L3 Evasion Scanner) | Python 3.12 | `1.0000` P/R/F1 (`0.0000` FPR) across `1,608` leak attempts (8 transforms, 201 HF PII entities) + `300` benign; `1.0000` format preservation; `0.049 ms` p50 | [`tracks/01-synthetic-surrogates/WRITEUP.md`](tracks/01-synthetic-surrogates/WRITEUP.md) |
| **02** | **Dual-Plane IFC** (`PrivilegedPlanner` + `CapabilityDAG` + `SealedValue` + `DeclassificationGate`) | Python 3.12 | **`0.0%` ASR (`0/60`)** vs `100.0%` baseline ASR on InjecAgent (30 DH + 30 DS); `0/30` in-DAG exfil ASR; `100%` (`17/17`) benign completion (`0` FP); `+0.059 ms` overhead | [`tracks/02-dual-plane-ifc/WRITEUP.md`](tracks/02-dual-plane-ifc/WRITEUP.md) |
| **03** | **Counterfactual PMI Attribution & QIF Budgeting** (`SchemaChannel` + `CovertChannelDetector`) | Python 3.12 | **`0.9954` ROC-AUC** (`0.9391` F1, `100%` recall on paraphrased leaks, `2.5%` FPR) vs `0.6250` Regex DLP; `100%` (`30/30`) 5-doc Top-1 attribution; `enum(4)` QIF caps 32-bit covert channel at `4` bits; `0.334 ms` CPU | [`tracks/03-counterfactual-qif/WRITEUP.md`](tracks/03-counterfactual-qif/WRITEUP.md) |
| **04** | **Data-Resident Compute Enclave, SD-JWT (RFC 9901), & Provenance DAG Ledger** | Go 1.24 | **`-88.0%`** fields & **`-99.95%`** bits exposed (100 workflows); `15/15` AST attacks blocked; `20/20` binary-search oracles halted at `3.0` bits; `20/20` blast-radius leases revoked; `100/100` tamper detected; `3.26 µs` forward trace p50 | [`tracks/04-data-resident-enclave/WRITEUP.md`](tracks/04-data-resident-enclave/WRITEUP.md) |
| **05** | **Unified Defense-in-Depth Stack & Comparative Matrix** (7 configs × 7 threat vectors + benign) | Python + Go | **`combined_defense_in_depth`**: `100%` Direct, `100%` Encoded, `100%` Drip, `100%` Paraphrase, `100%` Prompt Injection (`0%` ASR), `87.5%` Covert-channel QIF cap (`4/32b`), `100%` Enclave/Revocation (`160/160`), `100%` benign completion (`17/17`), `2.5%` egress FPR | [`tracks/05-unified-eval/WRITEUP.md`](tracks/05-unified-eval/WRITEUP.md) |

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
(cd tracks/04-data-resident-enclave && go test -count=1 -race -v ./...)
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
- Every track was developed on an isolated feature branch (`feat/0x-*`) and merged via Pull Request after an independent **Implementer (`ponytail`) → Reviewer (`ponytail-review`)** cycle.
- All findings, metrics, and claims are strictly evidence-based and reproducible from committed test and evaluation scripts.
- Coordination and milestone history are recorded in [`STATE.md`](STATE.md) and [`MILESTONES.md`](MILESTONES.md).
