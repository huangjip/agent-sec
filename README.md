# agent-sec

Research, working prototypes, and empirical evaluations for **AI Agent Information Flow Control (IFC)**, **personal data provenance tracking**, and **defense against semantic laundering & prompt-injection exfiltration**.

## Motivation

Traditional compiler data-flow analysis (DIFT) and cryptographic digital signatures break down for LLM agents:
- **Semantic laundering**: LLMs paraphrase, translate, summarize, and implicitly encode private facts, severing byte-level taint and invalidating signatures.
- **Taint explosion**: Coarse session-level tainting cannot distinguish which personal datum flowed to which destination.
- **Sandbox blind spots**: Observing OS syscalls alone misses semantic intent and internal reasoning flows.

This repository explores **four orthogonal paradigms** from first principles, each implemented as a lean, tested prototype with reproducible evaluations against open-source datasets/benchmarks, followed by a unified cross-track evaluation.

## Tracks & Milestones

### Milestone 1 — Core Paradigms (Parallel Tracks)
| Track | Directory | Paradigm | Language | Status |
| :--- | :--- | :--- | :--- | :--- |
| **01** | `tracks/01-synthetic-surrogates/` | Format-Preserving Synthetic Surrogates (Honey-Twins) & Evasion-Resistant Attribution | Python 3.12 | Planned |
| **02** | `tracks/02-dual-plane-ifc/` | Control-Flow / Data-Flow Separation (Dual-Plane Capability DAG + `Sealed<T, Policy>`) | Python 3.12 | Planned |
| **03** | `tracks/03-counterfactual-qif/` | Counterfactual PMI Semantic Attribution & Quantitative Information Flow (QIF) Budgeting | Python 3.12 | Planned |
| **04** | `tracks/04-data-resident-enclave/` | Data-Resident Compute (Function Pushdown), Selective Disclosure (SD-JWT), & Provenance DAG Ledger | Go 1.24 | Planned |

### Milestone 2 — Unified Evaluation & Synthesis
| Track | Directory | Paradigm | Status |
| :--- | :--- | :--- | :--- |
| **05** | `tracks/05-unified-eval/` | End-to-End Defense-in-Depth Benchmark & Comparative Synthesis (`ARCHITECTURE.md`) | Planned |

## Engineering Standards
- Every track is developed on an isolated feature branch (`feat/0x-*`) and merged via Pull Request after an independent **Implementer (`ponytail`) → Reviewer (`ponytail-review`)** cycle reaches explicit approval on both code and writeup.
- All findings, metrics, and claims are strictly evidence-based and reproducible from committed test/eval scripts.
- Live coordination state is tracked in [`STATE.md`](STATE.md) and [`MILESTONES.md`](MILESTONES.md).
