# MILESTONES.md

## Milestone 0: Bootstrap & Pre-flight (Complete)
- [x] Create `huangjip/agent-sec` GitHub repository
- [x] Pre-flight toolchains (`go 1.24.3`, `python 3.12.16`, `pytest`, `numpy`, `gh 2.103.3`)
- [x] Commit initial structure (`README.md`, `STATE.md`, `MILESTONES.md`, `.gitignore`)
- [x] Create isolated `git worktree`s for Milestone 1 tracks

## Milestone 1: Four Core Paradigms (Complete)
- [x] **Track 01 (`tracks/01-synthetic-surrogates/`)**: Format-preserving synthetic twins + multi-layer evasion-resistant attribution + real open-source PII dataset benchmark + `WRITEUP.md` -> Review -> Approve -> Merge PR #3 (`9d00664`) -> Cleanup
- [x] **Track 02 (`tracks/02-dual-plane-ifc/`)**: Dual-Plane Control/Data separation + Capability DAG + `Sealed<T, Policy>` runtime + InjecAgent/AgentDojo-grounded prompt-injection benchmark + `WRITEUP.md` -> Review -> Approve -> Merge PR #4 (`54435a8`) -> Cleanup
- [x] **Track 03 (`tracks/03-counterfactual-qif/`)**: Counterfactual PMI semantic attribution + QIF channel-capacity & privacy-budget engine + paraphrasing & covert-channel benchmark + `WRITEUP.md` -> Review -> Approve -> Merge PR #2 (`86bc281`) -> Cleanup
- [x] **Track 04 (`tracks/04-data-resident-enclave/`)**: Go Data-Resident Compute Enclave (AST-checked pushdown) + Ed25519 Selective Disclosure (SD-JWT) & Revocable Leases + Content-Addressed Provenance DAG Ledger + benchmark + `WRITEUP.md` -> Review -> Approve -> Merge PR #1 (`0ea8d84`) -> Cleanup

## Milestone 2: Unified Cross-Track Evaluation & Architecture Synthesis (Complete)
- [x] **Track 05 (`tracks/05-unified-eval/`)**: Unified end-to-end comparative benchmark across all 4 paradigms + combined defense-in-depth stack + root `ARCHITECTURE.md` + updated `README.md` -> Review -> Approve (`ff89ca3`) -> Merge PR #5 (`09e3294`) -> Cleanup
- [x] Final repo cleanliness check (`git status`, no leftover worktrees/branches, all tests passing on `main`)
