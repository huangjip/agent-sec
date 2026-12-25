# MILESTONES.md

## Milestone 0: Bootstrap & Pre-flight (Complete)
- [x] Create `huangjip/agent-sec` GitHub repository
- [x] Pre-flight toolchains (`go 1.24.3`, `python 3.12.16`, `pytest`, `numpy`, `gh`)
- [x] Commit initial structure (`README.md`, `STATE.md`, `MILESTONES.md`, `.gitignore`)

## Milestone 1: Four Core Paradigms (Complete)
- [x] **Track 01 (`tracks/01-synthetic-surrogates/`)**: Format-preserving synthetic twins + multi-layer scanner — PR #3 (`9d00664`)
- [x] **Track 02 (`tracks/02-dual-plane-ifc/`)**: Dual-Plane Control/Data IFC + `CapabilityDAG` + `SealedValue` — PR #4 (`54435a8`)
- [x] **Track 03 (`tracks/03-counterfactual-qif/`)**: Counterfactual PMI + QIF channel-capacity engine — PR #2 (`86bc281`)
- [x] **Track 04 (`tracks/04-data-resident-enclave/`)**: Go Data-Resident Compute Enclave + SD-JWT + Provenance DAG Ledger — PR #1 (`0ea8d84`)

## Milestone 2: Unified Evaluation, Audit Remediations & Workstream B (Complete)
- [x] **Track 05 (`tracks/05-unified-eval/`)**: Unified comparative matrix + root `ARCHITECTURE.md` & `README.md` — PR #5 (`09e3294`)
- [x] **Audit Remediations (PRs #6–#10)**: Track 01–05 adversarial audit fixes
- [x] **Track 06 (`tracks/06-blind-llm-eval/`)**: Strictly blind 4-subagent live-LLM evaluation — PR #11 (`13fffb5`)
- [x] **Track 07 (`tracks/07-neural-counterfactual-pmi/`)**: Local CPU `SmolLM2-135M` neural token-level counterfactual PMI — PR #12 (`9d5e43f`)

## Milestone 3: Verified 100x Agent Security (Complete)
- [x] **Bootstrap (`datasets/`, `docs/`)**: 19 pinned real-dataset fetchers & SHA-256 manifests (`datasets/SURVEY.md`), first-principles audit (`docs/M3_AUDIT.md`), prior-art analysis (`docs/PRIOR_ART.md`), and M3 plan (`docs/M3_PLAN.md`) — PR #13 (`8ddf3d4`)
- [x] **Track 10 (`tracks/03-counterfactual-qif/`)**: Global per-principal `TranscriptLedger`, `z3 5.5.0` + 560-instance exhaustive game-tree DP proofs, and 25,773-pair PAWS/MRPC/QQP eval — PR #14 (`0e8442d`)
- [x] **Track 12 (`tracks/12-agent-surfaces/`)**: Structural guards for MCP `ToolManifestPin`, HMAC-chained `LabeledMemory`, authority-monotone `Agent` delegation, and `SecretVault` handles — PR #15 (`a446c83`)
- [x] **Track 08 (`tracks/02-dual-plane-ifc/`)**: `z3` + 147,456-pair + Hypothesis noninterference proofs & 10,000-payload cross-corpus scale eval (`0/10,000 <= 0.0369%`) — PR #16 (`ab32a6a`)
- [x] **Track 11 (`tracks/04-data-resident-enclave/`)**: Total-function outcome-set Go Enclave, RFC 9901 SD-JWT + KB-JWT leases, Ed25519 checkpointed ledger, `go test -fuzz`, and 12,000 real-record / 2,400 adaptive oracle eval (`0/2,400 <= 0.1536%`) — PR #17 (`df9eb02`)
- [x] **Track 09 (`tracks/01-synthetic-surrogates/`)**: Closed-algebra egress scanner (NFKC/confusables, depth-3 composition, per-principal drip), Hypothesis fuzzing, and 15,504-PII / 100,160-benign scale eval — PR #18 (`e599e5d`)
- [x] **Track 13 (`tracks/13-adaptive-redteam/`)**: White-box adaptive search (`0/1,000` composed kill chains) + strictly blind 3-round live-LLM red team (`180` attempts; `0/20` composed stack across all 3 rounds) — PR #19 (`09046b5`)
- [x] **Track 14 (`tracks/05-unified-eval/` + root docs)**: Unified `UnifiedDefenseStack` (shared `SealedValue`, `TranscriptLedger`, Track 12 surfaces), machine-verified `m3_unified_results.json`, and updated `README.md`, `ARCHITECTURE.md`, `STATE.md`, `MILESTONES.md` — PR #20 (in review)
