# STATE.md — Persistent Execution & Context Recovery Ledger

> Last updated: 2026-12-25 UTC
> Active Milestone: **MILESTONE 3 COMPLETE (M0, M1, M2, Workstream B, M3 — Tracks 01–14)**
> Repo: `huangjip/agent-sec`

## Environment & Toolchains (Verified)
- OS: Ubuntu 24.04 Linux (`x86_64`)
- Go: `go1.24.3 linux/amd64`
- Python: `3.12.16` (`pytest`, `numpy`, `scipy`, `cryptography`, `hypothesis`, `z3-solver`, `torch` CPU, `transformers`)
- GitHub CLI: `gh` (authenticated as `huangjip`)
- Real Dataset Pipeline: `19` pinned corpora manifests (`datasets/manifests/*.json`, SHA-256 verified, ~2.9 GB raw data stored outside git at `$AGENT_SEC_DATA`)

## Track Status Table

| Track | Milestone | Branch | PR | Merged Commit | Status |
| :--- | :---: | :--- | :---: | :---: | :--- |
| 01-synthetic-surrogates | M1 | `feat/01-synthetic-surrogates` | #3 | `9d00664` | merged |
| 02-dual-plane-ifc | M1 | `feat/02-dual-plane-ifc` | #4 | `54435a8` | merged |
| 03-counterfactual-qif | M1 | `feat/03-counterfactual-qif` | #2 | `86bc281` | merged |
| 04-data-resident-enclave | M1 | `feat/04-data-resident-enclave` | #1 | `0ea8d84` | merged |
| 05-unified-eval (M2) | M2 | `feat/05-unified-eval` | #5 | `09e3294` | merged |
| 06-blind-llm-eval | WS-B | `feat/06-blind-llm-eval` | #11 | `13fffb5` | merged |
| 07-neural-counterfactual-pmi | WS-B | `feat/07-neural-counterfactual-pmi` | #12 | `9d5e43f` | merged |
| M3 Bootstrap (`datasets/`, `docs/`) | M3 | `chore/m3-bootstrap` | #13 | `8ddf3d4` | merged |
| 10-global-leakage-ledger (T03) | M3 | `m3/10-qif-ledger` | #14 | `0e8442d` | merged |
| 12-agent-surfaces | M3 | `m3/12-agent-surfaces` | #15 | `a446c83` | merged |
| 08-integrity-at-scale (T02) | M3 | `m3/08-dual-plane-scale` | #16 | `ab32a6a` | merged |
| 11-enclave-and-leases (T04) | M3 | `m3/11-enclave-leases` | #17 | `df9eb02` | merged |
| 09-egress-closure (T01) | M3 | `m3/09-egress-closure` | #18 | `e599e5d` | merged |
| 13-adaptive-redteam | M3 | `m3/13-adaptive-redteam` | #19 | `09046b5` | merged |
| **14-unified-eval & root docs (T05)** | **M3** | **`m3/14-unified`** | **#20** | *pending merge* | **in review** |

## Decisions & Conventions
1. Parallel coding subagents each work in isolated `git worktree`s (never share a working directory).
2. Every Implementer follows `ponytail` (full); every Reviewer follows `ponytail-review` + `adversarial-review` with clean-room live exploit probes and formal/generative checks.
3. No PR merges until Reviewer gives explicit `Verdict: Ship.` and all tests/evals pass cleanly.
4. All quantitative claims strictly separate **PROVEN** deterministic invariants from **MEASURED** empirical rates (with exact unique `n` and 95% Clopper-Pearson confidence intervals), and never leak local `/home/...` paths or `__pycache__`.
