# STATE.md — Persistent Execution & Context Recovery Ledger

> Last updated: 2026-12-22 UTC
> Active Milestone: **Milestone 2 — Unified Cross-Track Evaluation & Architecture Synthesis**
> Repo: `huangjip/agent-sec` (`/home/antigravity/huangjip/agent-sec`)

## Environment & Toolchains (Verified)
- OS: Ubuntu 24.04 Linux (`x86_64`), 4 CPUs, 15 GiB RAM, 85 GiB free disk
- Go: `go1.24.3 linux/amd64`
- Python: `3.12.16` (`pytest`, `numpy`, `cryptography`, `pydantic`, `fastapi`)
- Node: `v22.23.5`, Rust: `1.100.0`
- Git: `2.56.1`, GitHub CLI: `gh 2.103.3` (authenticated as `huangjip`)
- Network: `pypi.org` (200), `huggingface.co` (200), `github.com` (via `gh`/git)
- Periodic Trigger Note: Active hourly cron trigger `d6bd4b1f-542e-5d61-bd9a-1b7474a029ae` (`0 * * * *` UTC, `resume_current_conversation: true`) — delete once Milestone 2 finishes.

## Track Status Table

| Track | Branch | Worktree | Implementer | Reviewer | PR | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 01-synthetic-surrogates | `feat/01-synthetic-surrogates` (deleted) | cleaned | done | Ship (`1889789`) | #3 (merged `9d00664`) | merged |
| 02-dual-plane-ifc | `feat/02-dual-plane-ifc` (deleted) | cleaned | done | Ship (`9a698cf`) | #4 (merged `54435a8`) | merged |
| 03-counterfactual-qif | `feat/03-counterfactual-qif` (deleted) | cleaned | done | Ship (`24d32a7`) | #2 (merged `86bc281`) | merged |
| 04-data-resident-enclave | `feat/04-data-resident-enclave` (deleted) | cleaned | done | Ship (`13e3079`) | #1 (merged `0ea8d84`) | merged |
| 05-unified-eval (M2) | `feat/05-unified-eval` | `/home/antigravity/worktrees/agent-sec-05` | launching | pending | - | starting |

## Decisions & Conventions
1. Parallel coding subagents MUST each work in their own `git worktree` (never share a working directory) because subagent workspace mode is `inherit`.
2. Every Implementer loads and follows `ponytail` (full). Every Reviewer loads and follows `ponytail-review` and reviews both code AND `WRITEUP.md`.
3. No PR merges until Reviewer gives explicit `Verdict: Ship.` for both code and writeup, and all tests/evals pass cleanly.
4. After each PR merges, remove its worktree and delete the merged branch locally and remotely.
5. Update `STATE.md` at every milestone transition / before context compaction so state can always be reloaded cleanly.
