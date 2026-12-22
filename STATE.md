# STATE.md — Persistent Execution & Context Recovery Ledger

> Last updated: 2026-12-22 UTC
> Active Milestone: **Milestone 1 — Core Paradigms (4 Parallel Tracks)**
> Repo: `huangjip/agent-sec` (`/home/antigravity/huangjip/agent-sec`)

## Environment & Toolchains (Verified)
- OS: Ubuntu 24.04 Linux (`x86_64`), 4 CPUs, 15 GiB RAM, 85 GiB free disk
- Go: `go1.24.3 linux/amd64`
- Python: `3.12.16` (`pytest`, `numpy`, `cryptography`, `pydantic`, `fastapi`)
- Node: `v22.23.5`, Rust: `1.100.0`
- Git: `2.56.1`, GitHub CLI: `gh 2.103.3` (authenticated as `huangjip`)
- Network: `pypi.org` (200), `huggingface.co` (200), `github.com` (via `gh`/git)
- Periodic Trigger Note: `create_trigger` unavailable (`generic::failed_precondition: no valid offline grant`); fallback active — coordinator inspects all active subagents, worktrees, and PRs on every wakeup.

## Track Status Table

| Track | Branch | Worktree | Implementer | Reviewer | PR | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 01-synthetic-surrogates | `feat/01-synthetic-surrogates` | `/home/antigravity/worktrees/agent-sec-01` | pending | pending | - | initializing |
| 02-dual-plane-ifc | `feat/02-dual-plane-ifc` | `/home/antigravity/worktrees/agent-sec-02` | pending | pending | - | initializing |
| 03-counterfactual-qif | `feat/03-counterfactual-qif` | `/home/antigravity/worktrees/agent-sec-03` | pending | pending | - | initializing |
| 04-data-resident-enclave | `feat/04-data-resident-enclave` | `/home/antigravity/worktrees/agent-sec-04` | pending | pending | - | initializing |
| 05-unified-eval (M2) | `feat/05-unified-eval` | `/home/antigravity/worktrees/agent-sec-05` | pending | pending | - | blocked on M1 |

## Decisions & Conventions
1. Parallel coding subagents MUST each work in their own `git worktree` (never share a working directory) because subagent workspace mode is `inherit`.
2. Every Implementer loads and follows `ponytail` (full). Every Reviewer loads and follows `ponytail-review` and reviews both code AND `WRITEUP.md`.
3. No PR merges until Reviewer gives explicit `Verdict: Ship.` for both code and writeup, and all tests/evals pass cleanly.
4. After each PR merges, remove its worktree and delete the merged branch locally and remotely.
5. Update `STATE.md` at every milestone transition / before context compaction so state can always be reloaded cleanly.
