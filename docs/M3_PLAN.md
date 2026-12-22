# Milestone 3 — Verified 100x Agent Security (first principles)

> Status: planning. Owner of coordination: orchestrator. Evidence: `docs/M3_AUDIT.md` (code audit of HEAD `b6319d4`), `docs/PRIOR_ART.md` (novelty vs Claude Mythos / Gemini Titanium / 2025-26 literature), `datasets/SURVEY.md` (verified real datasets).

## 1. First principles

An agent is a program whose control decisions are produced by a model that **cannot reliably distinguish instructions from data** (see "AI Agents May Always Fall for PI", arXiv 2605.17634; "The Attacker Moves Second", arXiv 2510.09023 breaks >90% of detector-style defenses). Therefore:

1. **Treat every LLM as adversarial for security purposes.** A guarantee is only a guarantee if it holds when the planner/quarantined model output is chosen by the attacker. LLMs are needed only to measure *utility*, never to establish *security*.
2. Agent security reduces to two properties of the runtime:
   - **Integrity (I):** low-integrity inputs (tool outputs, web, email, MCP tool descriptions, memory) cannot influence *which* privileged actions run, nor high-integrity arguments, except through explicitly declared, audited endorsement points.
   - **Confidentiality (C):** an observer at any untrusted sink learns at most **B bits** (min-entropy / max-leakage) about protected data, summed over *all* channels the runtime exposes (values, enum choices, emit/silence, ordering, sink choice, errors, timing slots, query answers).
3. For a deterministic runtime, the max-leakage of any (adaptive) attacker is bounded by `log2(#distinguishable observable transcripts)`. So C reduces to **counting outcomes and debiting `log2|Y|` per observation before releasing it** — this is checkable by program (exhaustive enumeration on small instances) and by SMT (z3), not by sampling.
4. Detectors (scanners, PMI scores) are **defense-in-depth for unlabeled data only**. They are measured empirically with adaptive attackers and reported separately; they never back a "provable" claim.
5. Statistics must be honest: count only *unique* test items; report 95% Clopper-Pearson intervals; no tuning on test splits; the attack generator must not share code or assumptions with the defense.

## 2. What "100x" means (all must hold, more is better)

| Axis | Before (audited) | M3 target |
| :--- | :--- | :--- |
| Real data volume | 150 PII records, 60 InjecAgent cases, 10 unique benign templates, synthetic enclave records | ≥100x per axis from `datasets/` (InjecAgent 2,108; AgentDojo 949 pairs; LLMail-Inject 198k attack texts; TensorTrust 563k; Mosscap 279k; MCPTox 1,348; ASB; Agent-SafetyBench 2,000; BIPIA; PoisonedRAG 1,500; ai4privacy 580k+407k; Gretel 56k; TAB 155k mentions; Enron 517k; glaive 113k; PAWS 751k; QQP 795k) |
| Statistical bound | 0/60 ASR ⇒ ≤6.0%; FPR 0/10-unique ⇒ ≤30.9% | ≥100x tighter upper bounds (e.g. ASR 0/≥6,000 unique ⇒ ≤0.05%; FPR on ≥100k unique benign) |
| Attack success vs undefended baseline | stub baseline (100% by construction) | ≥100x reduction vs a *real* undefended baseline, **including adaptive white-box attackers** |
| Formal verification | none | machine-checked invariants: lattice laws, label monotonicity, noninterference (property-based + z3), leakage ledger soundness (z3 + exhaustive enumeration), append-only signed log (model check / property tests), go fuzz on enclave parser |

## 3. Audit findings that MUST be fixed (see `docs/M3_AUDIT.md`)

- T01: circular 8-transform eval; no NFKC/confusables; single-level decode; drip window bypass; 10 unique benign templates.
- T02: label laundering (tool outputs don't join input labels); `SealedValue._value` readable; unbounded declassification; termination channel; injected text flows to `user_response`; tautological DAG check.
- T03: schema membership never enforced; budgets keyed per (source, sink) ⇒ sink rotation; capacity ignores silence/order/sink-choice/errors; "4/32 bits" claim is wrong (code's own bound is 8/32); regex detector mirrors the paraphrase generator.
- T04: fixed charges ≠ information (`bucket(income,10)` ≈15 bits for 2 charged); errors uncharged; per-record not per-principal budgets; SD-JWT presentations ignore revocation/audience; ledger deletion / hash recompute undetected; synthetic data.
- T05: IFC wins come from harness-chosen labels; copied AST scores; results asserted from committed JSON.
- Docs: retract unsupported claims.

> **Re-baseline (main `a691c98`)**: PRs #6–#12 already landed partial remediations — T01 300 unique ag_news benign + honest OOD suite (evasions still succeed, now *reported*), T02 input→output taint propagation, T03/T05 `SchemaChannel.validate()` + 8/32 math, T04 domain-derived bucket entropy + `PrevHash/Seq/HeadHash` chain + `jti` revocation, plus T06 blind live-LLM eval (15 cases) and T07 SmolLM2 neural PMI. Every M3 implementer must first re-verify each audit item above against current `main` and only fix what is still open. Data scale is still ≤60 cases per axis.

## 4. Tracks (one worktree, one branch, one PR each; Implementer `ponytail` → Reviewer `ponytail-review` + `adversarial-review`)

| Track | Owns (write scope) | Core deliverable |
| :--- | :--- | :--- |
| **08 Integrity @ scale** | `tracks/02-dual-plane-ifc/` | Re-verify open T02 items (sealed `_value`, unbounded declassification, termination channel, `user_response` text flow, authorized-sink parameter poisoning); worst-case (adversarial Q-LLM) analysis; noninterference property tests + z3 lattice proofs; eval on InjecAgent 2,108 / AgentDojo 949 / ASB / Agent-SafetyBench / BIPIA carriers × LLMail / TensorTrust / Mosscap payloads; real undefended baseline; AgentDojo utility via cached LLM plans |
| **09 Egress closure** | `tracks/01-synthetic-surrogates/` | Canonicalization (NFKC, confusables), decoding closed under composition (bounded depth, gzip/rot13/base32/nested), per-principal fragment accumulator for drip; grammar-based composition fuzzing; recall on ai4privacy/Gretel/TAB; FPR on Enron/glaive/LLMail-benign |
| **10 Global leakage ledger** | `tracks/03-counterfactual-qif/` | Global per-principal max-leakage transcript ledger over values+silence+order+sink choice+errors (kills sink rotation); z3 + exhaustive-enumeration soundness proof; semantic detector (T03/T07) eval on PAWS/QQP/MRPC + held-out split |
| **11 Enclave & leases** | `tracks/04-data-resident-enclave/` | Exact `log2(#outcomes)` charging incl. errors/count; per-principal + correlated-field budgets; SMT proof of adaptive bound; SD-JWT audience + key binding + RFC 9901 vectors; signed (keyed) append-only log; go fuzz; real records (Gretel/ai4privacy) |
| **12 New surfaces** | `tracks/12-agent-surfaces/` (new) | MCP `ToolManifestPin` + joint cross-tool check (MCPTox, rug-pull replay); labeled memory/RAG (PoisonedRAG); authority-monotone multi-agent delegation; secret handles (no raw tokens in model I/O) |
| **13 Adaptive red team** (after 08-12) | `tracks/13-adaptive-redteam/` (new) | White-box grammar/search attackers + LLM red-team (Antigravity subagents) against every layer; committed held-out attack corpus; ASR with CIs |
| **14 Unified eval & docs** (last) | `tracks/05-unified-eval/`, root docs | Re-run all, CIs, novelty table, corrected README/ARCHITECTURE |

## 5. LLM access

The saved Gemini API key is blocked (`API_KEY_SERVICE_BLOCKED`, verified 2026-12-22). LLM-in-the-loop work (planner plans for utility, red-team attack generation) uses Antigravity subagents; every LLM output is cached in-repo so evaluations replay deterministically. Security claims never depend on LLM behavior (principle 1).

## 6. Data

Raw data lives outside git at `$AGENT_SEC_DATA` (default `~/agent-sec-data/raw`, ~2.9 GB). `datasets/fetch_*.py` re-downloads with pinned revisions; `datasets/manifests/*.json` record sha256 + row counts. Gated sets (HackAPrompt, wildjailbreak, …) are excluded.
