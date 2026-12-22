# Prior Art & Novelty (as of 2026-12-22)

Sources fetched by a research subagent this session; numbers from vendor pages / abstracts, not reproduced.

## Claude Mythos & Gemini Titanium — what they cover
- **Gemini Titanium** (2026-12-16; [blog](https://blog.google/innovation-and-ai/models-and-research/gemini-models/gemini-titanium-frontier-cyber-defense/), [safety report](https://storage.googleapis.com/deepmind-media/gemini/gemini_titanium_safety_report.pdf)): cyber-capability model (vuln discovery, exploitation, pentest, patching/CodeMender, RE, SecOps, AI red-teaming). Agent-security content is **model-level, probabilistic** PI robustness (Gray Swan IPI 1.0 0.0% ASR; IPI 2.0 0.3% ASR@15; adaptive Survival@N), access governance (Fairwind Beacon), internal AI-control monitors. **No IFC, DLP/egress, PII surrogates, leakage budgets, selective disclosure or provenance ledger.**
- **Claude Mythos** (Preview 2026-04-07 → 5.2 2026-11-09; [page](https://www.anthropic.com/claude/mythos), [research](https://www.anthropic.com/research/mythos-preview)): autonomous vuln discovery/exploitation; Claude Security scans *user code*; abuse monitoring; multi-agent containment via probabilistic classifiers. **No runtime agent IFC / leakage accounting.** (Mythos 5.2 system card PI sections: unverified — PDF not parsed.)

## Overlap verdicts for agent-sec functions
| Function | Mythos/Titanium | Closest prior art | Verdict |
| :--- | :--- | :--- | :--- |
| Format-preserving surrogates | no | SlotGuard 2607.17147, Veil-Then-Reveal 2610.22800 | Partially covered; tripwire attribution is the differentiator |
| Multi-encoding egress scanner | no | covert-channel monitor 2605.20734, DLP | Partially covered |
| Dual-plane planner + capability DAG + labels | no | CaMeL 2503.18813, FIDES 2505.23643, f-secure, ACE, DRIFT, LLMbda 2602.20064 | **Covered** — keep as substrate, not as claim |
| QIF schema channels / covert detector | no | DP-Bits 2612.05556, APPA 2607.24625, 2605.20734 | Partially covered |
| Enclave pushdown + per-field oracle cap | no | GAAP 2604.19657, ZK gateway 2608.30083, classic query auditing (not surveyed) | Likely novel for agents |
| SD-JWT revocable leases | no | BBS+ 2603.14332, CapSeal 2604.16762 | Partially covered |
| Provenance DAG + transitive blast-radius revocation | no | 2610.31974, ROPE 2608.27496 | Partially; blast-radius revocation is a candidate differentiator |
| Unified composition | no | none found | Novel as integration |

## Where M3 aims to be genuinely new
1. **One global, per-principal, adaptive-sound max-leakage ledger** spanning *all* runtime channels (values, enum choice, emit/silence, ordering, sink choice, errors, enclave answers, declassifications, memory reads), with machine-checked soundness (`log2 #transcripts` bound) — prior work bounds single channels (APPA schemas, DP-Bits hints) or estimates MI empirically (2605.20734).
2. **Exact-information enclave pushdown** for agents (charge `log2 #outcomes`, errors included) with SMT-checked adaptive bound.
3. **Honey-surrogate tripwire attribution** combined with signed append-only provenance and transitive blast-radius revocation.
4. **Uncovered surfaces**: MCP tool-manifest pinning with joint cross-tool checks (ShareLock 2606.27027), labeled memory, authority-monotone delegation, secret handles.
5. **Evaluation discipline**: adversarial-LLM threat model + ≥100x real data + adaptive white-box red team (2510.09023 shows this is where defenses fail).

## Gaps (attack surfaces) with sources
MCP tool poisoning / rug pull (MCPTox 2508.14925, MCP-ITP 2601.07395, ShareLock 2606.27027); memory/RAG poisoning (AgentPoison 2407.12784, MINJA 2503.03704, StegoMemory 2610.04589); multi-agent confused deputy (2503.12188, ACIArena 2604.07775); token passthrough (MCP security best practices); browser agents (SPIDES 2610.24277, WASP 2504.18575); ordering/timing/URL/markdown covert channels (Imprompter 2410.14923, SNOOP 2611.27046); skill supply chain (MCP-38 2603.18063); non-adversarial contextual leakage (GapLeak 2611.22223).
