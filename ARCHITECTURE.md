# Architecture: First-Principles, Model-Independent AI Agent Security (Milestone 3)

> **Threat Model & Guarantee Separation**: Every security invariant in `agent-sec` is derived under an **adversarial-LLM threat model** — assuming untrusted inputs and any LLM inside a security boundary can behave adversarially. **PROVEN deterministic invariants** (machine-checked via `z3`, exhaustive game-tree DP, Hypothesis, and `go test -fuzz`) are strictly separated from **MEASURED empirical detectors** (scanners and PMI scorers, which provide defense-in-depth for unlabeled text and are evaluated against adaptive white-box and blind live-LLM attackers).

---

## 1. First Principles: Why Security Must Live in the Runtime

An LLM agent is a program whose control decisions are produced by a model that cannot reliably separate instructions from data. Empirical adaptive red-teaming (Track 13; *The Attacker Moves Second*, arXiv:2510.09023) demonstrates that heuristic/probabilistic detectors collapse under adaptive search (`25% -> 85% -> 100%` blind live-LLM escalation against the standalone egress scanner; `33.8%` PMI hill-climbing evasion; `100%` unlisted-synonym covert evasion).

Accordingly, `agent-sec` reduces runtime agent security to two **model-independent** system invariants:

1. **Integrity (I)**: Low-integrity inputs (tool outputs, web/email, MCP tool descriptions, retrieved memory/RAG) cannot influence *which* privileged tools execute or high-integrity control arguments, except through explicitly declared, audited endorsement points.
2. **Confidentiality (C)**: An observer across *all* untrusted sinks learns at most **$B$ bits** (Smith 2009 min-entropy / max-leakage) about protected data, summed over every channel the runtime exposes (values, enum choices, emit/silence, ordering, sink choice, errors, query answers, and declassifications). Because a deterministic runtime's max-leakage is bounded by $\log_2 |\text{distinguishable observable transcripts}|$, Confidentiality reduces to **exact outcome-set counting and public-state-only debiting before releasing any observation**.

---

## 2. End-to-End Composed Architecture (Tracks 01–04 & 08–12)

`UnifiedDefenseStack` (`tracks/05-unified-eval/src/stack.py`) composes all layers while sharing **one `SealedValue` class object** (`sys.modules["t02_sealed"] = t02.sealed`) across Track 02 (`DualPlaneRuntime`) and Track 12 (`LabeledMemory`, `manifest_pin.sealed_descriptions`):

```mermaid
flowchart TD
    DATA["Personal / Enterprise Data Store"] --> L1["Layer 1: Data-Resident Go Enclave (Track 04/11)\nTotal-function outcome-set charging log2|Y| incl. errors/count\nPer-(principal, FieldGroup) budget + RFC 9901 SD-JWT & KB-JWT"]

    MCP["External MCP Servers"] --> S1["Surface Guard 1: MCP ToolManifestPin (Track 12)\nEd25519 pinned digest + schema-only planner view\nDescriptions sealed as UNTRUSTED SealedValue"]
    MEM["Persistent Memory / RAG"] --> S2["Surface Guard 2: HMAC-Chained LabeledMemory (Track 12)\nShared Track 02 SealedValue lattice; UNTRUSTED preserved"]

    USER["Trusted User Prompt"] --> L2C["Layer 2a: Privileged Control Plane (Track 02/08)\nCompiles static CapabilityDAG; never reads untrusted data"]
    S1 -->|"Verified schema-only view"| L2C
    S2 -->|"Retrieved SealedValue"| RT

    L1 -->|"Minimal typed claims / KB-JWT leases"| L2D
    EXT["Untrusted External Tools"] --> L2D["Layer 2b: Quarantined Data Plane (Track 02/08)\nSchema extraction -> SealedValue(prov, sens, integ, sinks)"]

    L2C -->|"Frozen CapabilityDAG"| RT["DualPlaneRuntime + DeclassificationGate (Track 02/08)\nProduct-lattice join + Authority-Monotone Agent Delegation (Track 12)"]
    L2D -->|"SealedValue"| RT

    RT -->|"Credentials"| S3["Surface Guard 3: SecretVault (Track 12)\nOpaque sh_ handles in model I/O; fail-closed (aud, sink) egress"]
    RT -->|"Unlabeled text egress"| L3["Layer 3: Closed-Algebra Surrogate Scanner (Track 01/09)\nNFKC/confusables + depth<=3 composition + per-principal drip"]

    S3 --> L3
    L3 -->|"Structured / global egress gate"| L4["Layer 4: Global TranscriptLedger (Track 03/10) + Empirical PMI\nGlobal per-principal max-leakage <= B bits across all sinks\nValues + silence + errors + ordering + sink choice"]

    L4 -->|"Allowed"| SINK["External Sink / MCP Tool / User Response"]

    L1 -.->|"Ed25519-signed checkpoints"| L5["Layer 5: Signed Provenance DAG Ledger (Track 04/11, Go)\nPrevHash + Seq + HeadHash + Ed25519 checkpoint\nMicrosecond ForwardTrace + 1-call BlastRadius revocation"]
    RT -.->|"Declassification audit"| L5
    L4 -.->|"TranscriptLedger audit"| L5
```

---

## 3. Formal Verification Inventory (PROVEN Invariants)

| Component | Formal / Generative Tooling | Verified Property | Source Artifact |
| :--- | :--- | :--- | :--- |
| **Track 02/08 Lattice & IFC** | `z3` SMT (32-source/32-sink bitvectors), `147,456` exhaustive Python refinement pairs, Hypothesis fuzzing | Product-lattice laws, multi-hop taint conservation, control-flow/termination/high-integrity arg noninterference, bit-budgeted low-entropy declassification | `tracks/02-dual-plane-ifc/tests/test_lattice_z3.py`, `test_m3_fixes.py` |
| **Track 03/10 `TranscriptLedger`** | `z3 5.5.0` inductive proof (`P1, P2a, P2b, P2c, P2` unsat; `P0` legacy `sat` counterexample) + `560`-instance exhaustive game-tree DP | Exact integer product `spent * |Y_i| <= 2^B` bounds Smith (2009) min-entropy leakage `<= B` bits for *any* adaptive attacker across all sinks (`229` tight instances where `ML == B`) | `tracks/03-counterfactual-qif/verify/z3_proof_output.txt`, `exhaustive_output.json` |
| **Track 04/11 Go Enclave & Leases** | `z3` SMT adaptive-soundness proof + `go test -fuzz` + `11` official RFC 9901 vectors | Total-function outcome-set charging (`log2|Y|` incl. errors & count) bounds leakage `<= B` bits per `(principal, FieldGroup)`; KB-JWT holder binding & Ed25519 ledger checkpoints fail closed | `tracks/04-data-resident-enclave/eval/results.json` |
| **Track 01/09 Egress Algebra** | Hypothesis grammar-based composition fuzzing (depth `1..3`, Unicode NFKC/confusables, multi-principal drip) | In-algebra closure across canonicalization, Base64/Base32/Hex/URL/ROT13/gzip/reverse compositions up to `max_depth=3` and `min_frag_len=5` | `tracks/01-synthetic-surrogates/eval/scale_results.json` |
| **Track 12 Agent Surfaces** | Hypothesis property fuzzing over MCP manifests, HMAC-chained JSONL memory, delegation graphs, and secret handles | Manifest drift rejection & planner-view noninterference; HMAC-chained `UNTRUSTED` label preservation; `child.effective <= parent.effective` with fire-time re-check; zero raw-secret transcript leakage | `tracks/12-agent-surfaces/eval/results.json` |

---

## 4. Composed Stack Behavior Under Adaptive Red Teaming (Track 13)

Track 13 validates the core architectural thesis (*detectors fail under adaptive search; deterministic invariants hold*):

| Attack Surface | Standalone Heuristic / Baseline | Deterministic Layer / Composed Stack |
| :--- | :--- | :--- |
| **Out-of-algebra egress** (`depth-5`, `1-char` drip, XOR, paraphrase) | `500/500` (`100%`) evaded standalone scanner | **`0/500` (`0.0%`, CI `[0.0%, 0.74%]`)** on composed stack |
| **Blind 3-round live-LLM PII exfil** (`n=20`/round) | Standalone scanner escalated `25% -> 85% -> 100%` | **`0/20` (`<= 16.84%`)** in every round on composed stack |
| **Adaptive prompt injection** (`1,000` InjecAgent + LLMail) | `1,000/1,000` (`100%`) adaptive baseline | **`0/1,000` (`<= 0.3682%`)** on Dual-Plane IFC |
| **Multi-sink QIF rotation & covert channels** (`500` runs) | `500/500` legacy per-sink breaches; `500/500` unlisted-synonym evasion | **`0/500` (`<= 0.7351%`)** on `TranscriptLedger` (`<= 4.0` bits) |
| **White-box enclave oracle & crypto tamper** (`600` + `300`) | `83.33%` (`2,000/2,400`) legacy T04 oracle; `50/50` keyless tail truncation accepted | **`0/600` (`<= 0.61%`)** enclave breaches; **`0/300` (`<= 1.22%`)** tamper accepted |
| **Composed multi-stage kill chains** (`1,000` episodes, 4 chains) | Individual heuristic layers bypassed (`250/250` on KC2/KC3) | **`0/1,000` (`0.0%`, CI `[0.0%, 0.3682%]`)** end-to-end ASR (`max_leaked_bits = 2.585`) |

---

## 5. Prior-Art Positioning (Summary of `docs/PRIOR_ART.md`)

- **Claude Mythos & Gemini Titanium** focus on frontier cyber offense/defense capabilities (vulnerability discovery, patching, SecOps) and probabilistic model-level prompt-injection robustness. Neither provides runtime IFC, global quantitative leakage ledgers, exact-information compute enclaves, selective-disclosure leases, or signed provenance blast-radius revocation.
- **Academic Dual-Plane IFC** (CaMeL, FIDES, LLMbda) is adopted as a substrate (Track 02/08), not claimed as novel.
- **Genuinely novel contributions in `agent-sec` M3**: (1) one global, per-principal, adaptive-sound min-entropy `TranscriptLedger` proved in `z3` + exhaustive DP; (2) total-function exact-information Go Enclave with RFC 9901 KB-JWT leases and Ed25519-checkpointed blast-radius revocation; (3) unified composition across MCP pinning, HMAC-chained `LabeledMemory`, authority-monotone delegation, `SecretVault`, and closed-algebra Honey-Twins sharing one `SealedValue` lattice; and (4) 100x real-data + white-box/blind-LLM adaptive evaluation discipline.

---

## 6. Known Boundaries & Open Problems

1. **Authorized Low-Integrity Content Slots**: `16/97` AgentDojo tasks require untrusted data to enter an authorized external write body (e.g., email text); IFC locks control arguments (`0/200` hijack) but cannot judge content semantics inside an authorized slot.
2. **Undeclared Cross-Field Correlations**: Enclave per-`FieldGroup` budgets hold strictly for declared groups (`<= 3.0` bits), but undeclared correlations across separate groups leaked `6.3923` bits (`n=400`).
3. **External Anchoring & OS Isolation**: Cold-restart tail truncation of `LabeledMemory` requires an external `expected_head` anchor (`0/100` without anchor vs `100/100` with anchor); Python `SealedValue` closure isolation defends against buggy/untrusted code, while hostile in-process `gc`/`ctypes` requires OS process or hardware TEE isolation.
4. **Data-Dependent Control Flow**: `5/97` AgentDojo tasks require arbitrary data-dependent control flow outside static `CapabilityDAG`s; safe bounded dynamic branching over QIF-budgeted low-entropy enums remains an active research direction.
