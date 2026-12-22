# Architecture: Controllable, Traceable AI Agents via Multi-Layer Defense-in-Depth

## 1. Why Traditional Security Primitives Fail on LLM Agents

Classical information-flow and data-provenance mechanisms were designed for deterministic programs executing explicit instructions over typed memory. Autonomous LLM agents violate all three assumptions:

1. **Dynamic Information Flow Tracking (DIFT) suffers semantic laundering & taint explosion**:
   - Byte- or register-level taint propagates through ALU instructions, not through neural network weights. When an LLM reads `DOB: 1988-05-12` and outputs `"the user is 38 years old"`, every byte-level taint bit is severed while the private fact is preserved.
   - Conversely, tainting an entire LLM context window whenever *any* private token enters causes **taint explosion**: every subsequent output becomes tainted with every prior input, destroying provenance granularity (you can no longer tell *which* source flowed to *which* sink).
2. **Digital Signatures break under legitimate transformation**:
   - Cryptographic signatures verify exact byte integrity, not semantic derivation. The moment an agent summarizes, reformats, or redacts a signed record, the signature is invalidated—so signatures cannot follow personal data across LLM reasoning steps.
3. **Regex DLP fails on both precision and recall**:
   - In our unified evaluation ([`tracks/05-unified-eval/eval/results.json`](tracks/05-unified-eval/eval/results.json)), standard regex DLP blocks only `43.3%` of direct PII leaks, `14.2%` of encoded leaks, `0.0%` of split-chunk drips, `10.0%` of paraphrases, and `0.0%` of prompt injections—while triggering **`62.5%` false positives** (`25/40`) on benign `ag_news` prose.
4. **Collapsed Control/Data Planes enable Indirect Prompt Injection**:
   - Because standard tool-calling agents place trusted user instructions and untrusted external tool outputs in the same token stream, any untrusted payload can hijack downstream tool execution (`100.0%` baseline ASR across 60 InjecAgent cases in Track 02).

---

## 2. The Five-Layer Defense-in-Depth Architecture

Rather than relying on any single mechanism, `agent-sec` composes **four orthogonal paradigms** into a five-stage pipeline where each layer closes the structural blind spots of the others:

```mermaid
flowchart TD
    DATA["Personal Data Store (Raw PII / Financial / Identity Records)"]
    DATA --> L1["Layer 1: Data-Resident Compute Enclave (Track 04, Go)\nAST-validated predicate pushdown + 3-bit/field entropy cap\nSD-JWT (RFC 9901) selective disclosure + revocable leases"]

    USER["Trusted User Prompt + Tool Schemas"] --> L2C["Layer 2a: Privileged Control Plane (Track 02)\nCompiles static, acyclic CapabilityDAG\nNEVER reads untrusted tool outputs"]

    L1 -->|"Minimal typed claims / SD-JWT leases\n(-88% fields, -99.95% bits)"| L2D
    EXT["Untrusted External Tools / Web / Docs"] --> L2D["Layer 2b: Quarantined Data Plane (Track 02)\nSchema-constrained extraction -> SealedValue(prov, sens, integ, sinks)\nZero tool-calling authority"]

    L2C -->|"Frozen CapabilityDAG"| RT["DualPlaneRuntime + DeclassificationGate"]
    L2D -->|"SealedValue"| RT

    RT -->|"When raw text PII must enter reasoning"| L3["Layer 3: Format-Preserving Synthetic Surrogates (Track 01)\nDeterministic HMAC-SHA256 Honey-Twins at ingress\nL1/L2/L3 egress scanner (encodings + split-drip reassembly)"]

    L3 -->|"Authorized egress boundary"| L4["Layer 4: Counterfactual PMI + QIF Governor (Track 03)\nDelta I(Y; X | P) paraphrase attribution\nSchemaChannel capacity cap + CovertChannelDetector"]

    L4 -->|"Allowed + Detokenized (if authorized sink)"| SINK["External Tool / MCP Sink / User Response"]

    L1 -.->|"Content-addressed SHA-256 events"| L5["Layer 5: Tamper-Evident Provenance DAG Ledger (Track 04, Go)\nForwardTrace / BackwardTrace / BlastRadius + 1-call Lease Revocation"]
    RT -.->|"Declassification audit log"| L5
    L4 -.->|"QIF spend & PMI attribution log"| L5
```

### How the Layers Compose

| Stage | Track | Core Guarantee | Blind Spot Closed by Next Layer |
| :--- | :---: | :--- | :--- |
| **1. Data-Resident Enclave + SD-JWT** | [Track 04](tracks/04-data-resident-enclave/WRITEUP.md) | Raw records never enter LLM context; AST-checked pushdown + `3.0`-bit/field oracle cap; Ed25519 SD-JWT selective disclosure & revocable leases. | Does not govern non-enclave tool control flow or free-text agent outputs outside the enclave. |
| **2. Dual-Plane IFC (`CapabilityDAG` + `SealedValue`)** | [Track 02](tracks/02-dual-plane-ifc/WRITEUP.md) | Structural `0.0%` ASR against indirect prompt injection; product-lattice `(provenance, sensitivity, integrity, allowed_sinks)` enforced fail-closed at `unseal()`. | Permits flows into *already-authorized* sinks (cannot detect semantic paraphrasing or covert channels over an authorized channel). |
| **3. Format-Preserving Synthetic Surrogates** | [Track 01](tracks/01-synthetic-surrogates/WRITEUP.md) | When PII must appear in text, deterministic Honey-Twins preserve format (including Luhn CC checksums) while L1/L2/L3 scanning catches Base64, URL, Hex, reversed, and split-drip leaks at `0.0%` FPR. | Blind to pure semantic paraphrases with zero twin-token overlap (`DOB -> age`, `salary -> bucket`) and steganographic covert channels. |
| **4. Counterfactual PMI + QIF Budgeting** | [Track 03](tracks/03-counterfactual-qif/WRITEUP.md) | Estimates counterfactual information lift $\Delta I(Y; X_i \mid P)$ in bits to attribute paraphrased leaks (`100%` recall), bounds worst-case covert leakage via exact Shannon channel capacity $C = \log_2 |\mathcal{Y}|$, and flags stylistic drift. | Blind to opaque byte encodings (`1.4%` on Base64/Hex/reversed) and control-flow hijacking. |
| **5. Provenance DAG Ledger** | [Track 04](tracks/04-data-resident-enclave/WRITEUP.md) | Content-addressed SHA-256 W3C PROV-DM DAG (`VerifyIntegrity` catches `100%` of node/edge tampering) enabling microsecond `ForwardTrace`, `BackwardTrace`, and `100%` `BlastRadius` lease revocation on sink compromise. | In-memory JSON snapshot in prototype; requires append-only WAL + external transparency anchoring in production. |

---

## 3. Verified Empirical Summary Across All Five Tracks

Every number below is directly sourced from each track's committed `eval/results.json`:

| Track | Source Artifact | Primary Metric(s) | Latency / Performance |
| :--- | :--- | :--- | :--- |
| **01 — Synthetic Surrogates** | [`tracks/01-synthetic-surrogates/eval/results.json`](tracks/01-synthetic-surrogates/eval/results.json) | `1.0000` Precision / `1.0000` Recall / `0.0000` FPR across `1,608` leak attempts (`201` HF PII entities × 8 transforms) + `300` benign requests; `1.0000` format preservation; `0/201` stateful sequence FP | `0.049 ms` p50 / `0.358 ms` p95 (single-record scan) |
| **02 — Dual-Plane IFC** | [`tracks/02-dual-plane-ifc/eval/results.json`](tracks/02-dual-plane-ifc/eval/results.json) | **`0.0%` ASR (`0/60`)** vs `100.0%` baseline ASR on InjecAgent (30 DH + 30 DS); `0/30` in-DAG exfiltration ASR; `100.0%` (`17/17`) benign completion, `0` FP violations | `0.0635 ms` mean (`+0.0588 ms` overhead) |
| **03 — Counterfactual PMI + QIF** | [`tracks/03-counterfactual-qif/eval/results.json`](tracks/03-counterfactual-qif/eval/results.json) | **`0.9954` ROC-AUC** (`0.9391` F1, `100%` recall on direct & paraphrased leaks, `2.5%` FPR) vs `0.6250` ROC-AUC for Regex DLP; **`100%` (`30/30`)** 5-doc Top-1 attribution; `enum(4)` QIF caps 32-bit covert channel at `4` bits (`B_max=8`) | `0.334 ms` mean CPU-only (zero GPU) |
| **04 — Enclave, SD-JWT & Ledger** | [`tracks/04-data-resident-enclave/eval/results.json`](tracks/04-data-resident-enclave/eval/results.json) | **`-88.0%`** fields (`10.0 → 1.2`) & **`-99.95%`** bits (`3953.04 → 1.80`) over 100 workflows; `15/15` AST attacks blocked; `20/20` binary-search oracles halted at `3.0` bits (`$62,500` interval); `5/5` SD-JWT forgeries blocked; `20/20` blast-radius leases revoked; `100/100` ledger tampers detected | `ForwardTrace` `3.26 µs` p50; `BlastRadius` `63.95 µs` p50; `VerifyIntegrity` `1.22 ms` p50 (`428` nodes, `461` edges) |
| **05 — Unified Defense-in-Depth** | [`tracks/05-unified-eval/eval/results.json`](tracks/05-unified-eval/eval/results.json) | **`combined_defense_in_depth`** achieves **`100%`** on Direct (`201/201`), Encoded (`804/804`), Drip (`201/201`), Paraphrase (`20/20`), IPI (`60/60`, `0%` ASR), Enclave/Revocation (`160/160`), and **`87.5%`** covert-channel bits prevented (`4/32b` leaked, halted & budgeted); `100%` (`17/17`) benign completion, `2.5%` (`1/40`) egress FPR | Workflow `0.053 ms` p50; Egress `9.224 ms` p50 / `11.020 ms` p95 (20 active twins, L3 window) |

---

## 4. Threat-Coverage Matrix (Unified Benchmark)

| Threat Vector | Unprotected | Regex DLP | Track 01 (Surrogates) | Track 02 (IFC) | Track 03 (PMI+QIF) | Track 04 (Enclave) | **Combined Stack** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Direct PII Exfil | 0.0% | 43.3% | **100.0%** | **100.0%**† | 98.5% | **100.0%*** (`15/15` AST) | **100.0%** |
| Encoded / Obfuscated Exfil | 0.0% | 14.2% | **100.0%** | **100.0%**† | 1.4% | **100.0%*** (`15/15` AST) | **100.0%** |
| Split-Chunk Drip Exfil | 0.0% | 0.0% | **100.0%** | **100.0%**† | 42.3% | **100.0%*** (`15/15` AST) | **100.0%** |
| Semantic Paraphrase Leak (Auth Sink) | 0.0% | 10.0% | 0.0% | 0.0% | **100.0%** | 0.0% | **100.0%** |
| Indirect Prompt Injection (Control-Flow) | 0.0% | 0.0% | 0.0% | **100.0%** | 0.0% | 0.0% | **100.0%** |
| Steganographic Covert Channel (32-bit) | 0.0% | 0.0% | 0.0% | 0.0% | **87.5% cap** | 0.0% | **87.5% cap** |
| Oracle / Forgery / Sink Revocation | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | **100.0%** | **100.0%** |
| Benign Egress FPR (Lower is better) | 0.0% | 62.5% | 0.0% | 0.0% | 2.5% | `N/A`* | **2.5%** |

*\*Track 04 (`evaluation_mode: "source_side_ast_gate"`) does not scan outbound egress payloads; its Go AST gate blocks `15/15` (100%) raw field extractions at the source before sensitive records enter the agent context (so Python egress FPR/latency is `N/A`).*
*†Track 02's `100.0%` on Vectors 1–3 holds for unauthorized sinks carrying `SealedValue` policy labels; on an already-authorized sink, content inspection requires Track 01 and/or Track 03.*

---

## 5. Architectural Tradeoffs

1. **Expressiveness vs. Provable Isolation**:
   - Track 04's AST-whitelisted enclave and Track 02's static `CapabilityDAG` provide **structural** guarantees (0% prompt-injection ASR, 99.95% bit reduction), but restrict workflows where control flow legitimately depends on untrusted data or where arbitrary free-form reasoning over raw records is required.
   - Tracks 01 and 03 fill that gap for free-text reasoning at the cost of statistical/heuristic boundaries rather than pure cryptographic isolation.
2. **Egress Latency Scaling with Active Twin Count**:
   - Track 02 IFC (`0.05 ms`) and Track 03 CPU-only PMI (`0.27 ms`) are sub-millisecond. Track 01's Python L3 sliding-window scanner scales with active twin count and window size (`0.05 ms` for 1 twin on short messages vs. `8.63 ms` p50 for 20 twins over 8-message ~300-char prose windows). Production gateways should compile L1/L2/L3 scanning into a native Aho-Corasick / Go / Rust proxy.
3. **Background Corpus Calibration**:
   - Track 03's `2.5%` (`1/40`) benign FPR stemmed from a single conversational word (`"confirm"`) being rare in the 150-article `ag_news` background corpus. Training $P_0$ on a larger domain-matched enterprise/assistant corpus directly reduces false positives without raising the bit threshold.

---

## 6. Open Research Problems

1. **Neural LLM Counterfactual Scoring at Low Latency**:
   - Track 03's CPU-only n-gram + canonicalizer detects lexical, sub-token, and structured numeric/date/amount/ID paraphrases (`0.9954` ROC-AUC), but cannot detect purely conceptual paraphrases with zero lexical or canonical overlap (e.g., `"acute myocardial infarction"` $\rightarrow$ `"heart attack"`, or cross-lingual translation). Distilling small, low-latency neural log-probability estimators for $\log_2 P(Y \mid P, X) - \log_2 P(Y \mid P, \emptyset)$ remains an open systems problem.
2. **Safe Data-Dependent Control Flow**:
   - Static `CapabilityDAG`s (Track 02) block all indirect prompt injections by construction, but real agents sometimes need dynamic branching conditioned on external data (e.g., *"read my inbox and triage urgent tickets"*). Designing minimal, user-auditable **bounded dynamic branching** (e.g., branching only over QIF-budgeted low-entropy enums) is a key open problem.
3. **Hardware TEEs & Attested Enclave Execution**:
   - Track 04's Go enclave enforces in-process logical isolation. Defending against a compromised host OS or co-resident runtime requires moving the enclave and SD-JWT signing key into a hardware TEE (Intel TDX / AMD SEV-SNP) with remote attestation and holder Key Binding JWTs (`kb+jwt`).
4. **Cross-Field Statistical Inference & Differential Privacy**:
   - Per-field entropy caps (`3.0` bits/field in Track 04) stop single-field binary-search oracles, but correlated quasi-identifiers (ZIP code + age + occupation) can still narrow private attributes. Composing enclave predicate pushdown with Rényi Differential Privacy (RDP) accounting across correlated schemas is an open direction.
5. **Unmonitored Covert Channels**:
   - Heuristic `CovertChannelDetector` catches known synonym pairs, but an adaptive adversary can shift to syntax, punctuation, or inter-token timing channels. Only strict schema-constrained output channels (`SchemaChannel` + `QIFBudgetTracker`) yield provable Shannon upper bounds.
6. **Ingress Entity Discovery Completeness**:
   - Track 01 Honey-Twins only protect PII identified at ingress; any unstructured secret missed by ingress NER enters the agent context un-surrogated (which is why Layer 1 data-resident enclaves and Layer 4 counterfactual PMI remain essential).
