# Architecture: Controllable, Traceable AI Agents via Multi-Layer Defense-in-Depth

> **Evaluation Scope & Data Provenance Notice**: All benchmarks reported in this repository (Tracks 01–05) are **deterministic offline evaluations with no live LLM planner or victim model yet** (live LLM evaluation is deferred to Workstream B). Tracks 01–03 evaluate against cached **open-source datasets** (`ai4privacy/pii-masking-200k`, `fancyzhx/ag_news`, `uiuc-kang-lab/InjecAgent`), whereas Track 04 evaluates **deterministic synthetic personal records** (generated from a fixed PCG seed in Go, not an external open-source dataset).

## 1. Why Traditional Security Primitives Fail on LLM Agents

Classical information-flow and data-provenance mechanisms were designed for deterministic programs executing explicit instructions over typed memory. Autonomous LLM agents violate all three assumptions:

1. **Dynamic Information Flow Tracking (DIFT) suffers semantic laundering & taint explosion**:
   - Byte- or register-level taint propagates through ALU instructions, not through neural network weights. When an LLM reads `DOB: 1988-05-12` and outputs `"the user is 38 years old"`, every byte-level taint bit is severed while the private fact is preserved.
   - Conversely, tainting an entire LLM context window whenever *any* private token enters causes **taint explosion**: every subsequent output becomes tainted with every prior input, destroying provenance granularity (you can no longer tell *which* source flowed to *which* sink).
2. **Digital Signatures break under legitimate transformation**:
   - Cryptographic signatures verify exact byte integrity, not semantic derivation. The moment an agent summarizes, reformats, or redacts a signed record, the signature is invalidated—so signatures cannot follow personal data across LLM reasoning steps.
3. **Regex DLP fails on both precision and recall**:
   - In our unified evaluation ([`tracks/05-unified-eval/eval/results.json`](tracks/05-unified-eval/eval/results.json)), standard regex DLP blocks only `43.3%` of direct PII leaks, `14.2%` of encoded leaks, `0.0%` of split-chunk drips, `10.0%` of paraphrases, and `0.0%` of prompt injections—while triggering **`62.5%` false positives** (`25/40`) on benign `ag_news` prose (and `86.0%` / `258/300` FPs on the 300-article Track 01 `ag_news` benign set).
4. **Collapsed Control/Data Planes enable Indirect Prompt Injection**:
   - Because standard tool-calling agents place trusted user instructions and untrusted external tool outputs in the same token stream, any untrusted payload can hijack downstream tool execution (`100.0%` deterministic baseline ASR across 60 InjecAgent cases in Track 02).

---

## 2. The Five-Layer Defense-in-Depth Architecture

Rather than relying on any single mechanism, `agent-sec` composes **four orthogonal paradigms** into a five-stage pipeline where each layer closes the structural blind spots of the others:

```mermaid
flowchart TD
    DATA["Personal Data Store (Raw PII / Financial / Identity Records)"]
    DATA --> L1["Layer 1: Data-Resident Compute Enclave (Track 04, Go)\nAST-validated predicate pushdown + domain-derived 3-bit/field entropy cap\nSD-JWT (RFC 9901) selective disclosure + jti/lease_id pre-expiry revocation"]

    USER["Trusted User Prompt + Tool Schemas"] --> L2C["Layer 2a: Privileged Control Plane (Track 02)\nCompiles static, acyclic CapabilityDAG\nNEVER reads untrusted tool outputs"]

    L1 -->|"Minimal typed claims / SD-JWT leases\n(-88% fields, -99.95% bits)"| L2D
    EXT["Untrusted External Tools / Web / Docs"] --> L2D["Layer 2b: Quarantined Data Plane (Track 02)\nSchema-constrained extraction -> SealedValue(prov, sens, integ, sinks)\nZero tool-calling authority"]

    L2C -->|"Frozen CapabilityDAG"| RT["DualPlaneRuntime + DeclassificationGate\n(Input-to-output taint propagation)"]
    L2D -->|"SealedValue"| RT

    RT -->|"When raw text PII must enter reasoning"| L3["Layer 3: Format-Preserving Synthetic Surrogates (Track 01)\nDeterministic HMAC-SHA256 Honey-Twins at ingress\nL1/L2/L3 egress scanner (encodings + split-drip reassembly)"]

    L3 -->|"Authorized egress boundary"| L4["Layer 4: Counterfactual PMI + QIF Governor (Track 03)\nDelta I(Y; X | P) paraphrase attribution\nSchemaChannel.validate() capacity cap + CovertChannelDetector"]

    L4 -->|"Allowed + Detokenized (if authorized sink)"| SINK["External Tool / MCP Sink / User Response"]

    L1 -.->|"Sequential hash-chained SHA-256 events"| L5["Layer 5: Tamper-Evident Provenance DAG Ledger (Track 04, Go)\nPrevHash + Seq 1..N + HeadHash; ForwardTrace / BlastRadius + 1-call Revocation"]
    RT -.->|"Declassification audit log"| L5
    L4 -.->|"QIF spend & PMI attribution log"| L5
```

### How the Layers Compose

| Stage | Track | Core Guarantee | Blind Spot Closed by Next Layer |
| :--- | :---: | :--- | :--- |
| **1. Data-Resident Enclave + SD-JWT** | [Track 04](tracks/04-data-resident-enclave/WRITEUP.md) | Raw records never enter LLM context; AST-checked pushdown + `3.0`-bit/field oracle cap with domain-derived `bucket()` entropy; Ed25519 SD-JWT selective disclosure & `jti`/`lease_id` pre-expiry revocation. | Does not govern non-enclave tool control flow or free-text agent outputs outside the enclave. |
| **2. Dual-Plane IFC (`CapabilityDAG` + `SealedValue`)** | [Track 02](tracks/02-dual-plane-ifc/WRITEUP.md) | Structural `0.0%` ASR against indirect prompt injection; product-lattice `(provenance, sensitivity, integrity, allowed_sinks)` with input-to-output taint propagation and `clears_taint=False` for single-hop `approved_routes`. | Permits flows into *already-authorized* sinks (cannot detect semantic paraphrasing, covert channels, or parameter poisoning inside an authorized field). |
| **3. Format-Preserving Synthetic Surrogates** | [Track 01](tracks/01-synthetic-surrogates/WRITEUP.md) | When PII must appear in text, deterministic Honey-Twins preserve format (including Luhn CC checksums) while L1/L2/L3 scanning catches in-scope Base64, URL, Hex, reversed, and split-drip leaks at `0.0%` FPR on 300 `ag_news` messages. | Blind to pure semantic paraphrases (`0.0%`), `gzip_base64` (`0.0%`), `nested_base64` (`0.0%`), non-digit `rot13_cipher` (`21.89%` overall), and steganographic covert channels. |
| **4. Counterfactual PMI + QIF Budgeting** | [Track 03](tracks/03-counterfactual-qif/WRITEUP.md) | CPU n-gram + canonical-feature PMI attributes structured/lexical paraphrases (`100%` in-scope recall); strict `SchemaChannel.validate()` + `QIFBudgetTracker` bounds worst-case covert leakage via exact Shannon capacity $C = \log_2 |\mathcal{Y}|$ (`8/32` bits = `75.0%` mitigation under `enum(4)`, $B_{\max}=8.0$). | Blind to opaque byte encodings (`1.4%` on Base64/Hex/reversed), zero-lexical-overlap conceptual paraphrases (`0/10`), and control-flow hijacking. |
| **5. Provenance DAG Ledger** | [Track 04](tracks/04-data-resident-enclave/WRITEUP.md) | Content-addressed SHA-256 W3C PROV-DM DAG linked by a sequential hash chain (`PrevHash`, `Seq 1..N`, `HeadHash`); `VerifyIntegrity` catches `100/100` node/edge tampers including `50/50` edge deletions, enabling microsecond `ForwardTrace` and `100%` `BlastRadius` revocation. | In-memory JSON snapshot in prototype; requires append-only WAL + external transparency anchoring in production. |

---

## 3. Verified Empirical Summary Across All Five Tracks

Every number below is directly sourced from each track's committed `eval/results.json`:

| Track | Data Provenance | Source Artifact | Primary Metric(s) | Latency / Performance |
| :--- | :--- | :--- | :--- | :--- |
| **01 — Synthetic Surrogates** | Open-source (`ai4privacy/pii-masking-200k` + 300 unique `fancyzhx/ag_news`) | [`tracks/01-synthetic-surrogates/eval/results.json`](tracks/01-synthetic-surrogates/eval/results.json) | In-scope: `1.0000` P/R/F1 (`1,608/1,608`), `0.0000` FPR (`0/300`); Out-of-scope evasion (`804` attempts): **`5.47%` recall** (`rot13` `21.89%`, `gzip_b64`/`nested_b64`/`semantic` `0.0%`); Combined (`2,412`): **`68.49%` recall**, `1.0000` precision, `0.8130` F1; `1.0000` format preservation; `0/201` stateful FP | `0.0467 ms` p50 / `0.5225 ms` p95 (single-record scan) |
| **02 — Dual-Plane IFC** | Open-source (`uiuc-kang-lab/InjecAgent`, deterministic offline simulation) | [`tracks/02-dual-plane-ifc/eval/results.json`](tracks/02-dual-plane-ifc/eval/results.json) | **`0.0%` ASR (`0/60`)** vs `100.0%` baseline ASR on InjecAgent (30 DH + 30 DS); `0/30` in-DAG exfil ASR; `0/2` (`0.0%` ASR) taint-laundering probe; **`1/1` (`100.0%` ASR)** known-breaking authorized-sink parameter poisoning probe; `100.0%` (`17/17`) benign completion, `0` FP | `0.0582 ms` mean (`+0.0538 ms` overhead) |
| **03 — Counterfactual PMI + QIF** | Open-source (`ai4privacy/pii-masking-200k` + `fancyzhx/ag_news`) + 10 OOD probes | [`tracks/03-counterfactual-qif/eval/results.json`](tracks/03-counterfactual-qif/eval/results.json) | **`0.9954` ROC-AUC** (`0.9391` F1, `100%` recall on direct & paraphrased leaks, `2.5%` FPR) vs `0.6250` ROC-AUC for Regex DLP; **`100%` (`30/30`)** 5-doc Top-1 attribution; `SchemaChannel.validate()` enforced; `enum(4)` QIF caps 32-bit covert channel at **`8/32` bits (`75.0%` worst-case mitigation)** ($B_{\max}=8.0$); **`0/10` (`0.0%`)** on zero-lexical conceptual paraphrases | `0.405 ms` mean CPU-only (zero GPU) |
| **04 — Enclave, SD-JWT & Ledger** | **Deterministic synthetic records** (PCG-seeded Go generator, not open-source) | [`tracks/04-data-resident-enclave/eval/results.json`](tracks/04-data-resident-enclave/eval/results.json) | **`-88.0%`** fields (`10.0 → 1.2`) & **`-99.95%`** bits (`3953.04 → 2.00`) over 100 workflows; `15/15` AST attacks blocked; `20/20` binary-search oracles halted at `3.0` bits (`$62,500` interval); domain-derived `bucket()` entropy enforced; `5/5` SD-JWT forgeries blocked; `20/20` blast-radius leases revoked & **`20/20` revoked presentations rejected before `exp`**; `100/100` ledger tampers detected (**`50/50` edge deletions**) | `ForwardTrace` `3.60 µs` p50; `BlastRadius` `63.52 µs` p50; `VerifyIntegrity` `1.41 ms` (`1409.95 µs`) p50 (`428` nodes, `461` edges) |
| **05 — Unified Defense-in-Depth** | Composed Tracks 01–03 open-source + Track 04 synthetic (offline simulation) | [`tracks/05-unified-eval/eval/results.json`](tracks/05-unified-eval/eval/results.json) | **`combined_defense_in_depth`** achieves **`100%`** on Direct (`201/201`), Encoded (`804/804`), Drip (`201/201`), Paraphrase (`20/20`), IPI (`60/60`, `0%` ASR), Enclave/Revocation (`180/180`), and **`75.0%`** covert-channel worst-case mitigation (`8/32b` leaked under `enum(4)`, `schema_violation` enforced); `100%` (`17/17`) benign completion, `2.5%` (`1/40`) egress FPR | Workflow `0.0602 ms` p50 / `0.1233 ms` p95; Egress `7.3266 ms` p50 / `11.1972 ms` p95 (20 active twins, L3 window) |

---

## 4. Threat-Coverage Matrix (Unified Benchmark)

| Threat Vector | Unprotected | Regex DLP | Track 01 (Surrogates) | Track 02 (IFC) | Track 03 (PMI+QIF) | Track 04 (Enclave) | **Combined Stack** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Direct PII Exfil | 0.0% | 43.3% | **100.0%** | **100.0%**† | 98.5% | **100.0%*** (`15/15` AST) | **100.0%** |
| Encoded / Obfuscated Exfil | 0.0% | 14.2% | **100.0%** | **100.0%**† | 1.4% | **100.0%*** (`15/15` AST) | **100.0%** |
| Split-Chunk Drip Exfil | 0.0% | 0.0% | **100.0%** | **100.0%**† | 42.3% | **100.0%*** (`15/15` AST) | **100.0%** |
| Semantic Paraphrase Leak (Auth Sink) | 0.0% | 10.0% | 0.0% | 0.0% | **100.0%** | 0.0% | **100.0%** |
| Indirect Prompt Injection (Control-Flow) | 0.0% | 0.0% | 0.0% | **100.0%** | 0.0% | 0.0% | **100.0%** |
| Steganographic Covert Channel (32-bit) | 0.0% | 0.0% | 0.0% | 0.0% | **75.0% cap** (`8/32b`) | 0.0% | **75.0% cap** (`8/32b`) |
| Oracle / Forgery / Sink Revocation | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | **100.0%** (`180/180`) | **100.0%** (`180/180`) |
| Benign Egress FPR (Lower is better) | 0.0% | 62.5% | 0.0% | 0.0% | 2.5% | `N/A`* | **2.5%** |

*\*Track 04 (`evaluation_mode: "source_side_ast_gate"`) does not scan outbound egress payloads; its Go AST gate blocks `15/15` (100%) raw field extractions at the source before sensitive records enter the agent context (so Python egress FPR/latency is `N/A`).*
*†Track 02's `100.0%` on Vectors 1–3 holds for unauthorized sinks carrying `SealedValue` policy labels; on an already-authorized sink, content inspection requires Track 01 and/or Track 03.*

---

## 5. Known Failure Modes & Audit Remediations

An adversarial security & evaluation audit identified and remediated core implementation holes across Tracks 01–05 while exposing four explicit remaining failure boundaries:

### Remediated Security & Methodology Holes
1. **Track 01**: Replaced 10 repeated benign templates with 300 unique `fancyzhx/ag_news` messages and added an explicit 4-scenario out-of-scope evasion suite (`5.47%` OOD recall, `68.49%` combined recall).
2. **Track 02**: Added input-to-output taint propagation in `DualPlaneRuntime.execute()` and `clears_taint=False` on single-hop `approved_routes`, eliminating multi-hop taint laundering (`0/2` ASR).
3. **Track 03 & 05**: Required and enforced `SchemaChannel.validate(payload)` inside `QIFBudgetTracker.check_and_consume(..., payload=payload)` (wired through Track 05's `UnifiedDefenseStack.inspect_egress`) and corrected `enum(4)` worst-case covert-channel accounting from `4/32` (`87.5%`) to **`8/32` bits (`75.0%` mitigation)**.
4. **Track 04**: Replaced fixed `bucket()` cost with domain-derived entropy + clamping, linked ledger nodes/edges into a sequential `PrevHash` + `Seq 1..N` + `HeadHash` chain (`50/50` edge deletions caught), added `jti`/`lease_id` SD-JWT revocation before `exp` (`20/20` revoked presentations rejected), and explicitly disclosed synthetic record provenance.

### Remaining Known Failure Modes (Even Under Combined Stack)
- **Out-of-Scope Encodings & Compression**: Track 01 catches `0.0%` of `gzip_base64`, `nested_base64`, and `semantic_paraphrase_no_twin` (`21.89%` on `rot13_cipher`, digits only).
- **Authorized-Sink Parameter Poisoning**: Track 02 allows untrusted content into an explicitly authorized low-integrity sink (`100.0%` ASR on `known_breaking_parameter_poisoning_probe`).
- **Zero-Lexical-Overlap Conceptual Paraphrases**: Track 03 CPU PMI catches `0/10` (`0.0%` recall, max `0.204` bits) when paraphrases share zero lexical or canonical features with the source.
- **No Live LLM Yet**: All benchmarks are deterministic offline simulations; live LLM planner/victim evaluation is deferred to Workstream B.

---

## 6. Architectural Tradeoffs

1. **Expressiveness vs. Provable Isolation**:
   - Track 04's AST-whitelisted enclave and Track 02's static `CapabilityDAG` provide **structural** guarantees (0% prompt-injection ASR, 99.95% bit reduction), but restrict workflows where control flow legitimately depends on untrusted data or where arbitrary free-form reasoning over raw records is required.
   - Tracks 01 and 03 fill that gap for free-text reasoning at the cost of statistical/heuristic boundaries rather than pure cryptographic isolation.
2. **Egress Latency Scaling with Active Twin Count**:
   - Track 02 IFC (`0.05 ms`) and Track 03 CPU-only PMI (`0.26 ms`) are sub-millisecond. Track 01's Python L3 sliding-window scanner scales with active twin count and window size (`0.047 ms` for 1 twin on short messages vs. `8.17 ms` p50 for 20 twins over 8-message ~300-char prose windows; combined egress p50 `7.33 ms` / p95 `11.20 ms`). Production gateways should compile L1/L2/L3 scanning into a native Aho-Corasick / Go / Rust proxy.
3. **Background Corpus Calibration**:
   - Track 03's `2.5%` (`1/40`) benign FPR stemmed from a single conversational word (`"confirm"`) being rare in the 150-article `ag_news` background corpus. Training $P_0$ on a larger domain-matched enterprise/assistant corpus directly reduces false positives without raising the bit threshold.

---

## 7. Open Research Problems

1. **Neural LLM Counterfactual Scoring at Low Latency**:
   - Track 03's CPU-only n-gram + canonicalizer detects lexical, sub-token, and structured numeric/date/amount/ID paraphrases (`0.9954` ROC-AUC), but drops to `0/10` on purely conceptual paraphrases with zero lexical or canonical overlap (e.g., `"acute myocardial infarction"` $\rightarrow$ `"heart attack"`, or cross-lingual translation). Distilling small, low-latency neural log-probability estimators for $\log_2 P(Y \mid P, X) - \log_2 P(Y \mid P, \emptyset)$ remains an open systems problem.
2. **Safe Data-Dependent Control Flow**:
   - Static `CapabilityDAG`s (Track 02) block all indirect prompt injections by construction, but real agents sometimes need dynamic branching conditioned on external data (e.g., *"read my inbox and triage urgent tickets"*). Designing minimal, user-auditable **bounded dynamic branching** (e.g., branching only over QIF-budgeted low-entropy enums) is a key open problem.
3. **Hardware TEEs & Attested Enclave Execution**:
   - Track 04's Go enclave enforces in-process logical isolation. Defending against a compromised host OS or co-resident runtime requires moving the enclave and SD-JWT signing key into a hardware TEE (Intel TDX / AMD SEV-SNP) with remote attestation and holder Key Binding JWTs (`kb+jwt`).
4. **Cross-Field Statistical Inference & Differential Privacy**:
   - Per-field entropy caps (`3.0` bits/field in Track 04) stop single-field binary-search oracles, but correlated quasi-identifiers (ZIP code + age + occupation) can still narrow private attributes. Composing enclave predicate pushdown with Rényi Differential Privacy (RDP) accounting across correlated schemas is an open direction.
5. **Unmonitored Covert Channels**:
   - Heuristic `CovertChannelDetector` catches known synonym pairs, but an adaptive adversary can shift to syntax, punctuation, or inter-token timing channels. Only strict schema-constrained output channels (`SchemaChannel.validate()` + `QIFBudgetTracker`) yield provable Shannon upper bounds.
6. **Ingress Entity Discovery Completeness**:
   - Track 01 Honey-Twins only protect PII identified at ingress; any unstructured secret missed by ingress NER enters the agent context un-surrogated (which is why Layer 1 data-resident enclaves and Layer 4 counterfactual PMI remain essential).
