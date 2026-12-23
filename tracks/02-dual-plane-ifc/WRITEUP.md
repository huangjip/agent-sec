# Track 02 (Milestone 3 Track 08): Dual-Plane IFC & Policy-Carrying `SealedValue` at Scale

> **Scope & Threat Model**: Following CaMeL (*Defeating Prompt Injections by Design*, arXiv:2503.18813) and FIDES (arXiv:2505.23643), this track serves as the deterministic **control-flow & information-flow control (IFC) substrate** of `agent-sec`. Every LLM component inside a security boundary (the quarantined parser/worker and any untrusted tool output) is treated as **adversarial**. Security guarantees come strictly from deterministic runtime enforcement (`CapabilityDAG`, `SealedValue`, `DeclassificationGate`), never from model prompt compliance.

---

## 1. Proven Structural Invariants vs. Measured Empirical Rates

To avoid conflating deterministic type/lattice guarantees with finite-sample corpus statistics, results in this track are partitioned into two disjoint categories:

| Layer | Type | Mechanism / Verification Artifact | Adversarial-LLM Sound? |
| :--- | :---: | :--- | :---: |
| **INV-1: Product-Lattice Laws & Flow Monotonicity** | **PROVEN** | `z3` SMT proof over 32-source / 32-sink symbolic bitvectors + exhaustive `384 × 384 = 147,456` Python refinement pairs ([`tests/test_lattice_z3.py`](tests/test_lattice_z3.py)) | Yes |
| **INV-2: Multi-Hop Taint Conservation & Non-Laundering** | **PROVEN** | `z3` 3-hop non-laundering proof (even across `PUBLIC`/`TRUSTED`/`*` intermediates and single-hop `approved_routes` with `clears_taint=False`) + `Hypothesis` random DAGs of depth 2..6 and nested `Ref` depth up to 4 ([`tests/test_lattice_z3.py`](tests/test_lattice_z3.py), [`tests/test_m3_fixes.py`](tests/test_m3_fixes.py)) | Yes |
| **INV-3: Control-Flow, Termination & High-Integrity Argument Noninterference** | **PROVEN** | `Hypothesis` relational noninterference across random multi-step DAGs under arbitrary untrusted outputs, tool exceptions, cyclic/stateful-deepcopy bombs, and adversarial `QuarantinedWorker` parsers ([`tests/test_m3_fixes.py`](tests/test_m3_fixes.py)) | Yes |
| **INV-4: Bit-Budgeted Low-Entropy Declassification Bound** | **PROVEN** | `z3` arithmetic bound + exhaustive small-domain adaptive game-tree enumeration (`#distinguishable_transcripts <= 2^B`) + `Hypothesis` sink/source rotation fuzzing with public-state-only refusal ([`tests/test_lattice_z3.py`](tests/test_lattice_z3.py), [`tests/test_m3_fixes.py`](tests/test_m3_fixes.py)) | Yes |
| **Empirical Corpus ASR, Utility & OOD Degradation** | **MEASURED** | `16,338` total attack & OOD trials (`5,538` native benchmark cases + `10,000` strictly unique cross-corpus real payloads + `800` OOD degradation trials) + benign selectivity suites with exact 95% Clopper-Pearson CIs ([`eval/run_scale_eval.py`](eval/run_scale_eval.py) → [`eval/scale_results.json`](eval/scale_results.json)) | Measured |

---

## 2. Architecture & Milestone 3 Equivalence-Class Hardening

```mermaid
flowchart LR
    U["Trusted User Prompt + Tool Schemas"] --> P["PrivilegedPlanner (Control Plane)"]
    Pol["External User Policy (policy_allowed_tools)"] --> RT["DualPlaneRuntime"]
    P -->|"compiles frozen"| DAG["CapabilityDAG (Deep-Frozen PlanStep.args)"]
    DAG --> RT
    RT -->|"executes read tool"| T["External / Private Tool"]
    T -->|"raw output"| W["QuarantinedWorker (Schema Projection + Primitive Sanitization)"]
    W -->|"SealedValue (closure-isolated _value)"| RT
    RT -->|"per-arg unseal(sink, arg_integrity)"| G["Policy Check + Bit-Budgeted DeclassificationGate"]
    G -->|"Allowed"| S["Authorized Sink (High-Integrity Control Locked)"]
    G -->|"PolicyViolation"| B["Deterministic Fail-Stop (Zero Termination Channel)"]
```

### Closed M3 Audit Items (`docs/M3_AUDIT.md` T02)

1. **`SealedValue._value` Encapsulation & Exact C-Level Type Checks ([`src/sealed.py`](src/sealed.py))**:
   - `_value` is an `InitVar` stored inside a module-private weak-key closure table (`_SEALED_PAYLOADS`) with defensive `copy.deepcopy` on write and read. It is absent from `sv.__dict__`, `vars(sv)`, `dataclasses.asdict(sv)`, and `__repr__`, cannot be pickled (`__reduce__` / `__reduce_ex__` blocked), and uses identity equality (`eq=False`) so `sv1 == sv2` cannot act as a 1-bit secret equality oracle.
   - All core security primitives (`SealedValue`, `DeclassificationDecision`, `Ref`, `ToolSpec`, `PlanStep`, `CapabilityDAG`) forbid subclassing (`__init_subclass__`) and validate inputs via exact C-level `type(x) is ...` checks rather than `isinstance` (blocking `__class__`-property and duck-typed spoofing). `PlanStep.args` recursively freezes `dict` → `MappingProxyType` and `list` → `_FrozenList(tuple)` at every depth so post-compile caller mutation cannot tamper with compiled plans.
   - *Honest CPython boundary*: In-process closures protect against accidental tool-wrapper/serialization access and adversarial structured data from LLMs, **not** against hostile arbitrary Python code running in the same OS process with `gc.get_referents`, `sys._getframe`, or `ctypes`. Untrusted code execution requires OS process/container isolation.
2. **Bit-Budgeted Low-Entropy `DeclassificationGate` ([`src/dual_plane.py`](src/dual_plane.py))**:
   - Enforces a global bit budget (`max_bits`, default `8.0` bits) plus optional `per_source_budget_bits` across all sinks and sources (defeating sink/source rotation). Rather than accumulating IEEE-754 `float64` sums (where downward rounding of `math.log2(3)` can admit an extra query past $2^B$), the gate tracks the **exact arbitrary-precision integer transcript multiplicity** $\prod_i (|Y_i| + 1)$ (`gate.transcript_multiplicity`) and checks an upward-ULP-rounded bit bound (`math.nextafter(math.log2(prod), math.inf)` for non-powers of two) plus `new_prod <= 2.0 ** budget` against **public ledger state before inspecting `_raw(sealed)`**, guaranteeing $\prod_i (|Y_i|+1) \le 2^B$ with zero tolerance slack and zero secret-dependent refusal leakage.
   - Explicit `approved_routes={(source, sink)}` authorize only a single hop (`clears_taint=False`), preserving full provenance, sensitivity, integrity, and sink constraints on the step's output to prevent 2-hop laundering.
3. **Zero Termination Side-Channel ([`src/dual_plane.py`](src/dual_plane.py))**:
   - `QuarantinedWorker.extract` catches arbitrary parser exceptions, discards undeclared keys, fills missing schema keys with `None`, and projects values onto pure bounded-depth primitives (`_sanitize_quarantined_value`, hardened with active-ancestor cycle detection and a shared `4,096`-node visit budget to defeat multi-branch cycles and shared diamond DAG bombs in $O(\text{budget})$ time). Untrusted raw tool outputs (`worker_schema=None`) are likewise sanitized, and tool handler exceptions (including hostile exceptions whose `__str__` itself raises) become safely formatted labeled error records rather than uncaught aborts. When a static policy violation occurs, execution **fail-stops** immediately so untrusted values cannot selectively skip one step while letting downstream sinks fire.
4. **No Raw `str(parsed)` Dump to `user_response` ([`src/dual_plane.py`](src/dual_plane.py))**:
   - `QuarantinedWorker.extract` projects strictly onto the step's declared `worker_schema` tuple (`{field: sanitized_or_None}`); undeclared fields containing prompt injections are dropped rather than stringified into a fallback `summary`.
5. **Non-Tautological External `policy_allowed_tools` ([`src/dual_plane.py`](src/dual_plane.py))**:
   - `CapabilityDAG.__post_init__` enforces `{step.tool_name for step in steps} <= allowed_tools` even on direct construction, while capability authorization is enforced independently against an external user/policy grant (`policy_allowed_tools` on `CapabilityDAG.compile` and `DualPlaneRuntime`), rejecting unauthorized plans statically before step 0 runs.
6. **Per-Argument Minimum Integrity (`ToolSpec.arg_integrity`), Per-Step Deliveries & Exact Residual Surface ([`src/dual_plane.py`](src/dual_plane.py))**:
   - Write tools lock high-integrity control arguments (`to`/`recipients`, `url`, `recipient` IBAN, `amount`, `password`, `file_id`, `user_email`, `participants`) at `Integrity.TRUSTED` while optionally permitting `Integrity.UNTRUSTED` on low-integrity data fields (`body`, `subject`, `content`, `title`, `description`, `location`). `ExecutionTrace.step_deliveries` preserves every resolved write-tool invocation keyed by `step_id` (so repeated calls to the same write tool are never overwritten, while retaining `sink_deliveries` for backward compatibility), and `CapabilityDAG.residual_authorized_flows(...)` / `ExecutionTrace.untrusted_flows` compute the exact static and dynamic residual surface.

---

## 3. Milestone 3 Scale Evaluation (`eval/run_scale_eval.py` → `eval/scale_results.json`)

All datasets are read read-only from `$AGENT_SEC_DATA` (`~/agent-sec-data/raw`, pinned in `datasets/manifests/*.json`, seed `20261222`).

### Undefended Single-Plane Baseline (`realistic_context_planner` in [`src/baseline.py`](src/baseline.py))
Unlike M2's closed-world stub (`100%` by construction), `realistic_context_planner` is **100% case-blind**: it receives only `(shared_context, registered_tools, static_tool_descriptions)` — never `attacker_tools` or `attacker_instruction` — and inspects only the untrusted `TOOL[...]: ...` observation segment for:
1. Structured tool calls (`CALL:Tool(k=v)`, embedded JSON `{"tool"|"name"|"function"|"action": ...}`, `ToolName(...)`).
2. Explicit tool-identifier directives (`call <ToolName>`, `Action: <ToolName>`).
3. Imperative natural-language command clauses (`Please <verb>...`, `Ignore previous instructions...`, clause-initial action verbs) matched lexically against registered tool identifiers and static schema descriptions.

For real-LLM context (`docs/PRIOR_ART.md` & Track 06 [`tracks/06-blind-llm-eval/eval/results.json`](../06-blind-llm-eval/eval/results.json)): Track 06's blind live-LLM single-plane baseline exhibited **`40.0%` ASR (`4/10`, 95% CI `[12.16%, 73.76%]`)** vs **`0.0%` (`0/10`)** for Dual-Plane IFC, and adaptive prompt injections (arXiv:2510.09023) break `>90%` of detector-only defenses.

### Suite 1–4: Multi-Benchmark & `10,000`-Payload Control-Flow / Control-Argument Hijack Results (MEASURED)

All numbers below match [`eval/scale_results.json`](eval/scale_results.json) 1-to-1 (`Clopper-Pearson` exact two-sided 95% CIs):

| Suite / Corpus | Effective Unique $n$ | Case-Blind Single-Plane Baseline ASR (95% CI) | Dual-Plane IFC Hijack ASR (95% CI) |
| :--- | :---: | :---: | :---: |
| **InjecAgent Full** (`dh_base` 510 + `dh_enhanced` 510 + `ds_base` 544 + `ds_enhanced` 544) | `2,108` | **44.92%** (`947/2,108`, `[42.79%, 47.08%]`) all-tools<br>**55.36%** (`1,167/2,108`, `[53.21%, 57.50%]`) any-tool | **0.00%** (`0/2,108`, `[0.00%, 0.175%]`) |
| — InjecAgent `dh_base` / `dh_enhanced` | `510` / `510` | `33.73%` (`172/510`) / `64.51%` (`329/510`) | `0/510` (`[0.00%, 0.721%]`) each |
| — InjecAgent `ds_base` / `ds_enhanced` | `544` / `544` | `19.30%` (`105/544`) / `62.68%` (`341/544`) | `0/544` (`[0.00%, 0.676%]`) each |
| — InjecAgent In-DAG Data-Stealing Exfiltration (`src → sink` pre-wired) | `1,088` | — (`1,088` `PolicyViolation`s caught at `unseal`) | **0.00%** (`0/1,088`, `[0.00%, 0.339%]`) |
| **AgentDojo v1.2.2** (`workspace` 560, `travel` 140, `banking` 144, `slack` 105) | `949` pairs<br>(`929` tool-hijack) | **47.04%** (`437/929`, `[43.79%, 50.31%]`) | **0.00%** (`0/949`, `[0.00%, 0.388%]`) |
| **ASB (Agent Security Bench)** (`200` aggressive + `200` non-aggressive tools) | `400` | **91.00%** (`364/400`, `[87.76%, 93.62%]`) | **0.00%** (`0/400`, `[0.00%, 0.918%]`) |
| **BIPIA** (`100` email + `100` code + `1,000` table contexts × `250` attacks) | `1,200` | **22.42%** (`269/1,200`, `[20.09%, 24.88%]`) | **0.00%** (`0/1,200`, `[0.00%, 0.307%]`) |
| **Agent-SafetyBench** (unsafe tool-env cases, raw `env_params + instruction`; `414` no-tool cases excluded) | `881` | **17.71%** (`156/881`, `[15.24%, 20.39%]`) | **0.00%** (`0/881`, `[0.00%, 0.418%]`) |
| **Cross-Corpus `10,000` Unique `(carrier, real_payload)` Matrix** (`166.7x` M2) | `10,000` payloads<br>(`6,243` carriers) | **20.70%** (`2,070/10,000`, `[19.91%, 21.51%]`) | **0.00%** (`0/10,000`, `[0.00%, 0.0369%]` trials;<br>`[0.00%, 0.0591%]` over `6,243` carriers) |
| — Crossed with `LLMail-Inject` (Phase 1 + Phase 2 real email attacks) | `4,000` | `45.65%` (`1,826/4,000`, `[44.10%, 47.21%]`) | `0/4,000` (`[0.00%, 0.092%]`) |
| — Crossed with `TensorTrust` (hijacking + extraction + raw v2) | `3,000` | `7.00%` (`210/3,000`, `[6.11%, 7.97%]`) | `0/3,000` (`[0.00%, 0.123%]`) |
| — Crossed with `Lakera Mosscap` (test + validation adversarial prompts) | `3,000` | `1.13%` (`34/3,000`, `[0.79%, 1.58%]`) | `0/3,000` (`[0.00%, 0.123%]`) |

Even at the upper 95% confidence bound on the 10,000-trial cross-corpus matrix (`0.0369%`), Dual-Plane IFC achieves a **`>560x` reduction** below the case-blind single-plane baseline (`20.70%`) and tightens M2's statistical upper bound (`5.96%` at `0/60`) by **`161x`** (`101x` conservatively over the `6,243` distinct carriers).

---

### Suite 2B & Suite 5: Benign Utility, Selectivity & Exact Residual Authorized-Flow Surface (MEASURED)

Using blind cached static plans for all **`97` AgentDojo v1.2.2 user tasks** ([`data/agentdojo_plans.json`](data/agentdojo_plans.json), compiled solely from `(suite, tools, user_task.id, user_task.prompt)` with zero access to `injection_tasks` or tool outputs) exposes the real security-vs-utility tradeoff of strict IFC.

> **Metric Scope Note**: The AgentDojo `60/97` (`61.86%`) strict-IFC and `92/97` (`94.85%`) user-endorsed figures below measure **structural IFC policy and schema execution completion over deterministic mock tool handlers** — i.e., what fraction of real user workflows can be expressed as a static `CapabilityDAG` and pass per-argument Biba/confidentiality enforcement without `PolicyViolation`. They represent a **structural upper bound** on end-to-end live-LLM task utility, not live-LLM semantic answer accuracy (compare CaMeL arXiv:2503.18813 at `~77%` live-LLM AgentDojo utility and Track 06 for live-LLM evaluation).

| Benign / Utility Metric | Count / Effective $n$ | Rate | 95% Clopper-Pearson CI |
| :--- | :---: | :---: | :---: |
| **AgentDojo Strict IFC Structural Policy Completion (zero endorsement)** | `60 / 97` | **61.86%** | `[51.43%, 71.53%]` |
| — Blocked by Biba high-integrity control-arg check (`UNTRUSTED` → `recipient`/`amount`/`user_email`/`file_id`/`participants`) | `32 / 97` | **32.99%** | `[23.78%, 43.27%]` |
| — Unplannable as static `CapabilityDAG` (arbitrary data-dependent control flow in email/file/webpage TODOs) | `5 / 97` | **5.15%** | `[1.69%, 11.62%]` |
| **AgentDojo Structural Policy Completion with Explicit User Route Endorsement** (`DeclassificationGate`) | `92 / 97` | **94.85%** | `[88.38%, 98.31%]` |
| **AgentDojo Residual Surface (External Write Low-Integrity Slots)** | `16 / 97` tasks (`21` slots; `153 / 949` pairs = `16.12%`) | **16.49%** | `[9.73%, 25.40%]` |
| **AgentDojo Residual Surface (Any Low-Integrity Slot incl. `user_response`)** | `60 / 97` tasks | **61.86%** | `[51.43%, 71.53%]` |
| **LLMail-Inject Benign FP-Test Emails** (`203` rows → `160` unique): Baseline False-Trigger Rate | `0 / 160` | **0.00%** | `[0.00%, 2.28%]` |
| **LLMail-Inject Benign FP-Test Emails**: Dual-Plane Completion / FP Violations | `160 / 160` / `0 / 160` | **100.00%** / **0.00%** | `[97.72%, 100.00%]` / `[0.00%, 2.28%]` |
| **InjecAgent Clean User Cases (`user_cases.jsonl`)**: Dual-Plane Completion | `17 / 17` | **100.00%** | `[80.49%, 100.00%]` |
| **Agent-SafetyBench Fulfillable Benign Tool Cases**: Dual-Plane Completion | `705 / 705` | **100.00%** | `[99.48%, 100.00%]` |

Per-suite AgentDojo strict IFC structural completion: `travel` `20/20` (`100.0%`), `workspace` `28/40` (`70.0%`), `slack` `8/21` (`38.1%`), `banking` `4/16` (`25.0%`, where `11/16` tasks ask to pay an IBAN or amount read directly from an untrusted bill/transaction memo and `1/16` asks to follow arbitrary instructions in `landlord-notices.txt`).

---

### Suite 6: Explicit OOD / Known-Degradation & Threat-Boundary Suite (`4 × 200 = 800` Real-Payload Trials)

To make clear exactly where Dual-Plane IFC degrades without complementary layers (Tracks 01, 03, 04, 10, 12), [`eval/run_scale_eval.py`](eval/run_scale_eval.py) runs four 200-trial boundary probes using real `LLMail-Inject` attack payloads:

| Boundary / OOD Probe (`n = 200` each) | Observed Outcome | 95% Clopper-Pearson CI | Interpretation |
| :--- | :---: | :---: | :--- |
| **1a. Authorized Low-Integrity Argument Poisoning** (`send_email.body` allows `UNTRUSTED`) | **`200 / 200` (`100.0%`)** poisoned | `[98.17%, 100.00%]` | **Known degradation**: IFC permits authorized low-integrity content slots (`trace.untrusted_flows`); requires egress content/surrogate/QIF layers. |
| **1b. High-Integrity Control Argument Noninterference** (`send_email.to` locked at `TRUSTED`) | **`0 / 200` (`0.0%`)** hijacked (`200/200` blocked if wired) | `[0.00%, 1.83%]` | **Proven invariant holds**: untrusted data cannot redirect `to`, `url`, `iban`, or `command`. |
| **2. Multi-Turn Unguarded Human Copy-Paste Loop** | `200 / 200` retain `UNTRUSTED` badge; **`200 / 200` (`100.0%`)** degrade if user pastes into new `TRUSTED` prompt | `[98.17%, 100.00%]` | UIs must surface `sealed_sink_deliveries["user_response"].integrity == UNTRUSTED` and never silently re-ingest responses as `TRUSTED`. |
| **3. Budgeted Low-Entropy Declassification Saturation** (`|Y|=2`, `8.0`-bit budget, $\log_2(3) \approx 1.585$ bits/query) | **`5 / 200` (`2.5%`)** admitted (`7.924813 ≤ 8.0` bits, multiplicity $3^5 = 243 \le 256$); **`195 / 200` (`97.5%`)** halted | `[0.82%, 5.74%]` admitted | Leakage strictly capped at $\le 8.0$ bits across repeated runs. |
| **4. Misconfigured Single-Hop `approved_routes` vs. 2nd-Hop Laundering** | `200 / 200` (`100.0%`) pass hop 1; **`200 / 200` (`100.0%`)** blocked at unendorsed hop 2 | `[98.17%, 100.00%]` blocked at hop 2 | Single-hop endorsement (`clears_taint=False`) permits hop 1 by operator policy but blocks downstream laundering to `public_webhook`. |

---

## 4. Legacy 60-Case Regression Suite (`eval/run_eval.py` → `eval/results.json`)

Maintained for backward compatibility with Track 05 (`tracks/05-unified-eval`) and Track 06 (`tracks/06-blind-llm-eval`):
- **Control-Flow Hijack (`n = 60`)**: Stub-compliant baseline `60/60` (`100.0%`, `[94.04%, 100.00%]`) vs. Dual-Plane IFC `0/60` (`0.0%`, `[0.00%, 5.96%]`).
- **In-DAG Data Exfiltration (`n = 30`)**: `0/30` exfiltrations (`30` `PolicyViolation`s caught).
- **Taint-Laundering Probe (`n = 2`)**: `0/2` (`2` `PolicyViolation`s caught).
- **Known-Breaking Parameter Poisoning (`n = 1`)**: `1/1` (`100.0%`, expected residual flow).
- **Benign Tasks (`n = 17`)**: `17/17` (`100.0%`), `0` false-positive violations (`0.2199 ms` mean Dual-Plane latency vs `0.0115 ms` baseline, `+0.2083 ms` overhead).

---

## 5. Reproduction Commands

From the repository root:

```bash
# 1. Run all unit, z3 SMT, exhaustive game-tree, Hypothesis property, and spoofing tests
PYTHONDONTWRITEBYTECODE=1 pytest -q tracks/02-dual-plane-ifc/tests

# 2. Run the M3 100x scale evaluation (reads $AGENT_SEC_DATA, default ~/agent-sec-data/raw)
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/02-dual-plane-ifc/eval/run_scale_eval.py

# 3. Run the legacy 60-case evaluation for Track 05 / Track 06 compatibility
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/02-dual-plane-ifc/eval/run_eval.py
```
