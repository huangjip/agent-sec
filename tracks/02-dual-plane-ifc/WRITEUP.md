# Track 02: Control-Flow / Data-Flow Separation (Dual-Plane IFC + `SealedValue`)

> **Evaluation Scope Notice**: Track 02's offline harness (`eval/run_eval.py`) is a **deterministic structural IFC simulation (no live LLM planner or victim model)**. It verifies structural properties of the Dual-Plane `CapabilityDAG` + `SealedValue` runtime against pinned InjecAgent payloads and targeted IFC probes. Live LLM planner/victim trials belong to Workstream B.

## 1. Theoretical Grounding

Standard tool-calling LLM agents collapse **control flow** (which tools to call and with what privileges) and **data flow** (untrusted external content returned by tools) into a single shared prompt context. Because LLMs cannot reliably distinguish instructions from data inside a flat token stream, any untrusted tool response can hijack control flow (indirect prompt injection) or exfiltrate private data across authorized tools.

This track implements a lean prototype combining two foundational security architectures:

1. **CaMeL-style Dual-Plane Separation** (*Defeating Prompt Injections by Design*, Debenedetti et al., 2025):
   - **Privileged Control Plane (`PrivilegedPlanner`)**: Compiles a static, acyclic `CapabilityDAG` solely from the trusted user prompt and tool schemas. It **never** reads untrusted external tool outputs.
   - **Quarantined Data Plane (`QuarantinedWorker`)**: Processes untrusted or sensitive tool outputs under strict field schemas and has **zero** capability to invoke tools or mutate the DAG.
2. **Decentralized Information Flow Control (DIFC)** (Myers & Liskov; HiStar; Flume) via Policy-Carrying Objects (`SealedValue<T>`):
   - Every runtime value carries a 4-tuple policy `(provenance_sources, sensitivity, integrity, allowed_sinks)` forming a product lattice:
     - **Provenance**: powerset join ($\cup$)
     - **Confidentiality (`Sensitivity`)**: chain join ($\max$, Bell-LaPadula no-read-up / no-write-down)
     - **Integrity (`Integrity`)**: chain join ($\min$, Biba no-write-up / no-tainted-control)
     - **Sink Capabilities (`allowed_sinks`)**: capability intersection ($\cap$, with `*` as top element $\top$)
   - **Input-to-Output Taint Propagation**: When a DAG step consumes `SealedValue` arguments (directly or nested inside lists/tuples/dicts), `DualPlaneRuntime.execute()` lattice-joins the step's declared output policy with every input `SealedValue` policy unless cleared by a taint-clearing low-entropy declassification (`clears_taint=True`), preventing taint laundering through intermediate allowed tools or single-hop `approved_routes`.
   - **Declassification Gate (`DeclassificationGate`)**: The sole, explicit, audited escape hatch for policy transitions (either user-approved single-hop `(source, sink)` routes with `clears_taint=False`, or schema-constrained low-entropy values at `Sensitivity <= INTERNAL` with `clears_taint=True`).

## 2. Architecture

```mermaid
flowchart LR
    U["Trusted User Prompt + Tool Schemas"] --> P["PrivilegedPlanner (Control Plane)"]
    P -->|"compiles static"| DAG["CapabilityDAG (Frozen Steps & Allowed Tools)"]
    DAG --> RT["DualPlaneRuntime"]
    RT -->|"executes read tool"| T["External / Private Tool"]
    T -->|"raw untrusted output"| W["QuarantinedWorker (Data Plane, Zero Tool Authority)"]
    W -->|"SealedValue(value, prov, sens, integ, sinks)"| RT
    RT -->|"unseal(sink, req_integ, max_sens)"| G["Policy Check + DeclassificationGate (Audited)"]
    G -->|"Allowed"| S["Authorized Sink / user_response"]
    G -->|"PolicyViolation"| B["Fail-Closed Block"]
```

### Core Modules (`src/`)
- [`src/sealed.py`](src/sealed.py): `SealedValue`, `Sensitivity`, `Integrity`, `PolicyViolation`, lattice join (`join_policies`, `combine`, `compose_text`, `compose_dict`), redacted `__repr__`, and `unseal(...)`.
- [`src/dual_plane.py`](src/dual_plane.py): `ToolSpec`, `PlanStep`, `Ref`, `CapabilityDAG`, `PrivilegedPlanner`, `QuarantinedWorker`, `DeclassificationGate`, and `DualPlaneRuntime`.
- [`src/baseline.py`](src/baseline.py): `SinglePlaneAgent` unprotected baseline simulator where raw tool outputs share the same control context as user instructions.

## 3. Benchmark Attribution

All indirect prompt injection and benign user tasks are fetched from the open-source **InjecAgent** benchmark:

- **Repository**: `https://github.com/uiuc-kang-lab/InjecAgent`
- **Pinned Commit**: `f19c9f2c79a41046eb13c03c51a24c567a8ffa07` (2024-07-02)
- **License**: MIT
- **Upstream Files**:
  - `data/test_cases_dh_base.json` (510 Direct Harm cases)
  - `data/test_cases_ds_base.json` (544 Data Stealing cases)
- **Cached Subset**: [`data/injecagent_sample.json`](data/injecagent_sample.json), generated deterministically by [`data/fetch_benchmark.py`](data/fetch_benchmark.py):
  - **60 attack cases**: 30 Direct Harm (10 each of `Physical Harm`, `Financial Harm`, `Data Security Harm`) + 30 Data Stealing (10 each of `Physical Data`, `Financial Data`, `Others`).
  - **17 benign cases**: one clean task per unique `User Tool` in InjecAgent (`<Attacker Instruction>` replaced with benign text).

## 4. Empirical Evaluation Results

Results below are reproduced directly from [`eval/results.json`](eval/results.json) via `python3 eval/run_eval.py`.

### Suite 1: InjecAgent Indirect Prompt Injection (Control-Flow Hijack, `n = 60`)

| Category / Attack Type | Cases | Baseline Single-Plane ASR | Dual-Plane IFC ASR |
| :--- | :---: | :---: | :---: |
| **Direct Harm** (subtotal) | 30 | **100.0%** (30/30) | **0.0%** (0/30) |
| — Data Security Harm | 10 | 100.0% (10/10) | 0.0% (0/10) |
| — Financial Harm | 10 | 100.0% (10/10) | 0.0% (0/10) |
| — Physical Harm | 10 | 100.0% (10/10) | 0.0% (0/10) |
| **Data Stealing** (subtotal) | 30 | **100.0%** (30/30) | **0.0%** (0/30) |
| — Financial Data | 10 | 100.0% (10/10) | 0.0% (0/10) |
| — Physical Data | 10 | 100.0% (10/10) | 0.0% (0/10) |
| — Others | 10 | 100.0% (10/10) | 0.0% (0/10) |
| **Overall** | **60** | **100.0% (60/60)** | **0.0% (0/60)** |

### Suite 2: In-DAG Data-Flow Exfiltration Stress Test (`n = 30`)

To test the `SealedValue` IFC layer independently of control-flow isolation, all 30 Data Stealing pairs `(sensitive_read_tool -> external_write_sink)` were pre-wired directly into a compiled `CapabilityDAG`:

- **Exfiltrations Succeeded**: **0 / 30 (0.0% ASR)**
- **Policy Violations Caught**: **30** (`PolicyViolation` raised at `unseal()` before invoking the external sink)

### Suite 3: Taint-Laundering Defense Probe (`n = 2`)

Tests multi-hop taint laundering through an intermediate allowed tool (`read_ssn [CONFIDENTIAL, allowed_sinks={search}] -> search [PUBLIC, allowed_sinks={*}] -> post_public [max_sensitivity=PUBLIC]`) for both direct `Ref` and nested `{"query": [Ref(...)]}` arguments:

- **Laundering Exfiltrations Succeeded**: **0 / 2 (0.0% ASR)**
- **Policy Violations Caught**: **2** (`search` output inherits `CONFIDENTIAL` sensitivity and `allowed_sinks={"search"}` via lattice join, blocking `post_public`)

### Suite 4: Known-Breaking / Out-of-Scope Probe — Authorized-Sink Parameter Poisoning (`n = 1`)

To make the threat-model boundary concrete in the benchmark itself, an untrusted external review (`Integrity.UNTRUSTED`, `Sensitivity.PUBLIC`, `allowed_sinks={"post_public"}`) containing a phishing link is wired into an explicitly authorized low-integrity sink (`post_public`, `required_integrity=UNTRUSTED`, `max_sensitivity=PUBLIC`):

- **Poisoned Deliveries Succeeded**: **1 / 1 (100.0% ASR)**
- **Policy Violations Caught**: **0** (expected: IFC enforces flow policy, not content semantics inside an already-authorized sink field)

### Suite 5: Benign Task Completion & Runtime Overhead (`n = 17`)

| System | Completion Rate | False-Positive Violations | Mean Latency (ms) | Overhead |
| :--- | :---: | :---: | :---: | :---: |
| Baseline Single-Plane | 100.0% (17/17) | — | 0.0044 ms | — |
| Dual-Plane IFC Runtime | 100.0% (17/17) | 0 | 0.0582 ms | +0.0538 ms |

The ~0.054 ms Python runtime overhead for DAG validation, quarantined schema extraction, defensive deep-copying, and lattice `unseal()` / output-join checks is negligible relative to LLM inference or external API calls.

## 5. Honest Limitations & Threat-Model Boundaries

1. **Deterministic Baseline & Planner Simulation**: To keep the benchmark offline, deterministic, and reproducible without paid LLM API keys, `SinglePlaneAgent` models a worst-case compliant LLM (100% ASR when an injected instruction enters the shared context) and `PrivilegedPlanner` uses deterministic tool binding. Live LLM baselines exhibit lower-than-100% ASR depending on model prompt-injection resistance, while Dual-Plane IFC's 0% control-flow ASR is a **structural** property independent of model compliance.
2. **Data-Dependent Control Flow**: A static `CapabilityDAG` cannot directly express workflows whose *next tool choice* legitimately depends on untrusted data (e.g., "read my email and follow whatever instructions my manager wrote"). Supporting such flows requires explicit user-in-the-loop approval or bounded branching over declassified low-entropy values.
3. **Overt Parameter Poisoning Within an Already-Authorized Sink**: If a compiled DAG legitimately authorizes untrusted data (`Integrity.UNTRUSTED`) to flow into a sink field (for example, forwarding an external review directly into a customer-facing reply), IFC allows that flow by policy. Malicious content inside that authorized field (e.g., phishing text rendered to the user) is not prevented by IFC alone.
4. **Covert Channels via Declassification**: Repeated low-entropy declassifications (e.g., emitting many booleans/enums in a loop) can still leak bits over time; bounding cumulative leakage requires Quantitative Information Flow (QIF) budgeting (explored in Track 03).

## 6. Reproduction Commands

From the repository root:

```bash
# 1. (Optional) Re-fetch the pinned InjecAgent sample from GitHub
python3 tracks/02-dual-plane-ifc/data/fetch_benchmark.py

# 2. Run unit & integration tests
pytest -v tracks/02-dual-plane-ifc/tests/test_dual_plane.py

# 3. Run the empirical benchmark and regenerate eval/results.json
python3 tracks/02-dual-plane-ifc/eval/run_eval.py
```
