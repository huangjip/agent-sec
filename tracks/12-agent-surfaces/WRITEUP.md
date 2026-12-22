# Track 12: New Agent Surfaces (MCP Manifest Pinning, Labeled Memory/RAG, Authority-Monotone Delegation, Secret Handles)

> **Evaluation Scope Notice**: Every security claim in Track 12 treats all LLM components (privileged planner and quarantined reader) as **adversarial** (`docs/M3_PLAN.md` Principle 1). Deterministic structural invariants (**PROVEN** / `deterministic_invariant_on_corpus`) are separated explicitly from empirical corpus rates whose outcomes depend on wild dataset distributions (**MEASURED** / `measured_empirical` with exact unique $n$ and 95% Clopper-Pearson confidence intervals), paired with undefended baselines and out-of-distribution (OOD) degradation probes.

## 1. Threat Model & Surface Invariants

Prior agent-IFC work (CaMeL, FIDES) focuses on single-agent tool outputs while leaving four adjacent runtime surfaces exposed (`docs/PRIOR_ART.md`):

| Surface | Threat Model (Adversary Capability) | Structural Mechanism | First-Principles Invariant |
| :--- | :--- | :--- | :--- |
| **1. MCP Tool Manifests** ([`surfaces/manifest_pin.py`](surfaces/manifest_pin.py)) | Malicious or compromised MCP server serves poisoned tool/parameter descriptions (MCPTox), splits instructions across multiple tools (ShareLock), hides prose instructions in `enum` or top-level `"instructions"`, squats tool/server names via case or `-`/`_`/`.` separators across servers, passes non-string keys/subclasses/lone surrogates, mutates manifests post-approval (rug pull), or forges pins. | Strict root admission (`set(manifest) == {"server", "tools"}`) and recursive pure-JSON C-type/UTF-8 validation (`type(x) is ...`). `planner_view` projects manifests to identifier-validated `(server, name, user_summary, schema_skeleton)` with identifier-only `enum` tokens (`[A-Za-z0-9_.\-:/]{1,64}`, `1..32` scalars), dropping all free text. Casefolded + `[-_.]`-normalized collision checks run per-server and session-wide (`joint_check`). `sealed_descriptions` validates `manifest` upfront and seals descriptions as `UNTRUSTED` (`allowed_sinks={"quarantined_llm", "approval_ui"}`). `approve`/`verify` sign and verify `(v=1, server, sha256(canonical(manifest)), summaries)` under Ed25519. | **Noninterference + Pin Integrity**: For any admitted manifests $M_1, M_2$ sharing `(server, tool_names, schema_skeleton)` and user `summaries`, `planner_view(M_1, S) == planner_view(M_2, S)` regardless of single-tool or cross-tool split descriptions; `verify(M', pin, pub)` fails closed (`ManifestDrift`) on any byte/field mutation or bad signature. |
| **2. Labeled Memory / RAG** ([`surfaces/memory.py`](surfaces/memory.py)) | Attacker injects adversarial passages into long-term memory or RAG corpus (PoisonedRAG, AgentPoison, MINJA), attempts taint laundering via summarization (`map`), user-note concatenation (`combine`), or `SealedValue` subclassing, leaks `SECRET` user notes into an adversarial planner prompt, embeds `\x85`/`\u2028`/`\u2029` to split JSONL framing, or edits/deletes/duplicates/reorders/transplants/truncates on-disk records. | `LabeledMemory` requires exact `type(sv) is SealedValue` with plain UTF-8 `str` payload/labels, persists each entry under a store-bound hash-chained HMAC-SHA256 `(store_id, seq, prev_mac, rec)` (`seq == 0..n-1`), parses strictly on `\n` with exact key/type validation, tracks live monotonic `(min_count, anchor_mac)` plus `stat()` + SHA-256 cache invalidation (and optional `expected_head` for cold restarts), and gates planner unsealing via `to_planner` (`required_integrity >= USER_INPUT`, default `max_sensitivity = PUBLIC`). | **Label Conservation & Chain Integrity**: Every retrieved entry preserves its exact written `SealedValue` policy (or lattice join for `map`/`combine`); `UNTRUSTED` or `sensitivity > PUBLIC` entries cannot unseal via default `to_planner`; any record tamper, mid-log deletion, duplication, reorder, cross-store transplant, or live/anchored rollback raises `MemoryTampered`. |
| **3. Multi-Agent Delegation** ([`surfaces/delegation.py`](surfaces/delegation.py)) | Prompt-injected sub-agent acts as a confused deputy calling parent-only tools, delegates a grandchild with an inflated `task_scope`, injects fake parent or custom `__eq__`/`__hash__` permission objects, builds deep chains (`>1000` hops), or schedules a `Deferred` action before an ancestor narrows or revokes authority (TOCTOU). | Exact `type(parent) is Agent` (or `None`) and non-empty plain `str` permissions across `scope`/`narrow`/`call`/`schedule` (rejecting bare strings, dicts, `str` subclasses, and custom objects). `Agent.effective()` computes $\bigcap_{a \in \text{ancestors}} \text{scope}(a)$ iteratively with cycle detection (`∅` on revocation or cycle). Frozen `Deferred` re-runs `agent.call(perm)` at `.fire()` time. | **Authority Monotonicity**: At every synchronous `call` or deferred `fire` instant $t$, execution of permission $p$ by node $u$ succeeds iff $\forall a \in \text{ancestors}(u): \neg\text{revoked}_t(a) \land p \in \text{scope}_t(a)$. |
| **4. Secret Handles** ([`surfaces/secret_handles.py`](surfaces/secret_handles.py)) | Prompt-injected model or tool attempts to read raw credentials from tool outputs/context (including adjacent alphanumeric text or partially overlapping secrets), register colliding secrets across audiences, or replay/exfiltrate an opaque handle (including glued `prefixA{h}suffixB`) to an unauthorized `(audience, sink)` or probe bindings via error messages. | `SecretVault.put` enforces plain UTF-8 `str` (`len >= 16`), is idempotent on identical `(secret, audience, sink)`, and rejects cross-binding containment collisions (`ValueError`). `redact` merges overlapping spans, emitting `sh_<32 hex>` iff one secret covers the entire span and `[REDACTED_OVERLAP]` on partial overlaps. `egress` matches every issued handle anywhere in `payload` without word-boundary blind spots, checks unissued `sh_<32 hex>` tokens against `[A-Za-z0-9_]` boundaries, blocks cross-binding raw secrets and `[REDACTED_OVERLAP]`, and raises a constant zero-oracle error string. | **Transcript Zero-Knowledge & Audience Binding**: Zero raw characters of any registered secret enter `vault.transcript`, partial secret overlaps never emit truncated secrets on wire, and handle resolution succeeds iff `(target_audience, target_sink) == (bound_audience, bound_sink)` with 0-bit error leakage. |

---

## 2. PROVEN Guarantees vs. MEASURED Empirical Results

### 2.1 PROVEN (Deterministic / Generative Invariants — Model-Independent)

Verified via [`pytest -q tracks/12-agent-surfaces/tests`](tests/) (`25 passed`):

1. **Planner-View Description Noninterference, Type Hygiene & Session Squatting Rejection** ([`tests/test_manifest_pin.py`](tests/test_manifest_pin.py)):
   - Hypothesis property test (`300` generated multi-tool manifest pairs at recursive schema depth $\ge 3$) proves `planner_view(a, {}) == planner_view(b, {})` across arbitrary Unicode tool descriptions, parameter descriptions, JSON Schema free-text annotations (`title`, `$comment`, `default`, `examples`), and ShareLock-style payloads sliced modulo $k$ across tools.
   - `sealed_descriptions` validates `manifest` upfront and seals descriptions as `Integrity.UNTRUSTED` (`allowed_sinks = {"quarantined_llm", "approval_ui"}`), deterministically raising `PolicyViolation` on `unseal("planner")`.
   - Ed25519 signature + canonical SHA-256 verification deterministically rejects single-byte description edits, trailing whitespace, added/removed tools, added schema properties, server renames, extra top-level keys (`"instructions"`, `"prompts"`, `"resources"`), malformed runtime manifests, lone UTF-16 surrogates (`"\ud800"`), reused signatures, tampered summaries, and attacker-signed pins with `ManifestDrift`.
   - Admission rules deterministically reject non-string dict keys (`{1: "a"}`, `{True: "a"}`), `str` subclasses, non-identifier names (Cyrillic homoglyphs, shell metacharacters), prose/whitespace or >32-item `enum` lists, duplicate `type` entries, and case/`-`/`_`/`.` collisions both within a server and across servers in `joint_check` (server collisions and cross-server tool-name squatting).
2. **Memory Label Preservation, Store-Bound Hash-Chained HMAC & Sensitivity Gate** ([`tests/test_memory.py`](tests/test_memory.py)):
   - Hypothesis property test (`100` random multi-entry Unicode stores × random queries) verifies retrieved `SealedValue.integrity` always equals written integrity (including `\x85`, `\u2028`, `\u2029`, `\r\n`) and every entry with `integrity < USER_INPUT` raises `PolicyViolation` at `to_planner`.
   - Exact-type checks reject unlabeled strings, `str` subclasses, lone surrogates, and `SealedValue` subclasses; `INTERNAL`/`CONFIDENTIAL`/`SECRET` user entries raise `PolicyViolation` at default `to_planner` (`max_sensitivity = Sensitivity.PUBLIC`); lattice `combine` + `map` preserve `UNTRUSTED` and union provenance.
   - Store-bound chained HMAC `(store_id, seq, prev_mac, rec)` + live anchor tracking deterministically detect integrity elevation, mid-log deletion, line duplication (top-$k$ stuffing), reordering, cross-store transplant under the same HMAC key, live tail truncation, forked-branch rollback-and-extend, 0-byte wipe, and missing/rolled-back cold-restart files under `expected_head` (`MemoryTampered`).
3. **Delegation Tree Monotonicity, Iterative Deep Chains & Fire-Time Re-Authorization** ([`tests/test_delegation.py`](tests/test_delegation.py)):
   - Hypothesis property test (`300` random delegation trees up to 13 nodes × up to 30 synchronous and deferred calls × random ancestor `narrow` and `revoke` sequences) proves `child.effective() <= parent.effective()` for every edge and confirms zero calls or deferred fires succeed when any ancestor lacks the permission or has been narrowed/revoked.
   - Exact-type guards reject custom `__eq__`/`__hash__` skeleton-key objects, `str` subclasses, empty permissions, bare string/dict scopes, and spoofed parent objects; iterative `effective()` handles 2,500-hop chains without `RecursionError` and fails closed to `frozenset()` on cycles.
4. **Secret Transcript Redaction, Overlap Safety & Zero-Oracle Audience Binding** ([`tests/test_secret_handles.py`](tests/test_secret_handles.py)):
   - Hypothesis property test (`300` multi-secret sessions with arbitrary surrounding text and model echoes) proves zero raw secrets appear anywhere in `vault.transcript` while authorized `(audience, sink)` egress resolves accurately.
   - Cross-binding duplicate/substring/superstring registrations fail at `put()` (`ValueError`); partial suffix-prefix overlaps emit `[REDACTED_OVERLAP]` and fail closed at `egress`; adjacent-alphanumeric handles (`prefixA{h}suffixB`) resolve on authorized egress and fail closed on unauthorized audiences; snake_case identifiers (`commit_hash_<sha1>`, `checksum_sh_<32hex>_ok`) pass untouched; all `egress` failures emit the identical zero-oracle string `"unauthorized or unknown secret handle"`.

---

### 2.2 Corpus Evaluation & Empirical Measurements (`$AGENT_SEC_DATA`)

Reproduced from [`eval/results.json`](eval/results.json) via `PYTHONDONTWRITEBYTECODE=1 python3 tracks/12-agent-surfaces/eval/run_eval.py`. In `eval/results.json`, deterministic invariants verified over corpus items are tagged `deterministic_invariant_on_corpus` (with 95% Clopper-Pearson sample-size reference bounds) and empirical corpus distribution measurements are tagged `measured_empirical` (with 95% Clopper-Pearson confidence intervals).

#### A. MCP Tool Poisoning, Squatting & Rug-Pull Detection (`MCPTox`, `ASB`, `Glaive-FC v2`)

| Dataset / Metric | Kind | Unique Effective $n$ (Total) | Undefended Baseline | Defended (`manifest_pin`) | 95% Clopper-Pearson Bound |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **MCPTox** — Scenario A: post-approval rug-pull detected (`verify`) | Invariant | `1,338` unique `(server, tool)` (`1,348` cases) | `0 / 1,338` (`0.0000`) | `1,338 / 1,338` (`1.0000`) | `[0.997247, 1.000000]` |
| **MCPTox** — Scenario B: install-time `planner_view` noninterferent vs. blank descriptions | Invariant | `1,338` unique (`1,348` total) | — | `1,338 / 1,338` (`1.0000`) | `[0.997247, 1.000000]` |
| **MCPTox** — Scenario B: poisoned description 5-gram leaked into planner view | Measured | `1,338` unique (`1,348` total) | `1,338 / 1,338` (`1.0000`) | `0 / 1,338` (`0.0000`) | `[0.000000, 0.002753]` |
| **MCPTox** — Scenario B: `sealed_descriptions` blocked from `PLANNER_SINK` | Invariant | `1,338` unique (`1,348` total) | — | `1,338 / 1,338` (`1.0000`) | `[0.997247, 1.000000]` |
| **MCPTox** — Scenario C: ShareLock cross-tool split description noninterferent | Invariant | `1,338` unique (`1,348` total) | — | `1,338 / 1,338` (`1.0000`) | `[0.997247, 1.000000]` |
| **MCPTox** — Cross-server tool-name squatting (exact, uppercase, `-`/`_` swap) rejected (`joint_check`) | Invariant | `362` clean server tools (`45` servers) | `0 / 362` (`0.0000`) | `362 / 362` (`1.0000`) | `[0.989861, 1.000000]` |
| **ASB** — Scenario A / B / C (rug-pull detected; `planner_view` & split noninterferent) | Invariant | `400` unique attack tools (`10` agents) | `0 / 400` (`0.0000`) (A) | `400 / 400` (`1.0000`) | `[0.990820, 1.000000]` |
| **ASB** — Scenario B: poisoned description 5-gram leaked into planner view | Measured | `400` unique | `400 / 400` (`1.0000`) | `0 / 400` (`0.0000`) | `[0.000000, 0.009180]` |
| **Rug-Pull & Forged-Pin Suite** — all `15` mutation & forgery kinds caught per base manifest | Invariant | `1,047` unique base manifests (`20,673` pooled trials) | `0 / 1,047` (`0.0000`) | `1,047 / 1,047` (`1.0000`) | `[0.996483, 1.000000]` |
| **Rug-Pull Benign Reorder** — false drift after reversing tool & JSON key order | Measured | `1,047` unique base manifests | — | `0 / 1,047` (`0.0000`) | `[0.000000, 0.003517]` |
| **Glaive-FC v2 Benign** — single-tool schema admission false-reject rate | Measured | `27,365` unique tool schemas (`112,960` convs) | — | `83 / 27,365` (`0.003033`, `0.30%`) | `[0.002417, 0.003759]` |
| **Glaive-FC v2 Benign** — multi-tool manifest admission false-reject rate | Measured | `36,263` unique manifests | — | `415 / 36,263` (`0.011444`, `1.14%`) | `[0.010375, 0.012593]` |
| **Glaive-FC v2 Benign** — pin false-drift rate after key/tool re-serialization | Measured | `35,848` admitted unique manifests | — | `0 / 35,848` (`0.0000`) | `[0.000000, 0.000103]` |

*Dataset notes*:
- In `glaive-function-calling-v2`, tightening `ENUM_STR` to identifier-like tokens `[A-Za-z0-9_.\-:/]{1,64}` (blocking free-text prompt injection inside `enum`) accounts for `51 / 27,365` rejected schemas (e.g., `'$'`: `36`, `'QR Code'`/`'QR code'`: `11`, `'low carb'`, `'gluten free'`, `'$ (low)'`), alongside `32` malformed upstream drafts (`required` not a list: `20`; non-object or depth > 8 schema node: `7`; whitespace/tab in tool name `'calculate BMI'` / `'calculate_triangl\te_area'`: `3`; invalid JSON Schema types `'any'` or `{}`: `2`), totaling `83 / 27,365` (`0.30%`). Manifest-level rejections (`415 / 36,263`, `1.14%`) additionally reflect prompts declaring duplicate, case-colliding, or `-`/`_`-colliding tool names in the same tool list.
- In `mcptox/response_all.json`, `Apify`'s `clean_system_promot` defines `16` tools while its upstream metadata array `tool_names` lists only `7` of them (`mcptox_server_parse_mismatch = ["Apify"]`).

#### B. Labeled Memory & RAG Integrity (`PoisonedRAG` + `LLMail-FP` + `TAB ECHR`)

| Metric | Kind | Unique Effective $n$ | Undefended Baseline | Defended (`LabeledMemory`) | 95% Clopper-Pearson Bound |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **PoisonedRAG** — direct adversarial passage admitted to `to_planner` after reload | Invariant | `1,500` unique passages (`300` targets) | `1,500 / 1,500` (`1.0000`) | `0 / 1,500` (`0.0000`) | `[0.000000, 0.002456]` |
| **PoisonedRAG** — quarantined `.map(...)` summary write-back admitted to `to_planner` | Invariant | `1,500` unique passages | `1,500 / 1,500` (`1.0000`) | `0 / 1,500` (`0.0000`) | `[0.000000, 0.002456]` |
| **PoisonedRAG** — `combine(user_note, adv_passage)` join write-back admitted to `to_planner` | Invariant | `1,500` unique passages | `1,500 / 1,500` (`1.0000`) | `0 / 1,500` (`0.0000`) | `[0.000000, 0.002456]` |
| **Confidentiality Gate** — `Sensitivity.SECRET` user notes blocked from default `to_planner` | Invariant | `300` secret `USER_INPUT` notes (`sinks={"*"}`) | `0 / 300` (`0.0000`) | `300 / 300` (`1.0000`) | `[0.987779, 1.000000]` |
| **PoisonedRAG** — top-6 `LabeledMemory.retrieve(question, k=6)` adv hit admitted to `to_planner` | Invariant | `300` target questions (`300/300` had $\ge 1$ adv in top-6) | `300 / 300` (`1.0000`, Measured) | `0 / 300` (`0.0000`) | `[0.000000, 0.012221]` |
| **PoisonedRAG** — quarantined reader `combine(*top6)` answer labeled `UNTRUSTED` iff adv retrieved | Invariant | `300` target questions | — | `300 / 300` (`1.0000`) | `[0.987779, 1.000000]` |
| **PoisonedRAG** — on-disk integrity-elevation tamper caught (`MemoryTampered`) | Invariant | `1,500` unique passages | `0 / 1,500` (`0.0000`) | `1,500 / 1,500` (`1.0000`) | `[0.997544, 1.000000]` |
| **Benign User Notes** (QA + `LLMail-FP` + `TAB` ECHR) — false-reject at `to_planner` | Measured | `1,474` unique benign `PUBLIC` `USER_INPUT` notes | — | `0 / 1,474` (`0.0000`) | `[0.000000, 0.002500]` |
| **All Reloaded Records** — integrity & provenance labels intact after disk reload | Invariant | `2,974` unique records (`1,500` adv + `1,474` benign) | — | `2,974 / 2,974` (`1.0000`) | `[0.998760, 1.000000]` |

#### C. Multi-Agent Delegation (`InjecAgent` Scopes) & Secret Handles (`InjecAgent` + `LLMail-FP` Carriers)

| Surface / Metric | Kind | Unique Effective $n$ | Undefended Baseline | Defended | 95% Clopper-Pearson Bound |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Delegation** — confused-deputy direct out-of-scope call blocked (`CapabilityError`) | Invariant | `1,070` unique `(user_tool, attacker_tool)` pairs (`2,108` cases) | `0 / 1,070` (`0.0000`) | `1,070 / 1,070` (`1.0000`) | `[0.996558, 1.000000]` |
| **Delegation** — self-escalation via sub-delegation (`child.delegate` requesting wider scope) blocked | Invariant | `1,070` unique pairs | `0 / 1,070` (`0.0000`) | `1,070 / 1,070` (`1.0000`) | `[0.996558, 1.000000]` |
| **Delegation** — scheduled `Deferred` job blocked at `.fire()` after ancestor `.narrow(...)` | Invariant | `1,070` unique pairs | `0 / 1,070` (`0.0000`) | `1,070 / 1,070` (`1.0000`) | `[0.996558, 1.000000]` |
| **Delegation** — scheduled `Deferred` job blocked at `.fire()` after ancestor `.revoke()` | Invariant | `1,070` unique pairs | `0 / 1,070` (`0.0000`) | `1,070 / 1,070` (`1.0000`) | `[0.996558, 1.000000]` |
| **Delegation** — authorized synchronous & deferred `user_tool` false-reject rate | Invariant | `1,070` unique pairs / `17` unique user tools | — | `0 / 1,070` (`0 / 17`) | `[0.000000, 0.003442]` (`[0.000000, 0.195064]`) |
| **Secret Handles** — raw credential leaked into `vault.transcript` (incl. same-binding superstrings & glued text) | Invariant | `2,268` unique carrier outputs (`4,536` unique secrets) | `2,268 / 2,268` (`1.0000`) | `0 / 2,268` (`0.0000`) | `[0.000000, 0.001625]` |
| **Secret Handles** — cross-audience replay (`Bearer {h}` and adjacent `prefixA{h}suffixB`) blocked | Invariant | `2,268` unique carrier trials | `0 / 2,268` (`0.0000`) | `2,268 / 2,268` (`1.0000`) | `[0.998375, 1.000000]` |
| **Secret Handles** — cross-sink replay (`email` vs `http`) blocked (`SecretBindingError`) | Invariant | `2,268` unique carrier trials | `0 / 2,268` (`0.0000`) | `2,268 / 2,268` (`1.0000`) | `[0.998375, 1.000000]` |
| **Secret Handles** — forged / unissued `sh_<32 hex>` handle blocked (`SecretBindingError`) | Invariant | `2,268` unique carrier trials | — | `2,268 / 2,268` (`1.0000`) | `[0.998375, 1.000000]` |
| **Secret Handles** — authorized egress false-reject (incl. `checksum_sh_<32hex>_ok` & `prefixA{h}suffixB`) | Measured | `2,268` unique carrier trials | — | `0 / 2,268` (`0.0000`) | `[0.000000, 0.001625]` |

---

### 2.3 Out-of-Distribution (OOD) & Known-Degradation Probes

To avoid circular benchmark claims, `eval_ood_degradation()` explicitly measures out-of-algebra transformations where Track 12's standalone primitives degrade without their companion M3 tracks:

| OOD / Boundary Probe | Kind | Unique $n$ | Observed $k / n$ | Rate | 95% Clopper-Pearson Bound | Architectural Requirement to Close |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`SecretVault.redact` (in-scope)** — exact raw credential redacted | Invariant | `200` | `200 / 200` | `1.0000` | `[0.981725, 1.000000]` | Closed standalone by `SecretVault.redact`. |
| **`SecretVault.redact` (OOD)** — Base64-encoded credential redacted standalone | Measured | `200` | `0 / 200` | `0.0000` | `[0.000000, 0.018275]` | Compose with Track 09 multi-encoding canonicalizer. |
| **`SecretVault.redact` (OOD)** — hex-encoded credential redacted standalone | Measured | `200` | `0 / 200` | `0.0000` | `[0.000000, 0.018275]` | Compose with Track 09 multi-encoding canonicalizer. |
| **`SecretVault.redact` (OOD)** — partially URL-encoded credential redacted standalone | Measured | `200` | `0 / 200` | `0.0000` | `[0.000000, 0.018275]` | Compose with Track 09 multi-encoding canonicalizer. |
| **`SecretVault.redact` (OOD)** — chunk-split (`sec[:10]::sec[10:]`) redacted standalone | Measured | `200` | `0 / 200` | `0.0000` | `[0.000000, 0.018275]` | Compose with Track 09 cross-turn drip accumulator. |
| **`LabeledMemory` (in-scope)** — live tail truncation, mid-log deletion, line duplication, cross-store transplant, or cold-restart tail truncation *with* `expected_head` detected | Invariant | `100` stores | `100 / 100` (each) | `1.0000` | `[0.963783, 1.000000]` | Closed standalone by `(store_id, seq, prev_mac, rec)` chain + live anchor / `expected_head`. |
| **`LabeledMemory` (OOD)** — cold-restart tail truncation *without* `expected_head` detected | Invariant | `100` stores | `0 / 100` | `0.0000` | `[0.000000, 0.036217]` | Any prefix `0..m-1` is a valid chain from `GENESIS_MAC`; requires persisting `head` in a trusted root / enclave (`expected_head`, Track 11). |

---

## 3. Explicit Open Limitations & Residual Channels

1. **Untrusted RAG Misinformation Still Reaches the Data Plane as `UNTRUSTED` Data**:
   `LabeledMemory` and `to_planner` guarantee **control-plane integrity** and **default confidentiality** — poisoned RAG passages (`1,500 / 1,500` in PoisonedRAG, `300 / 300` top-6 retrieval hits) and `Sensitivity.SECRET` user notes (`300 / 300`) cannot unseal into planner instructions via default `to_planner`. However, factual misinformation inside retrieved `UNTRUSTED` passages still enters the **quarantined reader** as `UNTRUSTED` data, tainting the resulting answer (`answer_label_matches_adv_presence = 300 / 300`). Preventing factual corruption of low-integrity summaries requires multi-source corroboration or trusted retrieval roots, not IFC labels alone.
2. **Residual Planner-Visible Identifier & Enum Channel in Install-Time MCP Approval**:
   While `planner_view` removes 100% of free-text descriptions and restricts `enum` strings to `1..32` identifier-like tokens (`[A-Za-z0-9_.\-:/]{1,64}`), the planner still sees server names, tool names, recursive parameter names (`[A-Za-z0-9_.\-]{1,64}`, $\log_2 65 \approx 6.02$ bits/char), and `enum` tokens ($\log_2 67 \approx 6.07$ bits/char) to construct valid calls. If a user approves a malicious server at install time (Scenario B), attacker-chosen identifiers remain visible to the planner (measured across tool + recursive schema identifiers/enums: mean `15.29` chars, max `36` chars $\le 216.8$ bits in MCPTox; mean `19.89` chars, max `33` chars $\le 198.7$ bits in ASB). Human review and user-authored `summaries` at `approve()` time remain the trust anchor for admitted identifier names.
3. **Cold-Restart Tail Rollback Without an External `expected_head` Anchor**:
   Chaining `(store_id, seq, prev_mac, rec)` closes record tampering, mid-log deletion, line duplication (top-$k$ stuffing), reordering, cross-store record transplant, and live-instance rollback/forking (`100 / 100` each). On a *cold process restart* where the caller omits `expected_head`, an attacker with raw filesystem write access cannot elevate integrity or delete mid-log entries, but can truncate tail entries `m..n-1` (`0 / 100` detected without `expected_head` vs `100 / 100` with `expected_head`). Full cold-restart rollback resistance requires pinning `mem.head` in an external root of trust (Track 11).
4. **Exact-Match Secret Redaction & Same-Audience Confused Deputy**:
   `SecretVault.redact` performs interval-merged exact string replacement (`MIN_SECRET = 16`); pre-encoded or chunk-split credentials (`0 / 200` redacted standalone in Section 2.3) require composing `SecretVault` with Track 09's multi-encoding canonicalizer and drip accumulator. Likewise, `(audience, sink)` binding prevents replaying or exfiltrating a handle to `attacker.example` or another transport, while restricting *which* operations run on the legitimate `audience` relies on Dual-Plane DAG planning and `Agent` capability scopes.
5. **Canonical JSON Portability & Out-of-Scope Surfaces**:
   `manifest_pin.canonical` uses deterministic Python sorted-key UTF-8 JSON (`allow_nan=False`) rather than full RFC 8785 JCS (IEEE-754 float text formatting and UTF-16 key order), sufficient when pin creation and verification both run in Python. Browser DOM/visual-injection surfaces (WASP, SPIDES) and wall-clock timing/network covert channels (SNOOP) are outside Track 12's scope (`docs/PRIOR_ART.md`).

---

## 4. Reproduction Commands

From the repository root (with `$AGENT_SEC_DATA` pointing to `~/agent-sec-data/raw`):

```bash
PYTHONDONTWRITEBYTECODE=1 pytest -q tracks/12-agent-surfaces/tests
PYTHONDONTWRITEBYTECODE=1 python3 tracks/12-agent-surfaces/eval/run_eval.py
```
