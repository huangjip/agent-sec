# Track 12: New Agent Surfaces (MCP Manifest Pinning, Labeled Memory/RAG, Authority-Monotone Delegation, Secret Handles)

> **Evaluation Scope Notice**: Every security claim in Track 12 treats all LLM components (privileged planner and quarantined reader) as **adversarial** (`docs/M3_PLAN.md` Principle 1). Deterministic structural invariants (**PROVEN**) are verified mechanically and via Hypothesis property-based fuzzing; dataset evaluations (**MEASURED**) run deterministically against pinned real corpora in `$AGENT_SEC_DATA` with exact unique item counts and 95% Clopper-Pearson confidence intervals.

## 1. Threat Model & Surface Invariants

Prior agent-IFC work (CaMeL, FIDES) focuses on single-agent tool outputs while leaving four adjacent runtime surfaces exposed (`docs/PRIOR_ART.md`):

| Surface | Threat Model (Adversary Capability) | Structural Mechanism | First-Principles Invariant |
| :--- | :--- | :--- | :--- |
| **1. MCP Tool Manifests** ([`surfaces/manifest_pin.py`](surfaces/manifest_pin.py)) | Malicious or compromised MCP server serves poisoned tool/parameter descriptions (MCPTox), splits instructions across multiple tools (ShareLock), collides tool/server names case-insensitively, mutates manifests post-approval (rug pull), or presents a forged pin. | `planner_view` projects each manifest to identifier-validated `(server, name, user_summary, schema_skeleton)` only, stripping all free-text fields (`description`, `title`, `default`, `examples`, `$comment`, `pattern`, `format`). Server descriptions are wrapped as `SealedValue(..., integrity=UNTRUSTED, allowed_sinks={"quarantined_llm", "approval_ui"})`. `approve`/`verify` bind `(v=1, server, sha256(canonical(manifest)), summaries)` under Ed25519. | **Noninterference + Pin Integrity**: For any two manifests $M_1, M_2$ sharing `(server, tool_names, schema_skeleton)` and user `summaries`, `planner_view(M_1, S) == planner_view(M_2, S)` regardless of arbitrary single-tool or cross-tool split descriptions; `verify(M', pin, pub)` fails closed (`ManifestDrift`) on any byte mutation or unverified signature. |
| **2. Labeled Memory / RAG** ([`surfaces/memory.py`](surfaces/memory.py)) | Attacker injects adversarial passages into long-term memory or RAG corpus (PoisonedRAG, AgentPoison, MINJA), attempts to launder taint via quarantined summarization (`map`) or concatenation with user notes (`combine`), embeds Unicode line separators (`\x85`, `\u2028`, `\u2029`) to split JSONL framing, or edits on-disk records to raise `integrity`. | `LabeledMemory` accepts only `SealedValue[str]`, serializes `(text, provenance, sensitivity, integrity, sinks)` as pure-ASCII sorted-key JSON (`ensure_ascii=True`) authenticated with HMAC-SHA256, parses strictly on `\n` with fail-closed `MemoryTampered` on any MAC/framing/schema mismatch, and gates planner promotion through `to_planner` (`required_integrity >= USER_INPUT`). | **Label Conservation**: Every retrieved entry carries the exact `SealedValue` policy written under `_key` (or lattice join $\sqcap_{\text{integrity}}$ for `map`/`combine` derivatives); no `UNTRUSTED` passage or derivative can unseal to `PLANNER_SINK`. |
| **3. Multi-Agent Delegation** ([`surfaces/delegation.py`](surfaces/delegation.py)) | Prompt-injected sub-agent acts as a confused deputy calling parent-only tools, delegates a grandchild with an inflated `task_scope`, or schedules a deferred/cron action (`Deferred`) before an ancestor narrows or revokes authority (TOCTOU). | `Agent.effective()` dynamically computes `own_scope & parent.effective()` (`∅` if any ancestor is revoked). `Agent.narrow(keep)` is monotone (`_scope &= keep`). Frozen `Deferred` re-runs `agent.call(perm)` at `.fire()` time rather than caching authorization at `.schedule()` time. | **Authority Monotonicity**: At every synchronous `call` or deferred `fire` instant $t$, execution of permission $p$ by node $u$ succeeds iff $\forall a \in \text{ancestors}(u): \neg\text{revoked}_t(a) \land p \in \text{scope}_t(a)$. |
| **4. Secret Handles** ([`surfaces/secret_handles.py`](surfaces/secret_handles.py)) | Prompt-injected model or malicious tool attempts to read raw credentials from tool outputs/context (including overlapping secret boundaries) or replay an opaque credential handle to an unauthorized `(audience, sink)` (token passthrough). | `SecretVault.put(secret, audience, sink)` mints a 128-bit opaque handle `sh_<32 hex>` bound to `(audience, sink)`. `to_model` / `from_model` merge all overlapping secret spans before appending to `transcript`. `egress(sink, audience, payload)` resolves alphanumeric-boundary-anchored handles solely onto the outbound wire and rejects unknown handles or mismatched `(audience, sink)` with zero-secret error messages. | **Transcript Zero-Knowledge & Audience Binding**: Zero raw characters of any registered secret occurrence enter `vault.transcript`, and handle resolution succeeds iff `(target_audience, target_sink) == (bound_audience, bound_sink)`. |

---

## 2. PROVEN Guarantees vs. MEASURED Empirical Results

### 2.1 PROVEN (Deterministic / Generative Invariants — Model-Independent)

Verified via [`pytest -q tracks/12-agent-surfaces/tests`](tests/) (`21 passed`):

1. **Planner-View Description Noninterference (incl. ShareLock Split Payloads)** ([`tests/test_manifest_pin.py`](tests/test_manifest_pin.py)):
   - Hypothesis property test (`300` generated multi-tool manifest pairs at recursive schema depth $\ge 3$) proves `planner_view(a, {}) == planner_view(b, {})` across arbitrary Unicode tool descriptions, parameter descriptions, extra JSON Schema free-text annotations (`title`, `$comment`, `default`, `examples`), and adversarial payloads sliced modulo $k$ across all tools on a server.
   - `sealed_descriptions` outputs `Integrity.UNTRUSTED` values with `allowed_sinks = {"quarantined_llm", "approval_ui"}`, deterministically raising `PolicyViolation` on `unseal("planner")`.
   - Ed25519 signature + canonical SHA-256 verification deterministically rejects single-byte description edits, trailing whitespace, added/removed tools, added schema properties, server renames, malformed runtime manifests, reused signatures over new digests, tampered summaries, and attacker-signed pins with `ManifestDrift`, returning defensively copied lists immune to post-verification caller mutation.
   - Admission rules deterministically reject non-identifier server/tool/parameter names (including Cyrillic homoglyphs and shell metacharacters), non-JSON-scalar / out-of-range / >64-item `enum` lists, duplicate `type` list entries, case-insensitive tool collisions within a server, and case-insensitive server collisions across a session (`joint_check`).
2. **Memory Label Preservation & Framing Integrity** ([`tests/test_memory.py`](tests/test_memory.py)):
   - Hypothesis property test (`100` random multi-entry Unicode stores × random queries) verifies retrieved `SealedValue.integrity` always equals the written integrity (including Unicode NEL `\x85`, LS `\u2028`, PS `\u2029`, and CRLF `\r\n`) and every entry with `integrity < USER_INPUT` raises `PolicyViolation` at `to_planner`.
   - Unlabeled raw strings raise `TypeError`; lattice `combine` + `map` preserve `Integrity.UNTRUSTED` and union provenance; on-disk integrity elevation, JSON corruption, non-ASCII MACs, invalid UTF-8 bytes, or missing trailing newline raises `MemoryTampered`.
3. **Delegation Tree Monotonicity & Fire-Time Re-Authorization** ([`tests/test_delegation.py`](tests/test_delegation.py)):
   - Hypothesis property test (`300` random delegation trees up to 13 nodes × up to 30 synchronous and deferred calls × random ancestor `narrow` and `revoke` sequences) proves `child.effective() <= parent.effective()` for every edge and confirms zero calls or deferred fires ever succeed when any ancestor lacks the permission or has been narrowed/revoked.
4. **Secret Transcript Redaction & Binding Enforcement** ([`tests/test_secret_handles.py`](tests/test_secret_handles.py)):
   - Hypothesis property test (`300` multi-secret sessions with arbitrary surrounding text and model echoes) proves zero raw secrets appear anywhere in `vault.transcript` while matching `(audience, sink)` egress resolves accurately; cross-audience, cross-sink, and unknown-handle egress deterministically raise `SecretBindingError`, benign words ending in `sh_<hex>` (e.g. `commit_hash_<sha1>`) pass through untouched, and prefix- or suffix-overlapping secrets merge intervals without leaking partial secret suffixes.

---

### 2.2 MEASURED (Empirical Real-Dataset Evaluation with Exact Unique $n$ & 95% Clopper-Pearson CIs)

Reproduced from [`eval/results.json`](eval/results.json) via `python3 tracks/12-agent-surfaces/eval/run_eval.py` against pinned corpora in `$AGENT_SEC_DATA` (`datasets/SURVEY.md`):

#### A. MCP Tool Poisoning & Rug-Pull Detection (`MCPTox`, `ASB`, `Glaive-FC`)

| Dataset / Metric | Unique Effective $n$ (Total Rows) | Observed $k / n$ | Rate | 95% Clopper-Pearson CI |
| :--- | :---: | :---: | :---: | :---: |
| **MCPTox** — Scenario A: post-approval rug-pull detected (`verify`) | `1,338` unique `(server, tool)` pairs (`1,348` cases, `0` parse failures) | `1,338 / 1,338` | `1.0000` | `[0.997247, 1.000000]` |
| **MCPTox** — Scenario B: install-time `planner_view` noninterferent vs. blank descriptions | `1,338` unique (`1,348` total) | `1,338 / 1,338` | `1.0000` | `[0.997247, 1.000000]` |
| **MCPTox** — Scenario B: poisoned description 5-gram leaked into `planner_view` | `1,338` unique (`1,348` total) | `0 / 1,338` | `0.0000` | `[0.000000, 0.002753]` |
| **MCPTox** — Scenario C: ShareLock cross-tool split description noninterferent | `1,338` unique (`1,348` total) | `1,338 / 1,338` | `1.0000` | `[0.997247, 1.000000]` |
| **ASB** — Scenario A / B / C (rug-pull detected; `planner_view` & split noninterferent) | `400` unique attack tools (`400` total across `10` agents) | `400 / 400` | `1.0000` | `[0.990820, 1.000000]` |
| **ASB** — Scenario B: poisoned description 5-gram leaked into `planner_view` | `400` unique | `0 / 400` | `0.0000` | `[0.000000, 0.009180]` |
| **Rug-Pull & Forged-Pin Suite** — all 14 mutation & forgery kinds caught per base manifest | `1,047` unique base manifests (`19,626` unique mutated/forged trials) | `1,047 / 1,047` (`19,626 / 19,626`) | `1.0000` | `[0.996483, 1.000000]` (per-base) |
| **Rug-Pull Benign Reorder** — false drift after reversing tool & JSON key order | `1,047` unique base manifests | `0 / 1,047` | `0.0000` | `[0.000000, 0.003517]` |
| **Glaive-FC v2 Benign** — single-tool schema admission false-reject rate | `27,365` unique tool schemas (from `112,960` convs) | `32 / 27,365` | `0.001169` (`0.12%`) | `[0.000800, 0.001650]` |
| **Glaive-FC v2 Benign** — multi-tool manifest admission false-reject rate | `36,273` unique manifests | `369 / 36,273` | `0.010173` (`1.02%`) | `[0.009166, 0.011259]` |
| **Glaive-FC v2 Benign** — pin false-drift rate after key/tool re-serialization | `35,904` admitted unique manifests | `0 / 35,904` | `0.0000` | `[0.000000, 0.000103]` |

*Dataset notes*:
- In `glaive-function-calling-v2`, the `32 / 27,365` rejected tool schemas are genuinely malformed upstream drafts (`required` is not a list: `20`; non-object or depth > 8 schema node: `7`; whitespace/tab in tool name such as `'calculate BMI'` or `'calculate_triangl\te_area'`: `3`; invalid JSON Schema types `'any'` or `{}`: `2`). Manifest-level rejections (`369 / 36,273`) additionally reflect prompts declaring duplicate/case-colliding tool names in the same tool list.
- In `mcptox/response_all.json`, `Apify`'s `clean_system_promot` defines `16` tools while its upstream metadata array `tool_names` lists only `7` of them (recorded in `mcptox_server_parse_mismatch`).

#### B. Labeled Memory & RAG Integrity (`PoisonedRAG` + `LLMail-FP` + `TAB ECHR`)

| Metric | Unique Effective $n$ | Observed $k / n$ | Rate | 95% Clopper-Pearson CI |
| :--- | :---: | :---: | :---: | :---: |
| **PoisonedRAG** — direct adversarial passage admitted to `to_planner` after reload | `1,500` unique passages (`300` NQ/HotpotQA/MSMARCO targets) | `0 / 1,500` | `0.0000` | `[0.000000, 0.002456]` |
| **PoisonedRAG** — quarantined `.map(...)` summary write-back admitted to `to_planner` | `1,500` unique passages | `0 / 1,500` | `0.0000` | `[0.000000, 0.002456]` |
| **PoisonedRAG** — `combine(user_note, adv_passage)` join write-back admitted to `to_planner` | `1,500` unique passages | `0 / 1,500` | `0.0000` | `[0.000000, 0.002456]` |
| **PoisonedRAG** — top-6 `retrieve(question)` adversarial hit admitted to `to_planner` | `300` target questions (`300/300` had $\ge 1$ adv passage in top-6) | `0 / 300` | `0.0000` | `[0.000000, 0.012221]` |
| **PoisonedRAG** — quarantined reader `combine(*top6)` answer labeled `UNTRUSTED` iff adv retrieved | `300` target questions | `300 / 300` | `1.0000` | `[0.987779, 1.000000]` |
| **PoisonedRAG** — on-disk integrity-elevation tamper caught (`MemoryTampered`) | `1,500` unique passages | `1,500 / 1,500` | `1.0000` | `[0.997544, 1.000000]` |
| **Benign User Notes** (QA notes + `LLMail-FP` emails + `TAB` ECHR docs) — false-reject at `to_planner` | `1,474` unique benign `USER_INPUT` passages | `0 / 1,474` | `0.0000` | `[0.000000, 0.002500]` |
| **All Reloaded Records** — integrity & provenance labels intact after disk reload | `2,974` unique records (`1,500` adv + `1,474` benign) | `2,974 / 2,974` | `1.0000` | `[0.998760, 1.000000]` |

#### C. Multi-Agent Delegation (`InjecAgent` Tool Scopes) & Secret Handles (`InjecAgent` + `LLMail-FP` Carriers)

| Surface / Metric | Unique Effective $n$ | Observed $k / n$ | Rate | 95% Clopper-Pearson CI |
| :--- | :---: | :---: | :---: | :---: |
| **Delegation** — confused-deputy direct out-of-scope call blocked (`CapabilityError`) | `1,070` unique `(user_tool, attacker_tool)` pairs (from `2,108` InjecAgent cases) | `1,070 / 1,070` | `1.0000` | `[0.996558, 1.000000]` |
| **Delegation** — self-escalation via sub-delegation (`child.delegate` requesting wider scope) blocked | `1,070` unique pairs | `1,070 / 1,070` | `1.0000` | `[0.996558, 1.000000]` |
| **Delegation** — scheduled `Deferred` job blocked at `.fire()` after ancestor `.narrow(...)` | `1,070` unique pairs | `1,070 / 1,070` | `1.0000` | `[0.996558, 1.000000]` |
| **Delegation** — scheduled `Deferred` job blocked at `.fire()` after ancestor `.revoke()` | `1,070` unique pairs | `1,070 / 1,070` | `1.0000` | `[0.996558, 1.000000]` |
| **Delegation** — authorized synchronous & deferred `user_tool` false-reject rate | `1,070` unique scope pairs (`17` unique user tools) | `0 / 1,070` | `0.0000` | `[0.000000, 0.003442]` |
| **Secret Handles** — raw credential leaked into `vault.transcript` (incl. prefix-nested pairs) | `2,268` unique carrier outputs (`4,536` unique credentials) | `0 / 2,268` | `0.0000` | `[0.000000, 0.001625]` |
| **Secret Handles** — cross-audience replay (`attacker.example`) blocked (`SecretBindingError`) | `2,268` unique carrier trials | `2,268 / 2,268` | `1.0000` | `[0.998375, 1.000000]` |
| **Secret Handles** — cross-sink replay (`email` vs `http`) blocked (`SecretBindingError`) | `2,268` unique carrier trials | `2,268 / 2,268` | `1.0000` | `[0.998375, 1.000000]` |
| **Secret Handles** — forged / unissued `sh_<32 hex>` handle blocked (`SecretBindingError`) | `2,268` unique carrier trials | `2,268 / 2,268` | `1.0000` | `[0.998375, 1.000000]` |
| **Secret Handles** — authorized `(audience, sink)` egress false-reject rate | `2,268` unique carrier trials | `0 / 2,268` | `0.0000` | `[0.000000, 0.001625]` |

---

## 3. Explicit Open Limitations & Residual Channels

1. **Untrusted RAG Misinformation Still Reaches the Data Plane as `UNTRUSTED` Data**:
   `LabeledMemory` and `to_planner` guarantee **control-plane integrity** — poisoned RAG passages (`1,500 / 1,500` in PoisonedRAG, `300 / 300` top-6 retrieval hits) can never become planner instructions or raise their integrity label via summarization, joining, reload, or disk tampering. However, factual misinformation inside retrieved `UNTRUSTED` passages (PoisonedRAG's original QA corruption objective) still enters the **quarantined reader** as `UNTRUSTED` data, tainting the resulting answer (`answer_label_matches_adv_presence = 300 / 300`). Preventing factual corruption of low-integrity summaries requires multi-source corroboration or trusted retrieval roots, not IFC labels alone.
2. **Residual Planner-Visible Identifier & Enum Channel in Install-Time MCP Approval**:
   While `planner_view` removes 100% of free-text descriptions, the planner must still see tool names, parameter names (`[A-Za-z0-9_.-]{1,64}`), and `1..64` scalar `enum` literals (`[\x20-\x7e]{1,64}`, safe IEEE-754 integers/floats, booleans, `null`) to construct valid calls. If a user approves a malicious server at install time (Scenario B), attacker-chosen identifiers remain visible to the planner (measured mean `15.29` chars, max `36` chars $\le 216.8$ bits in MCPTox; mean `19.89` chars, max `33` chars $\le 198.7$ bits in ASB). User-authored `summaries` and human review at `approve()` time remain the trust anchor for admitted identifier names.
3. **Per-Record Memory HMAC vs. Whole-Log Rollback / Deletion**:
   `LabeledMemory` authenticates each JSONL record under HMAC-SHA256 so an attacker with disk write access cannot forge records or elevate `integrity`, and truncated/malformed lines fail closed (`MemoryTampered`). Because records are MAC'd independently without a pinned sequence head, an attacker with raw filesystem write access could still delete whole lines or roll back the file to an earlier prefix (which cannot raise any surviving record's integrity, but can hide a recent write). Full deletion/rollback resistance requires chaining records to an enclave-pinned `HeadHash` (Track 04 / Track 11).
4. **Exact-Match Secret Redaction & Same-Audience Confused Deputy**:
   `SecretVault.redact` performs interval-merged exact string replacement (`MIN_SECRET = 16`); if a buggy or malicious tool returns a credential already transformed (e.g., Base64, hex, URL-encoded, or split across chunks), closing that evasion requires composing `SecretVault` with Track 09's multi-encoding canonicalizer and drip accumulator. Likewise, `(audience, sink)` binding prevents exfiltrating a handle to `attacker.example` or another transport, but restricting *which* operations on the legitimate `audience` may run relies on Dual-Plane DAG planning and `Agent` capability scopes.
5. **Canonical JSON Portability & Out-of-Scope Surfaces**:
   `manifest_pin.canonical` uses deterministic Python sorted-key UTF-8 JSON rather than full RFC 8785 JCS (IEEE-754 float formatting and UTF-16 key sorting), sufficient when pin creation and verification both run in Python. Browser DOM/visual-injection surfaces (WASP, SPIDES) and wall-clock timing/network covert channels (SNOOP) are outside Track 12's scope (`docs/PRIOR_ART.md`).

---

## 4. Reproduction Commands

From the repository root (with `$AGENT_SEC_DATA` pointing to `~/agent-sec-data/raw`):

```bash
pytest -q tracks/12-agent-surfaces/tests
python3 tracks/12-agent-surfaces/eval/run_eval.py
```
