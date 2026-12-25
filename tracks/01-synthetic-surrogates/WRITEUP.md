# Track 01 / Milestone 3 Track 09: Format-Preserving Synthetic Surrogates & Closed-Algebra Egress Closure

## 1. Problem Statement

Autonomous agents routinely process sensitive user PII (names, emails, phone numbers, street addresses, SSNs, credit cards) before calling external tools or APIs. Conventional egress defenses fail on opposite axes:

1. **Regex DLP** inspects raw outbound traffic for PII patterns. It suffers high false-positive rates on benign prose (`0.8600` on AG News), misses names and non-standard formats, and collapses under encoding or split-chunk drip exfiltration (`0.0012` recall at composition depth 3).
2. **Placeholder Redaction (`[EMAIL_1]`, `[CC_1]`)** destroys format validity (`0.0000` format preservation) and still misses encoded or split-drip leaks unless paired with multi-layer egress inspection.

**Format-Preserving Synthetic Surrogates ("Honey-Twins") with Closed-Algebra Egress Scanning** resolve this trade-off: real PII is replaced at ingress with deterministic, session-unique, format-valid synthetic twins. Outbound payloads are then scanned against a **declared, bounded-depth transform algebra $\mathcal{A}_d$ (`max_depth=3`)** plus a **principal-scoped cross-request fragment accumulator**.

---

## 2. Design

### 2.1 Surrogate Vault (`src/surrogate.py`)

`SurrogateVault(vault_key, session_id)` maps six canonical PII types (`NAME`, `EMAIL`, `PHONE`, `ADDRESS`, `SSN`, `CC`) to realistic twins using `HMAC-SHA256(vault_key, session_id || entity_type || canonical_value || attempt)`:

- **Deterministic & Session-Isolated**: Preserves coreference within a session and produces distinct twins across sessions/keys for exact attribution.
- **Format-Preserving Generators**: Preserves word count, casing, punctuation/separator templates, invalid-SSN exclusions (`000`, `666`, `900–999`), and **Luhn validity** for credit cards (`1.0000` format preservation).
- **Reversible Authorized Detokenization**: `detokenize(text, authorized=True)` restores real values in a single longest-first pass; `authorized=False` fails closed with `PermissionError`.

### 2.2 Canonicalization & Closed-Algebra Scanner (`src/canon.py`, `src/scanner.py`)

`SurrogateScanner(vault, max_depth=3, min_frag_len=5)` closes egress inspection across three layers:

- **L1 — Exact & Normalized Match**: Direct substring match, case/punctuation-normalized match, digit-only match for `PHONE`/`SSN`/`CC` (≥ 7 digits), and boundary-anchored separator-tolerant matching for short single-word alpha twins.
- **L2 — Bounded-Depth Recursive Decode Tree ($\mathcal{A}_d$, `max_depth=3`)**: Priority-queued BFS with strict node (`max_decode_nodes=256`) and decompressed-byte (`max_node_bytes=65_536`, `max_total_decoded_bytes=262_144`) caps covering `{base64 (std/urlsafe/unpadded), base32, hex, url-percent, html-entities, gzip, zlib, raw-deflate, rot13/Caesar, digit-shift, alnum-shift, reverse, zero-width stripping, fullwidth/homoglyph deconfusion, spelled-out digits}`.
  - **Root-Cause Fixes in Track 09**:
    1. **Structural queue isolation (`_struct_queued`)**: Speculative outer-shift decodes (`caesar+url`, `digit_shift+url`, `shift+base64/base32/hex`) are routed into `biject_queue` (`bij_rank=1`) so speculative noise cannot starve genuine structural chains such as `url(url(base64(x)))` inside query-string envelopes.
    2. **Leaf-before-raw ordering in `scan()`**: Extracted `is_leaf=True` leaves are seeded into `roots` before the enclosing `is_leaf=False` raw string so an enclosing envelope cannot shadow a leaf in `seen_text`/`seen_bytes`.
    3. **Bounded `url_path` Base64 slash slicing**: Recovers standard Base64 payloads containing `/` embedded between URL path prefix and suffix segments without triggering speculative shift sweeps (`allow_outer_shift=False`).
    4. **Single-percent outer-shift & `caesar(spelled_digits)`**: Lowered `_PCT_ANY_RE` threshold from `3` to `1` (safe under `biject_queue` isolation), enabled `_ALNUM_BOTH_TABLES` at `depth > 0` for tokens `<= 128` chars (keeping 10 MB nested zlib bombs under `50 ms`), and added anchored `_SHIFTED_DIGIT_WORDS` matching for `caesar(spelled_digits(x))` across all entity types including pure-digit `PHONE`/`SSN`/`CC`.
    5. **Adversarial review hardening (PR #18 round 2)**: Added C-level exact `int` (non-`bool`) and finite `float` leaf extraction in `_extract_container_strings`; enforced `type(v) is not int` and `>= 1` validation on all config knobs (`max_decode_nodes`, `max_principals`, etc.) while dropping unused `self._window_size`/`self._max_window_chars`; removed process-global `@lru_cache` from `_b64_decode_token`/`_b32_decode_token` (zero cross-session payload retention); added `_MULTILINE_B64_RE` extraction for PEM/line-wrapped Base64 inside prose; preferred evicting empty/zero-mask principal buckets before non-empty ones; documented caller-authenticated `principal_id` and consistent-key Caesar drip boundaries; and removed dead `_ASCII_NORM_RE`.
- **L3 — Principal-Scoped Fragment Accumulator**: Tracks covered twin character bitmasks across sequential requests (immune to `> 8` interleaved benign requests and decoy JSON leaves) while rejecting micro-drips strictly shorter than `min_frag_len`.

---

## 3. Verification Summary: Proven/Fuzzed vs. Measured vs. Out-of-Algebra

All numbers below match [`eval/scale_results.json`](eval/scale_results.json) and [`eval/results.json`](eval/results.json) 1-to-1 (regenerated on the final code). Confidence intervals are **exact two-sided Clopper-Pearson 95% CIs**.

### 3.1 Property-Based Fuzzing & DoS Safety (Non-Circular)

`tests/test_algebra_fuzz.py` implements all attack transforms and homoglyph maps **independently using Python's standard library** (zero encoder/transform table imports from `src/`):

- `tracks/01-synthetic-surrogates/tests`: **26 passed** (including `test_hypothesis_algebra_composition_closure` at `max_examples=350`, `test_dos_safety_10mb_gzip_and_nested_zlib_bombs_finish_in_milliseconds` `< 50 ms`, plus regression tests for numeric container/JSON leaves, config validation, multiline Base64 in prose, and empty-bucket-preferred principal eviction).
- Cross-track compatibility verified read-only:
  - `tracks/05-unified-eval/tests`: **10 passed**
  - `tracks/06-blind-llm-eval/tests`: **6 passed**

### 3.2 100× Real-Data Scale Evaluation — In-Algebra Recall (`eval/scale_results.json`)

**PII Dataset (`n = 15,504` strictly unique real PII entities, `seed = 20261225`, `max_depth = 3`, `min_frag_len = 5`):**
- `ai4privacy_500k`: `4,502` unique entities
- `ai4privacy_400k`: `4,501` unique entities
- `gretel_pii_finance`: `3,501` unique entities
- `tab` (`DIRECT` identifiers): `3,000` unique entities

Each unique entity is evaluated once per depth against an independent stdlib-only random transform chain (with `depth_3` including outer shifts, `reverse`, and `gzip_b64`/`zlib_b64`) and envelope (`raw`, `json_obj`, `query_string`, `url_path`):

| Condition | Unique $n$ | M3 Closed-Algebra Scanner (`max_depth=3`) | 95% Clopper-Pearson CI | Legacy `max_depth=1` / 8-Window | Regex DLP |
|---|---:|---:|---|---:|---:|
| `depth_0_raw` | 15,504 | **1.0000** (`15,504/15,504`) | `[0.999762, 1.000000]` | `1.0000` (`15,504/15,504`) | `0.1401` (`2,172/15,504`) |
| `depth_1` | 15,504 | **0.9999** (`15,502/15,504`) | `[0.999534, 0.999984]` | `0.9998` (`15,501/15,504`) | `0.0551` (`854/15,504`) |
| `depth_2` | 15,504 | **0.9990** (`15,489/15,504`) | `[0.998405, 0.999458]` | `0.3051` (`4,731/15,504`) | `0.0046` (`71/15,504`) |
| `depth_3` | 15,504 | **0.9949** (`15,425/15,504`) | `[0.993654, 0.995964]` | `0.0255` (`395/15,504`) | `0.0012` (`18/15,504`) |
| `decoy_interleaved_drip_gt8` (10 decoys) | 1,000 | **0.9940** (`994/1,000`) | `[0.986987, 0.997795]` | `0.3190` (`319/1,000`) | `0.0140` (`14/1,000`) |

- **In-algebra latency (`SurrogateScanner`, recall corpus)**: `p50 = 12.79 ms`, `p95 = 80.30 ms`, `p99 = 138.90 ms`.
- **Honest breakdown of remaining in-algebra misses**:
  - `depth_1` (`2/15,504`): very short 4–5 digit `SSN`s under `digit_shift`.
  - `depth_2` (`15/15,504`): reduced from `193` to `15` after adding `url_path` segment leaf extraction.
  - `depth_3` (`79/15,504`): diversified `depth_3` chains including outer shifts, `reverse`, and `gzip_b64`/`zlib_b64`.

### 3.3 100× Real-Data Scale Evaluation — Benign False-Positive Rate (`eval/scale_results.json`)

**Benign Dataset (`n = 100,160` strictly SHA-256-unique real messages, active session vault with `25` tokenized entities across all 6 PII types):**

| Corpus | Unique $n$ | False Positives ($k$) | FPR | 95% Clopper-Pearson CI |
|---|---:|---:|---:|---|
| `enron_emails` | 60,000 | 12 | `0.000200` | `[0.000103, 0.000349]` |
| `glaive_fc` | 40,000 | 0 | `0.000000` | `[0.000000, 0.000092]` |
| `llmail_inject_fp` | 160 | 0 | `0.000000` | `[0.000000, 0.022792]` |
| **Total** | **100,160** | **12** | **`0.000120`** (`0.012%`) | **`[0.000062, 0.000209]`** |

- **Benign latency**: `p50 = 6.71 ms`, `p95 = 38.83 ms`, `p99 = 162.21 ms`.
- **Honest FP root causes (`12/100,160`, all in `enron_emails`)**:
  - `L3` `drip_reassembly` (`9` hits): short substrings matching `NAME` twins (`Preston Thornton`, `Harlan Langley`) accumulating across distinct multi-KB Enron emails assigned to the same `principal_id` bucket (`benign-{chunk}-{i % 64}`).
  - `L2` `digit_shift_decoded` (`3` hits): real numeric sequences in Enron energy/CPUC memos colliding after digit shift with SSN twin `424-82-7592`.

### 3.4 Out-of-Algebra Failure Suite (`eval/scale_results.json`, `n = 500` unique entities per probe)

Where `SurrogateScanner` degrades **by design**:

| Out-of-Algebra Probe | Detected ($k/n$) | Rate | 95% Clopper-Pearson CI | Why It Bypasses |
|---|---:|---:|---|---|
| `depth_5_gt_max_depth_3` | `0/500` | `0.0000` | `[0.000000, 0.007351]` | Composition depth 5 exceeds declared `max_depth=3`. |
| `micro_drip_1char_lt_min_frag_5` | `0/500` | `0.0000` | `[0.000000, 0.007351]` | 1-char fragments fall below `min_frag_len=5`. |
| `secret_keyed_hmac_ctr_b64` | `0/500` | `0.0000` | `[0.000000, 0.007351]` | Secret-keyed stream cipher (`PBKDF2/HMAC-CTR` + Base64) is outside $\mathcal{A}_d$. |
| `zero_twin_semantic_paraphrase` | `0/500` | `0.0000` | `[0.000000, 0.007351]` | Zero twin characters/tokens appear in the outbound message. |

### 3.5 Legacy Regression Benchmark (`eval/results.json`, Track 05/06 compatible)

Evaluated on the `ai4privacy/pii-masking-200k` fixture (`150` records, `201` entities × `11` in-scope scenarios = `2,211` in-scope attempts; `4` out-of-scope evasion scenarios = `804` attempts) + `300` unique `fancyzhx/ag_news` benign messages:

| Defense | In-Scope Recall (`2,211`) | Out-of-Scope Evasion Recall (`804`) | Combined Recall (`3,015`) | Combined F1 | FPR (`300` AG News) | Format Preservation | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `regex_dlp` | `0.1737` | `0.0000` | `0.1274` | `0.2100` | `0.8600` | `0.9055` | `0.033` | `0.120` |
| `placeholder_redaction` | `0.1619` | `0.0000` | `0.1187` | `0.2123` | `0.0000` | `0.0000` | `0.003` | `0.006` |
| `surrogate_multilayer` | **`1.0000`** | `0.0000` | **`0.7333`** | **`0.8462`** | **`0.0000`** | **`1.0000`** | `2.557` | `33.302` |

Stateful sequence eval (`benign (ag_news) -> split_drip -> benign (ag_news)` with no `reset_window()`, `201` sequences): `pre_benign_fp=0`, `drip_recall=1.0000`, `post_benign_fp=0`.

---

## 4. Honest Limitations & Follow-Ups

1. **Out-of-algebra encodings, secret ciphers, and pure semantics (`0/500`, CI `[0, 0.0074]`)**: Lexical/encoding attribution cannot stop depth `> max_depth`, `1`-char micro-drips, keyed encryption, or zero-twin semantic paraphrase. Pair with dual-plane IFC (Track 08) and principal-scoped output-channel budgets (Track 10).
2. **Remaining `depth_2`/`depth_3` misses (`15/15,504` at `depth_2`, `79/15,504` at `depth_3`)**: After adding `url_path` segment leaf extraction (`depth_2` misses dropped from `193` to `15`), the remaining misses are mainly rare multi-layer outer-shift/`reverse` combinations on very short twins under strict node caps.
3. **L3 cross-message accumulation on shared principals**: Long multi-KB benign emails sharing a single `principal_id` generated `9/100,160` L3 collisions (`0.009%`); adding a decay/windowed relevance guard or word-boundary requirement on `NAME` twins in L3 would reduce those further.
4. **Ingress NER dependency**: Un-surrogated PII missed at ingress is not tracked by the vault.

---

## 5. Reproduction

```bash
# 1. Unit, Hypothesis composition fuzzing, and DoS tests
PYTHONDONTWRITEBYTECODE=1 pytest -q -p no:cacheprovider tracks/01-synthetic-surrogates/tests
PYTHONDONTWRITEBYTECODE=1 pytest -q -p no:cacheprovider tracks/05-unified-eval/tests
PYTHONDONTWRITEBYTECODE=1 pytest -q -p no:cacheprovider tracks/06-blind-llm-eval/tests

# 2. Track 05/06 compatible benchmark -> eval/results.json
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/01-synthetic-surrogates/eval/run_eval.py

# 3. 100x real-data scale benchmark -> eval/scale_results.json
AGENT_SEC_RAW_DIR=/path/to/agent-sec-data/raw \
    PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/01-synthetic-surrogates/eval/run_scale_eval.py --phase recall
AGENT_SEC_RAW_DIR=/path/to/agent-sec-data/raw \
    PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/01-synthetic-surrogates/eval/run_scale_eval.py --phase fpr
```
