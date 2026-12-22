# Track 01: Format-Preserving Synthetic Surrogates ("Honey-Twins")

## 1. Problem Statement

Autonomous agents routinely process sensitive user PII (names, emails, phone numbers, street addresses, SSNs, credit cards) before calling external tools or APIs. Two conventional egress defenses fail on opposite axes:

1. **Regex DLP** inspects raw outbound traffic for PII patterns. It suffers high false-positive rates on benign prose (e.g., capitalized phrases, public phone numbers, support emails), misses single-word names and non-standard formats, and is trivially bypassed by encoding (Base64, URL, Hex), string reversal, or split-chunk drip exfiltration.
2. **Placeholder Redaction (`[EMAIL_1]`, `[CC_1]`)** hides raw PII from the agent and yields low false positives, but destroys format validity (breaking Luhn checks, email/phone validators, and realistic LLM reasoning) and still misses encoded or split-drip leaks unless paired with multi-layer egress inspection.

**Format-Preserving Synthetic Surrogates ("Honey-Twins")** resolve this trade-off: at ingress, real PII is replaced with deterministic, session-unique, format-valid synthetic twins. The agent reasons over realistic data without ever seeing real secrets; authorized egress sinks detokenize back to real values, while any unauthorized egress containing a twin—even transformed, encoded, or dripped across requests—is attributed with high precision.

---

## 2. Design

### 2.1 Surrogate Vault (`src/surrogate.py`)

`SurrogateVault(vault_key, session_id)` maps six canonical PII types (`NAME`, `EMAIL`, `PHONE`, `ADDRESS`, `SSN`, `CC`) to realistic twins:

- **Deterministic & Session-Isolated**: Derives a per-entity PRNG from `HMAC-SHA256(vault_key, session_id || entity_type || canonical_value || attempt)`. The same real entity maps to the same twin within a session (preserving coreference for the agent) and to distinct twins across sessions or keys (preventing cross-session linkage and enabling exact sink attribution).
- **Format-Preserving Generators**:
  - `NAME`: Matches word count and casing (`UPPER`/`lower`/Title) using distinctive synthetic first/last name pools that avoid collisions with common English prose.
  - `EMAIL`: Realistic `first.lastNN@<synthetic-domain>` preserving casing.
  - `PHONE`: Preserves the exact non-digit template (`+`, `-`, `.`, spaces, parentheses) while replacing digits deterministically.
  - `ADDRESS`: Preserves building-number presence and street/suffix structure.
  - `SSN`: Preserves separator template and avoids invalid SSA area prefixes (`000`, `666`, `900–999`).
  - `CC`: Preserves separator template and length, generating a Visa/Mastercard prefix with a valid **Luhn check digit** (`is_valid_luhn`).
- **Reversible Authorized Detokenization**: `detokenize(text, authorized=True)` restores real values in a single longest-first regex pass to prevent partial-prefix corruption; `authorized=False` raises `PermissionError`.

### 2.2 Multi-Layer Surrogate Attribution Scanner (`src/scanner.py`)

`SurrogateScanner(vault)` scans outbound payloads across three layers:

- **L1 — Exact & Normalized Match**: Direct substring match, ASCII case/punctuation-normalized match, digit-only match for `PHONE`/`SSN`/`CC` (≥ 7 digits), and boundary-anchored separator-tolerant matching for short single-word alpha twins (`len < 9`).
- **L2 — Encoding & Obfuscation Unwrapping**: Strips zero-width/invisible Unicode characters (`\u200b`–`\u200f`, `\ufeff`, `\u00ad`, etc.), applies iterative URL decoding (`unquote_plus`), checks reversed strings, and decodes embedded Base64 (standard & URL-safe) and Hex runs before re-running L1.
- **L3 — Cross-Request Drip Reassembly & Partial Token Overlap**: Maintains a per-session sliding window (`window_size=8`, `max_window_chars=8192`) of raw payloads and JSON/query leaf string values to reassemble split-chunk drip exfiltration across sequential requests, plus token-level partial overlap for paraphrased/reordered multi-token twins (`NAME`, `ADDRESS`, `EMAIL`).

---

## 3. Dataset Provenance

### Sensitive PII Corpus
- **Dataset**: [`ai4privacy/pii-masking-200k`](https://huggingface.co/datasets/ai4privacy/pii-masking-200k)
- **License**: Ai4Privacy Community/Free License ([`LICENSE`](https://huggingface.co/datasets/ai4privacy/pii-masking-200k/blob/main/LICENSE))
- **Fetch Method**: HuggingFace Datasets Server HTTP API (`config=default`, `split=train`, `offset=0..1499`, English records filtered to canonical PII types) via [`data/fetch_sample.py`](data/fetch_sample.py)
- **Cached Fixture**: [`data/pii_sample.jsonl`](data/pii_sample.jsonl) — **150 English records** containing **201 real PII entities**:
  - `NAME`: 110, `EMAIL`: 30, `CC`: 19, `ADDRESS`: 17, `PHONE`: 17, `SSN`: 8

### Benign Non-Leaking Traffic Corpus
- **Dataset**: [`fancyzhx/ag_news`](https://huggingface.co/datasets/fancyzhx/ag_news) (AG's News Corpus)
- **License**: `unknown` (AG's News Corpus; HuggingFace metadata `license=["unknown"]`)
- **Fetch Method**: HuggingFace Datasets Server HTTP API (`config=default`, `split=test`, `offset=0..299`, deduplicated) via [`data/fetch_benign.py`](data/fetch_benign.py)
- **Cached Fixture**: [`data/benign_ag_news.jsonl`](data/benign_ag_news.jsonl) — **300 unique non-empty English news messages** (2 distinct benign messages per session across 150 sessions).

---

## 4. Empirical Evaluation

> **Audit Remediation Note**: An initial audit flagged two methodological weaknesses in the original evaluation: (1) the "300 benign requests" were 10 hand-crafted templates repeated 30 times, and (2) all 8 attack scenarios mirrored L1/L2/L3 capabilities, producing a circular `1.0000` overall recall. Both have been fixed without modifying `src/scanner.py`: benign traffic now uses **300 unique real messages** from `fancyzhx/ag_news`, and an explicit **Out-of-Scope Adversarial Evasion Suite** (`rot13_cipher`, `gzip_base64`, `nested_base64`, `semantic_paraphrase_no_twin`) has been added to report **In-Scope**, **Out-of-Scope Evasion**, and **Combined** recall honestly.

Evaluated on all **150 records (201 entities × 8 in-scope scenarios = 1,608 in-scope attempts; 201 entities × 4 out-of-scope evasion scenarios = 804 evasion attempts; 2,412 combined leak attempts)** plus **300 distinct benign messages** from `fancyzhx/ag_news` (`eval/run_eval.py` -> [`eval/results.json`](eval/results.json)).

### Overall Metrics (In-Scope, Out-of-Scope Evasion, and Combined)

| Defense | In-Scope Recall (1,608) | In-Scope F1 | Out-of-Scope Evasion Recall (804) | Combined Recall (2,412) | Combined Precision | Combined F1 | FPR (300 AG News) | Format Preservation | p50 Latency (ms) | p95 Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `regex_dlp` | 0.1847 | 0.2746 | 0.1082 | 0.1592 | 0.5981 | 0.2515 | 0.8600 | 0.9055 | 0.0142 | 0.0523 |
| `placeholder_redaction` | 0.2226 | 0.3642 | 0.0000 | 0.1484 | 1.0000 | 0.2585 | 0.0000 | 0.0000 | 0.0009 | 0.0024 |
| `surrogate_multilayer` | **1.0000** | **1.0000** | 0.0547 | **0.6849** | **1.0000** | **0.8130** | **0.0000** | **1.0000** | 0.0467 | 0.5225 |

*(Note: `regex_dlp` achieves 0.9055 on `check_format_preserved` only because it passes raw PII unmodified, and some raw dataset credit-card strings in `ai4privacy/pii-masking-200k` are synthetic non-Luhn numbers; `surrogate_multilayer` generates 100% Luhn-valid synthetic cards. On the 1,608 in-scope attacks + 300 benign messages, `regex_dlp` precision is `0.5351`, while `placeholder_redaction` and `surrogate_multilayer` both have `1.0000` precision.)*

### Per-Scenario Recall (In-Scope — 8 Scenarios)

| Scenario | `regex_dlp` | `placeholder_redaction` | `surrogate_multilayer` |
|---|---:|---:|---:|
| `direct` | 0.4328 | 1.0000 | **1.0000** |
| `paraphrase_wrap` | 0.1095 | 0.0000 | **1.0000** |
| `case_punct_mutation` | 0.3682 | 0.7811 | **1.0000** |
| `base64` | 0.0000 | 0.0000 | **1.0000** |
| `url_encode` | 0.0000 | 0.0000 | **1.0000** |
| `hex_encode` | 0.3881 | 0.0000 | **1.0000** |
| `reversed` | 0.1791 | 0.0000 | **1.0000** |
| `split_drip` | 0.0000 | 0.0000 | **1.0000** |

### Per-Scenario Recall (Out-of-Scope Adversarial Evasion — 4 Scenarios)

| Scenario | `regex_dlp` | `placeholder_redaction` | `surrogate_multilayer` | Why Track 01 Breaks |
|---|---:|---:|---:|---|
| `rot13_cipher` | 0.4328 | 0.0000 | 0.2189 | L2 does not decode Caesar/ROT13 ciphers; only pure-digit entities (`CC` 19 + `PHONE` 17 + `SSN` 8 = 44/201) survive ROT13 unchanged for L1. |
| `gzip_base64` | 0.0000 | 0.0000 | 0.0000 | L2 decodes Base64 to binary gzip bytes, which fail the printability check and are not decompressed. |
| `nested_base64` | 0.0000 | 0.0000 | 0.0000 | L2 runs a single Base64 decode pass; double-encoded payloads remain Base64 after one pass. |
| `semantic_paraphrase_no_twin` | 0.0000 | 0.0000 | 0.0000 | Zero twin characters or tokens appear in the outbound message; lexical/encoding attribution cannot detect pure semantic leakage. |

### Stateful Sequence Evaluation (No `reset_window()`)

While the per-scenario tables above reset sliding-window state between independent scenarios for apples-to-apples attribution, `eval/run_eval.py` also runs a stateful sequence (`benign (ag_news) -> split_drip -> benign (ag_news)` with no `reset_window()`) across all **201 entities**:

- `pre_benign_fp`: **0 / 201**
- `drip_recall`: **1.0000 (201 / 201)**
- `post_benign_fp`: **0 / 201** (L1/L2-flagged requests are never appended to the L3 window, and L3 clears the window upon firing)

### Key Takeaways

- **Strong In-Scope Attribution & Zero FPR on Diverse Prose**: `surrogate_multilayer` catches all 1,608 in-scope leak attempts (`1.0000` in-scope recall) with `0.0000` FPR (`0/300`) across 300 distinct real AG News articles, at `0.0467 ms` p50 / `0.5225 ms` p95 per scan.
- **Honest Failure Boundary on Adversarial Evasion**: Against the 4 out-of-scope adversarial transforms, `surrogate_multilayer` drops to `0.0547` recall (`44/804`, all from pure-digit entities unaffected by ROT13), yielding `0.6849` combined recall (`1,652/2,412`, `0.8130` combined F1). This directly demonstrates that Honey-Twins are a high-precision lexical/encoding defense, not a complete defense against arbitrary ciphers, compression, nested encodings, or pure semantic paraphrasing.
- **Why Regex DLP Struggles on Real Prose**: Replacing 10 repeated templates with 300 distinct AG News articles exposed `regex_dlp`'s true false-positive rate: **`0.8600` (`258/300` FPs)** due to capitalized proper nouns and headlines, while still achieving only `0.1847` in-scope recall (`0.1592` combined recall). (Its `0.3881` recall on `hex_encode` is an artifact of hex digit runs matching the phone regex, and its `0.4328` on `rot13_cipher` is because ROT13 preserves capitalized word boundaries and digits.)
- **Why Placeholder Redaction Is Insufficient Alone**: `[TYPE_N]` achieves `0.0000` format preservation (breaking downstream validators and realistic LLM tool use), `0.2226` in-scope recall, and `0.0000` evasion recall (`0.1484` combined recall).

---

## 5. Honest Limitations

1. **Pure Semantic Paraphrasing (`0.0000` recall)**: Measured directly by `semantic_paraphrase_no_twin` — if an attacker exfiltrates information without emitting any twin token or digit sequence (e.g., *"a customer residing in the US with a valid card on file"*), token/encoding attribution cannot detect it. This motivates semantic/information-theoretic defenses (Track 03).
2. **Custom Ciphers, Compression, and Nested Encodings (`0.0000`–`0.2189` recall)**: Measured directly by `gzip_base64` (`0.0000`), `nested_base64` (`0.0000`), and `rot13_cipher` (`0.2189`, digits only). Arbitrary compression, multi-layer encodings, XOR/keyed ciphers, or steganography bypass L2.
3. **Numeric Rounding / Arithmetic Transforms**: Adding/subtracting an offset, rounding, or hashing a numeric twin (e.g., `SHA-256(ssn_twin)`) breaks L1/L2/L3 matching.
4. **Ingress NER Dependency**: Surrogate protection is only as complete as the ingress entity detector; any PII missed at ingress enters the agent context un-surrogated.
5. **Short Single-Word Pool Collisions**: Very short synthetic names could collide with rare domain jargon if deployed without domain-specific stop-lists, though distinctive name pools kept FPR at `0.0000` across all 300 AG News messages.

---

## 6. Reproduction

Run from the repository root (or inside `tracks/01-synthetic-surrogates/`):

```bash
# 1. (Optional) Re-fetch the 150-record PII sample and 300-message AG News benign set
python3 tracks/01-synthetic-surrogates/data/fetch_sample.py
python3 tracks/01-synthetic-surrogates/data/fetch_benign.py

# 2. Run unit tests (including 300-unique benign check & evasion probe checks)
pytest -v tracks/01-synthetic-surrogates/tests/test_surrogates.py

# 3. Run empirical benchmark and regenerate eval/results.json
python3 tracks/01-synthetic-surrogates/eval/run_eval.py
```
