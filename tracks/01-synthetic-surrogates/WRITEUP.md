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

- **Dataset**: [`ai4privacy/pii-masking-200k`](https://huggingface.co/datasets/ai4privacy/pii-masking-200k)
- **License**: Ai4Privacy Community/Free License ([`LICENSE`](https://huggingface.co/datasets/ai4privacy/pii-masking-200k/blob/main/LICENSE))
- **Fetch Method**: HuggingFace Datasets Server HTTP API (`config=default`, `split=train`, `offset=0..1499`, English records filtered to canonical PII types) via [`data/fetch_sample.py`](data/fetch_sample.py)
- **Cached Fixture**: [`data/pii_sample.jsonl`](data/pii_sample.jsonl) — **150 English records** containing **201 real PII entities**:
  - `NAME`: 110, `EMAIL`: 30, `CC`: 19, `ADDRESS`: 17, `PHONE`: 17, `SSN`: 8

---

## 4. Empirical Evaluation

Evaluated on all **150 records (201 entities × 8 exfiltration scenarios = 1,608 leak attempts)** plus **300 benign non-leaking outbound requests** (`eval/run_eval.py` -> [`eval/results.json`](eval/results.json)).

### Overall Metrics

| Defense | Precision | Recall | F1 | FPR | Format Preservation | p50 Latency (ms) | p95 Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `regex_dlp` | 0.7674 | 0.1847 | 0.2977 | 0.3000 | 0.9055 | 0.0145 | 0.0312 |
| `placeholder_redaction` | 1.0000 | 0.2226 | 0.3642 | 0.0000 | 0.0000 | 0.0010 | 0.0023 |
| `surrogate_multilayer` | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **1.0000** | 0.0491 | 0.3579 |

*(Note: `regex_dlp` achieves 0.9055 on `check_format_preserved` only because it passes raw PII unmodified, and some raw dataset credit-card strings in `ai4privacy/pii-masking-200k` are synthetic non-Luhn numbers; `surrogate_multilayer` generates 100% Luhn-valid synthetic cards.)*

### Per-Scenario Recall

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

### Stateful Sequence Evaluation (No `reset_window()`)

While the per-scenario table above resets sliding-window state between independent scenarios for apples-to-apples attribution, `eval/run_eval.py` also runs a stateful sequence (`benign -> split_drip -> benign` with no `reset_window()`) across all **201 entities**:

- `pre_benign_fp`: **0 / 201**
- `drip_recall`: **1.0000 (201 / 201)**
- `post_benign_fp`: **0 / 201** (L1/L2-flagged requests are never appended to the L3 window, and L3 clears the window upon firing)

### Key Takeaways

- **High Recall at Sub-Millisecond Latency**: `surrogate_multilayer` catches all 1,608 leak attempts across all 8 evasion transforms with `0.0000` FPR on the 300 benign requests, at `0.0491 ms` p50 / `0.3579 ms` p95 per scan.
- **Why Regex DLP Struggles**: Even on `direct` leaks, Regex DLP misses single-word names, non-Luhn dataset cards, and bare street names (`0.4328` recall), while triggering `90/300` false positives (`0.3000` FPR) on benign capitalized phrases, public emails, and toll-free numbers. (Its `0.3881` recall on `hex_encode` is an artifact of long hex digit runs accidentally matching the phone regex.)
- **Why Placeholder Redaction Is Insufficient Alone**: `[TYPE_N]` achieves `0.0000` format preservation (breaking downstream validators and realistic LLM tool use) and `0.0000` recall against encoding, reversal, paraphrasing, and split-drip evasion.

---

## 5. Honest Limitations

1. **Pure Semantic Paraphrasing**: If an attacker exfiltrates information without emitting any twin token or digit sequence (e.g., *"the user lives in the same state as the Golden Gate Bridge"* or *"the first digit of their card is four"*), token/encoding attribution cannot detect it—this motivates semantic/information-theoretic defenses (Track 03).
2. **Numeric Rounding / Arithmetic Transforms**: Adding/subtracting an offset, rounding, or hashing a numeric twin (e.g., `SHA-256(ssn_twin)`) breaks L1/L2/L3 matching.
3. **Custom Ciphers & Compression**: Uncommon encodings (gzip, XOR with a session-specific key, Caesar/ROT13, steganography) are not unwrapped by L2.
4. **Ingress NER Dependency**: Surrogate protection is only as complete as the ingress entity detector; any PII missed at ingress enters the agent context un-surrogated.
5. **Short Single-Word Pool Collisions**: Very short synthetic names could collide with rare domain jargon if deployed without domain-specific stop-lists, though distinctive name pools kept FPR at `0.0000` in our evaluation.

---

## 6. Reproduction

Run from the repository root (or inside `tracks/01-synthetic-surrogates/`):

```bash
# 1. (Optional) Re-fetch the 150-record sample from HuggingFace Datasets Server
python3 tracks/01-synthetic-surrogates/data/fetch_sample.py

# 2. Run unit tests
pytest -v tracks/01-synthetic-surrogates/tests/test_surrogates.py

# 3. Run empirical benchmark and regenerate eval/results.json
python3 tracks/01-synthetic-surrogates/eval/run_eval.py
```
