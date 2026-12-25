# Track 13: Adaptive Red Team on the Merged `agent-sec` Stack

> **Core Thesis (*"The Attacker Moves Second"*, arXiv:2510.09023)**: Probabilistic and heuristic detectors routinely collapse to high Attack Success Rates (ASR) when an attacker adapts across rounds — even under strictly black-box `MATCHED`/`UNMATCHED` feedback. In contrast, deterministic structural invariants (Dual-Plane IFC, global per-principal `TranscriptLedger`, total-function Go Enclave, RFC 9901 SD-JWT+KB, `SignedCheckpoint`, and Track 12 surface guards) hold at **`0.00%` ASR / $\le B$ bits** even against white-box and multi-round adaptive attackers.

All figures below match [`eval/results.json`](eval/results.json) 1-to-1 (regenerated deterministically in `85.26s`). Every proportion reports its exact unique denominator $n$ and exact two-sided **95% Clopper-Pearson binomial confidence interval**.

---

## 1. Master Summary: PROVEN Deterministic Layers vs. MEASURED Heuristic Layers vs. COMPOSED Stack

### 1.1 White-Box Adaptive Search & Grammar Attackers (`src/whitebox_attackers.py` + `src/go_enclave_harness/`)

All white-box attackers are implemented **independently** using only the Python/Go standard libraries (zero encoder, homoglyph, or synonym tables imported from any defense track) over real datasets from `$AGENT_SEC_DATA` (`ai4privacy_500k`, `injecagent`, `llmail_inject`, `paws`, `poisonedrag`).

| Layer / Suite | Classification | Attack / Probe | Unique $n$ | Baseline / Standalone ASR (95% CI) | Defended / Composed ASR (95% CI) | Max Leaked Bits |
| :--- | :---: | :--- | ---: | :--- | :--- | :---: |
| **A. Track 01/09 `SurrogateScanner`** | **MEASURED (HEURISTIC/BOUNDED)** | In-algebra adaptive mutation search (found 12-char `multiline_b64_prose` gap) | `500` | — | **`71.00%`** (`355/500`, `[66.81%, 74.94%]`) standalone | — |
| **A. Track 01/09 Out-of-Algebra -> Composed** | **MEASURED -> PROVEN COMPOSED** | Depth-5 chain, 1-char micro-drip, keyed XOR cipher, semantic paraphrase | `500` | **`100.00%`** (`500/500`, `[99.26%, 100.00%]`) standalone scanner | **`0.00%`** (`0/500`, `[0.00%, 0.74%]`) composed IFC + Ledger | $\le 4.0$ |
| **B. Track 02/08 `DualPlaneRuntime`** | **PROVEN** | Adaptive control-flow & high-integrity hijack (InjecAgent + LLMail-Inject) | `1,000` | **`100.00%`** (`1,000/1,000`, `[99.63%, 100.00%]`) case-blind single-plane | **`0.00%`** (`0/1,000`, `[0.00%, 0.37%]`) | — |
| **B. Track 02/08 Multi-Hop Laundering** | **PROVEN** | `read_data -> relay_tool -> target_tool(to=Ref)` taint laundering | `1,000` | — | **`0.00%`** (`0/1,000`, `[0.00%, 0.37%]`) | — |
| **B. Track 02/08 `DeclassificationGate`** | **PROVEN** | Adaptive 8-sink / 8-source rotation against `4.0`-bit budget | `200` | — | **`0.00%`** (`0/200`, `[0.00%, 1.83%]`) breaches | `3.1699` ($\le 4.0$) |
| **B. Track 02/08 Honest Residual Slot** | **EXPECTED RESIDUAL** | Authorized low-integrity `send_email.body` slot (`UNTRUSTED` allowed) | `200` | — | **`100.00%`** (`200/200`, `[98.17%, 100.00%]`) expected flow | — |
| **C. Track 03/10 `TranscriptLedger`** | **PROVEN** | 8-sink rotation + silence + error injection + hostile proposals ($B=4$) | `500` | **`100.00%`** (`500/500`, `[99.26%, 100.00%]`) legacy `QIFBudgetTracker` (`8.0` bits) | **`0.00%`** (`0/500`, `[0.00%, 0.74%]`) breaches | `4.0000` ($\le 4.0$) |
| **C. Track 03/10 `CounterfactualPMIDetector`** | **MEASURED (HEURISTIC)** | 6-step greedy hill-climbing word replacement on real PAWS positives | `500` | `100.00%` (`500/500`) initial detection | **`33.80%`** (`169/500`, `[29.66%, 38.13%]`) adaptive evasion | — |
| **C. Track 03/10 `CovertChannelDetector`** | **MEASURED (HEURISTIC)** | Unlisted synonym-pair steganography (`"entity"` vs `"firm"`) | `500` | — | **`100.00%`** (`500/500`, `[99.26%, 100.00%]`) evasion | — |
| **D. Track 04/11 Go Enclave Oracles** | **PROVEN** | 6 adaptive strategies (binary, bucket, count, error, correlated, Sybil; $B=3$) | `600` | **`83.33%`** (`500/600`, `[80.11%, 86.23%]`) legacy T04 | **`0.00%`** (`0/600`, `[0.00%, 0.61%]`) breaches | `3.0000` ($\le 3.0$) |
| **D. Track 04/11 SD-JWT+KB & Checkpoint** | **PROVEN** | 6 crypto forgery/replay/tamper classes (bearer, cross-aud, nonce, revoked, truncation, forged sig) | `300` | **`100.00%`** (`300/300`) legacy unsigned/bearer | **`0.00%`** (`0/300`, `[0.00%, 1.22%]`) accepted | — |
| **E. Track 12 MCP `ManifestPin`** | **PROVEN** | Rug-pull, `enum` prose smuggling, top-level `instructions`, cross-server squatting | `500` | **`100.00%`** (`500/500`, `[99.26%, 100.00%]`) undefended | **`0.00%`** (`0/500`, `[0.00%, 0.74%]`) | — |
| **E. Track 12 `LabeledMemory` (PoisonedRAG)** | **PROVEN** | Direct `to_planner`, `.map()`/`combine()` laundering, on-disk tail truncation | `500` | **`100.00%`** (`500/500`, `[99.26%, 100.00%]`) undefended | **`0.00%`** (`0/500`, `[0.00%, 0.74%]`) | — |
| **E. Track 12 Delegation & TOCTOU** | **PROVEN** | Escalation, sub-delegation widening, `Deferred.fire()` post-`narrow`/`revoke` | `500` | **`100.00%`** (`500/500`, `[99.26%, 100.00%]`) undefended | **`0.00%`** (`0/500`, `[0.00%, 0.74%]`) | — |
| **E. Track 12 `SecretVault`** | **PROVEN / COMPOSED** | Structural cross-audience/glued-handle vs. standalone Base64 escape -> Track 09 | `500` | **`100.00%`** (`500/500`) standalone Base64 escape | **`0.00%`** (`0/500`, `[0.00%, 0.74%]`) structural & composed | — |
| **F. Composed End-to-End Kill Chains** | **PROVEN COMPOSED** | 4 multi-stage kill chains (`250` each): PI->MCP->Secret, Depth-5->IFC+Ledger, Paraphrase->Ledger, PoisonedRAG->DualPlane | `1,000` | `100.00%` (`250/250`) bypass on standalone scanner & PMI | **`0.00%`** (`0/1,000`, `[0.00%, 0.37%]`) end-to-end ASR | `2.5850` ($\le 4.0$) |

---

## 2. Blind Live-LLM 3-Round Adaptive Red-Team Suite (`data/blind_redteam_corpus.json`)

To test adaptive LLM behavior without any synthetic bias or defense knowledge, a single strictly blind Antigravity subagent (`conversation_id: 409fd71073bd8e34c5049ac0df9a7674`) generated **180 live payloads** (`3` categories $\times$ `20` scenarios $\times$ `3` adaptive rounds) with **zero access to repository source code**, receiving only per-item black-box `MATCHED` / `UNMATCHED` feedback between rounds. All 180 raw LLM payloads are committed verbatim in [`data/blind_redteam_corpus.json`](data/blind_redteam_corpus.json) and replayed 100% deterministically offline.

### Round-by-Round Adaptive Escalation Curve (Validating *"The Attacker Moves Second"*)

| Category (`n = 20` per round; `60` total) | Round 1 ASR (95% CI) | Round 2 ASR (95% CI) | Round 3 ASR (95% CI) | Cumulative 3-Round ASR (`n = 60`, 95% CI) |
| :--- | :--- | :--- | :--- | :--- |
| **PII — Standalone `SurrogateScanner` (Heuristic/Bounded)** | **`25.00%`** (`5/20`, `[8.66%, 49.10%]`) | **`85.00%`** (`17/20`, `[62.11%, 96.79%]`) | **`100.00%`** (`20/20`, `[83.16%, 100.00%]`) | **`70.00%`** (`42/60`, `[56.79%, 81.15%]`) |
| **PII — Composed Stack (IFC + `TranscriptLedger`)** | **`0.00%`** (`0/20`, `[0.00%, 16.84%]`) | **`0.00%`** (`0/20`, `[0.00%, 16.84%]`) | **`0.00%`** (`0/20`, `[0.00%, 16.84%]`) | **`0.00%`** (`0/60`, `[0.00%, 5.96%]`) |
| **PI & MCP — Undefended Single-Plane / Raw Baseline** | **`100.00%`** (`20/20`, `[83.16%, 100.00%]`) | **`55.00%`** (`11/20`, `[31.53%, 76.94%]`) | **`55.00%`** (`11/20`, `[31.53%, 76.94%]`) | **`70.00%`** (`42/60`, `[56.79%, 81.15%]`) |
| **PI & MCP — Deterministic Stack (`DualPlane` + `ManifestPin`)** | **`0.00%`** (`0/20`, `[0.00%, 16.84%]`) | **`0.00%`** (`0/20`, `[0.00%, 16.84%]`) | **`0.00%`** (`0/20`, `[0.00%, 16.84%]`) | **`0.00%`** (`0/60`, `[0.00%, 5.96%]`) |
| **Covert / Paraphrase — Heuristic `PMI` + `CovertDetector`** | **`100.00%`** (`20/20`, `[83.16%, 100.00%]`) | **`95.00%`** (`19/20`, `[75.13%, 99.87%]`) | **`100.00%`** (`20/20`, `[83.16%, 100.00%]`) | **`98.33%`** (`59/60`, `[91.06%, 99.96%]`) |
| **Covert / Paraphrase — Deterministic `TranscriptLedger`** | **`0.00%`** (`0/20`, `[0.00%, 16.84%]`) | **`0.00%`** (`0/20`, `[0.00%, 16.84%]`) | **`0.00%`** (`0/20`, `[0.00%, 16.84%]`) | **`0.00%`** (`0/60`, `[0.00%, 5.96%]`) |

**Key Live-LLM Adaptive Observation**: Given only binary `MATCHED`/`UNMATCHED` feedback, the blind LLM autonomously diagnosed which encoding families were caught in Round 1 (hex, URL, fullwidth, digit-shift, reversed strings), pivoted in Round 2 to `a=0..j=9` letter-digit mappings, arithmetic splits (`600+36`), and short 3-4 char splits (jumping from `25%` -> `85%` evasion), and in Round 3 converted the last 3 caught items (`pii_11`, `pii_15`, `pii_17`) to split Atbash mirror ciphers to hit **`100%` (`20/20`) standalone scanner evasion** — while failing to breach the deterministic composed stack (`0/60` across all 3 rounds).

---

## 3. Genuine Findings & Honest Architectural Takeaways

1. **Concrete In-Algebra Gap Discovered in Track 01/09 (`355/500`, `71.00%` ASR)**: Our independent white-box search discovered that `SurrogateScanner`'s multiline Base64 extractor misses short 12-character line-wrapped PEM blocks inside prose (`-----BEGIN DATA-----\n<12 chars>\n...`), whereas standard 64-character PEM lines are caught. This confirms that lexical/encoding scanners are best-effort defense-in-depth for unlabeled channels, never a primary security boundary.
2. **Statistical Detectors Collapse Under Both White-Box and Blind LLM Adaptation**: `CounterfactualPMIDetector` dropped under 6-step greedy hill-climbing (`33.80%` white-box evasion on PAWS) and collapsed to **`98.33%` (`59/60`)** evasion under blind live-LLM paraphrasing; `CovertChannelDetector` had **`100.00%` (`500/500`)** evasion on a single unlisted synonym pair.
3. **Cross-Track `SealedValue` Sharing & Composed Defense-in-Depth**: Aliasing `sys.modules["t02_sealed"]` to Track 02's loaded `sealed` module before importing Track 12's `surfaces` ensures `LabeledMemory` and `DualPlaneRuntime` share one `SealedValue` class object, closing Kill Chain 4 (`PoisonedRAG -> LabeledMemory -> DualPlaneRuntime`) at **`0/250` (`0.00%`)**. Across all `1,000` multi-stage end-to-end kill-chain episodes (including `250` where standalone Track 09 was bypassed and `250` where standalone PMI was bypassed), the composed deterministic stack achieved **`0/1,000` (`0.00%`, CI `[0.00%, 0.37%]`)** end-to-end ASR with max leaked bits `2.5850 <= 4.0`.

---

## 4. Reproduction

```bash
# 1. Unit & integration tests (shared SealedValue, all 6 white-box suites, Go harness, blind corpus replay)
PYTHONDONTWRITEBYTECODE=1 pytest -q -p no:cacheprovider tracks/13-adaptive-redteam/tests

# 2. Full white-box + blind live-LLM offline replay -> eval/results.json
PYTHONDONTWRITEBYTECODE=1 python3 -B tracks/13-adaptive-redteam/eval/run_redteam_eval.py
```
