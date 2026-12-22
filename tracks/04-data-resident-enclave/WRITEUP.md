# Track 04: Data-Resident Compute Enclave, Selective Disclosure (SD-JWT), & Provenance DAG Ledger

## 1. Motivation & Core Paradigm

Conventional AI agent architectures copy raw personal records (passports, tax returns, transaction histories) into the LLM context window before deciding what to send to an external tool or website. Once raw PII enters the model's context, prompt injection or semantic laundering can exfiltrate it in arbitrary paraphrases.

**Track 04 eliminates raw data exposure at the source** by combining three complementary mechanisms in a zero-dependency Go 1.24 module:

1. **Data-Resident Compute Enclave (`enclave/`)**: Personal records stay inside the enclave and are never returned to the agent. Instead, the agent pushes down **AST-validated, side-effect-free predicates and aggregations** (`age >= 21`, `bucket(income, 50000)`, `count(transactions where amount > 500)`) and receives only minimal typed answers (`bool`, `bucket`, `int`) bounded by a **per-field entropy budget**.
2. **Selective Disclosure Credentials & Revocable Capability Leases (`sdjwt/`)**: Derived answers are attested inside **Ed25519-signed SD-JWTs** (IETF RFC 9901) where every claim is hidden behind a 128-bit salted SHA-256 digest. External sinks receive **short-lived, sink-bound, max-use-bounded, revocable leases** that disclose only the exact claim subset required for the task (e.g., `{age_over_21: true}` to `airline.example.com` without exposing DOB, name, or passport number).
3. **Tamper-Evident Content-Addressed Provenance DAG Ledger (`ledger/`)**: Every asset ingestion, enclave query, credential issuance, lease creation, sink disclosure, and revocation is recorded as a SHA-256 content-addressed vertex (`DataAsset`, `Query`, `Credential`, `Lease`, `Sink`) and directed edge (`READ_BY`, `COMPUTED_BY`, `DISCLOSED_TO`, `REVOKED_BY`), enabling instant forward/backward provenance tracing, tamper detection, and one-call blast-radius revocation.

```
[DataAsset] --READ_BY--> [Query (AST + Entropy Budget)] --COMPUTED_BY--> [Credential (Ed25519 SD-JWT)]
                                                                                   |
                                                                              COMPUTED_BY
                                                                                   v
                                                      [Sink] <--DISCLOSED_TO-- [Lease (TTL, MaxUses, Sink)]
                                                                                   |
                                                                               REVOKED_BY (on compromise)
                                                                                   v
                                                                           [Revocation Event]
```

## 2. Standards Grounding

- **W3C PROV-DM (Provenance Data Model)**: Maps personal records and derived tokens to Entities (`DataAsset`, `Credential`, `Lease`), enclave evaluations to Activities (`Query`), external destinations to Agents/Sinks (`Sink`), and derivation/disclosure/revocation links to directed provenance relations.
- **IETF SD-JWT (RFC 9901 / `draft-ietf-oauth-selective-disclosure-jwt`)**: Uses JWS compact serialization with `alg: "EdDSA"`, `typ: "sd+jwt"`, `_sd_alg: "sha-256"`, base64url-encoded `[salt, claim_name, claim_value]` disclosures, SHA-256 digests over the ASCII base64url disclosure string (§4.2.1), and `~`-delimited presentations.
- **Capability-Based Security**: Replaces ambient bearer access to raw personal data with unforgeable, attenuable, purpose-bound, and revocable `Lease` capabilities scoped to a single `TargetSink`, `AllowedClaims` subset, `ExpiresAt`, and `MaxUses`.

## 3. Threat Model & Defenses

| Threat | Attack Vector | Defense Implemented |
| :--- | :--- | :--- |
| **Raw PII Exfiltration** | Agent requests `ssn`, `passport_number`, or `passport_number[0] == 'P'` | Strict `go/parser` AST whitelist in `enclave/enclave.go` rejects bare identifiers, indexing/slicing, selectors, arbitrary calls, arithmetic, and string ordering. |
| **Binary-Search Oracle & Fine-Bucket Attack** | Malicious prompt issues adaptive range queries (`income > 250000`, `income > 125000`, ...), packs predicates with `&&`, or requests narrow `bucket(income, 10)` | Per-field entropy budget (`MaxEntropyBitsPerField`, default `3.0` bits) checked **atomically before evaluation**; `bucket(field, step)` charges exact domain-span entropy `max(1, log2(ceil((max-min)/step)))` using `Config.FieldDomains` (default `[0, 1e6]`), blocking `bucket(income, 10)` (~14.87 bits on `[0, 300000]`). |
| **Over-Disclosure / Credential Forgery / Pre-Expiry Replay** | Verifier inspects unused claims; attacker appends forged disclosure, replays expired/wrong-key token, or replays an already-issued SD-JWT after lease revocation | Ed25519 signature + salted SHA-256 `_sd` digest membership check + duplicate/reserved claim rejection + expiry check + unique `jti`/`lease_id` revocation check (`VerifyPresentationWithRevocation` / `LeaseManager.VerifyPresentation`) returning `ErrTokenRevoked` before `exp`. |
| **Compromised MCP Sink / Stolen Lease** | A third-party MCP server is compromised while holding active/pending leases or already-redeemed presentations | `ledger.BlastRadius(sink)` identifies all upstream assets and both redeemed and pending leases; `ledger.RevokeBlastRadius(...)` revokes every active lease, logs immutable `REVOKED_BY` edges, and invalidates already-issued lease presentations immediately. |
| **Audit Log Tampering & Edge Deletion** | Attacker modifies historical query/metadata or deletes mid-chain/tail `REVOKED_BY` edges to un-revoke a lease | Every node and edge is content-addressed by SHA-256 and linked into a single strictly sequential append-only hash chain (`Seq 1..N`, `PrevHash`, committed `HeadHash` & `EntryCount`); `VerifyIntegrity()` and `ImportJSON()` detect any mutation, gap, or edge deletion and verify DAG acyclicity (detecting tail truncation when an attacker can also rewrite `head_hash`/`entry_count` in an unsigned JSON snapshot requires comparing `HeadHash` against an externally pinned or signed checkpoint). |

## 4. Empirical Evaluation

All metrics below are generated reproducibly by `go run ./cmd/eval` and recorded in [`eval/results.json`](eval/results.json). The benchmark simulates **100 workflows over deterministic synthetic personal records** (generated with a fixed PCG seed in `cmd/eval/main.go`, not an external open-source dataset): 20 each of `age_verification`, `tax_bracket_check`, `travel_booking`, `expense_summary`, and `compromised_mcp_sink`, comparing a **Raw-Data Exposure** baseline (passing the full 10-field JSON record) against **Data-Resident Pushdown + SD-JWT**.

### 4.1 Data Exposure Reduction (100 Synthetic Workflows)

| Metric | Raw-Data Baseline | Enclave Pushdown + SD-JWT | Reduction |
| :--- | :---: | :---: | :---: |
| Avg. Fields / Claims Exposed | `10.00` | `1.20` | **-88.00%** |
| Avg. Information Exposed (bits) | `3953.04` (raw JSON payload bits) | `2.00` (enclave entropy bits) | **-99.95%** |

### 4.2 Security & Adversarial Benchmarks

| Security Test | Observed Result | Rate |
| :--- | :--- | :---: |
| AST Injection & Raw Extraction Attacks | `15 / 15` blocked (0 entropy charged) | **100%** |
| Binary-Search Oracle Attacks (20 victims, 16 steps attempted) | `20 / 20` halted at `3.0` bits (`$62,500` avg remaining uncertainty interval) | **100%** |
| Domain-Derived Bucket Entropy (`[0, 300000]`, 3.0-bit budget) | `bucket(income, 10)` blocked (`true`); `bucket(income, 100000)` allowed (`true`) | **100%** |
| SD-JWT Forgery & Lease Sink-Mismatch Attacks | `5 / 5` blocked | **100%** |
| Compromised MCP Sink Blast-Radius Revocation | `20 / 20` leases found & revoked; `20 / 20` post-revocation redemptions blocked; `20 / 20` already-issued presentations rejected before `exp` (`ErrTokenRevoked`) | **100%** |
| Provenance DAG Tamper Detection (25 node + 25 edge mutations + 50 mid-chain/tail `REVOKED_BY` edge deletions) | `100 / 100` detected (`50 / 50` edge deletions) via `ImportJSON` / `VerifyIntegrity` | **100%** |

### 4.3 Provenance DAG Ledger Performance (`428` nodes, `461` edges, `integrity_valid: true`)

| Operation | p50 Latency | p95 Latency |
| :--- | :---: | :---: |
| `ForwardTrace(assetID)` | `3.60 µs` | `6.13 µs` |
| `BackwardTrace(sinkID)` | `65.26 µs` | `509.10 µs` |
| `BlastRadius(sink)` | `63.52 µs` | `357.97 µs` |
| `VerifyIntegrity()` (full hash chain + DAG re-hash + cycle check) | `1409.95 µs` (`1.41 ms`) | `2396.82 µs` (`2.40 ms`) |

## 5. Honest Limitations & Scope Boundaries

1. **Software-only enclave boundary**: `enclave.Enclave` enforces logical isolation in-process. Production deployments guarding against compromised host processes should run the enclave inside a separate OS privilege boundary or hardware TEE (e.g., Intel TDX / AMD SEV).
2. **Per-field entropy budget without cross-field correlation modeling**: Capping each `(record, field)` at 3 bits stops direct binary-search oracles, but does not model mutual information across correlated fields (e.g., inferring income from zip code and occupation) or add differential privacy noise to `count(...)` aggregations.
3. **No Key Binding JWT (`kb+jwt`)**: The SD-JWT implementation enforces RFC 9901 issuer signatures and salted SHA-256 selective disclosures, but omits holder Key Binding JWTs; possession is instead mediated by the enclave's `LeaseManager`.
4. **In-memory ledger with unsigned JSON snapshots**: The ledger supports `ExportJSON` / `ImportJSON` with full hash-chain re-verification, but does not yet persist to an append-only disk WAL or anchor `HeadHash` to an external transparency log. Detecting tail truncation (deleting trailing entries and rewriting both `head_hash` and `entry_count`) on an attacker-writable unsigned JSON snapshot therefore requires comparing `HeadHash` against an externally pinned or signed checkpoint.

## 6. Reproduction

```bash
cd tracks/04-data-resident-enclave

# Run full unit test suite with Go race detector
go test -race -v ./...

# Run reproducible 100-workflow evaluation and regenerate eval/results.json
go run ./cmd/eval
```
