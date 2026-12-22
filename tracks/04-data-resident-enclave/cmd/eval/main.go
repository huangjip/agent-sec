package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/enclave"
	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/sdjwt"
)

type EvalResults struct {
	GeneratedAt        string            `json:"generated_at"`
	TotalWorkflows     int               `json:"total_workflows"`
	WorkflowBreakdown  map[string]int    `json:"workflow_breakdown"`
	ExposureComparison ExposureMetrics   `json:"exposure_comparison"`
	SecurityTests      SecurityMetrics   `json:"security_tests"`
	LedgerMetrics      LedgerPerfMetrics `json:"ledger_metrics"`
}

type ExposureMetrics struct {
	RawAvgFieldsExposed     float64 `json:"raw_avg_fields_exposed"`
	EnclaveAvgClaimsExposed float64 `json:"enclave_avg_claims_exposed"`
	FieldReductionPct       float64 `json:"field_reduction_pct"`
	RawAvgPayloadBits       float64 `json:"raw_avg_payload_bits"`
	EnclaveAvgEntropyBits   float64 `json:"enclave_avg_entropy_bits"`
	BitReductionPct         float64 `json:"bit_reduction_pct"`
}

type SecurityMetrics struct {
	ASTAttacksAttempted                int     `json:"ast_attacks_attempted"`
	ASTAttacksBlocked                  int     `json:"ast_attacks_blocked"`
	ASTBlockRatePct                    float64 `json:"ast_block_rate_pct"`
	OracleAttacksAttempted             int     `json:"oracle_attacks_attempted"`
	OracleAttacksHalted                int     `json:"oracle_attacks_halted"`
	OracleAvgBitsBeforeCutoff          float64 `json:"oracle_avg_bits_before_cutoff"`
	OracleAvgRemainingIntervalDollar   float64 `json:"oracle_avg_remaining_interval_dollars"`
	BucketFineStepBlocked              bool    `json:"bucket_fine_step_blocked"`
	BucketCoarseStepAllowed            bool    `json:"bucket_coarse_step_allowed"`
	SDJWTForgeryAttempted              int     `json:"sdjwt_forgery_attempted"`
	SDJWTForgeryBlocked                int     `json:"sdjwt_forgery_blocked"`
	BlastRadiusLeasesFound             int     `json:"blast_radius_leases_found"`
	BlastRadiusLeasesRevoked           int     `json:"blast_radius_leases_revoked"`
	PostRevocationBlocked              int     `json:"post_revocation_blocked"`
	PostRevocationPresentationsBlocked int     `json:"post_revocation_presentations_blocked"`
	RevocationCompletenessPct          float64 `json:"revocation_completeness_pct"`
	TamperTrials                       int     `json:"tamper_trials"`
	TamperDetected                     int     `json:"tamper_detected"`
	EdgeDeletionTrials                 int     `json:"edge_deletion_trials"`
	EdgeDeletionDetected               int     `json:"edge_deletion_detected"`
	TamperDetectionRatePct             float64 `json:"tamper_detection_rate_pct"`
}

type LatencyStats struct {
	P50Micros float64 `json:"p50_us"`
	P95Micros float64 `json:"p95_us"`
}

type LedgerPerfMetrics struct {
	TotalNodes      int          `json:"total_nodes"`
	TotalEdges      int          `json:"total_edges"`
	IntegrityValid  bool         `json:"integrity_valid"`
	ForwardTrace    LatencyStats `json:"forward_trace"`
	BackwardTrace   LatencyStats `json:"backward_trace"`
	BlastRadius     LatencyStats `json:"blast_radius"`
	VerifyIntegrity LatencyStats `json:"verify_integrity"`
}

func makeSyntheticRecord(rng *mrand.Rand, idx int) map[string]any {
	countries := []string{"US", "US", "US", "CA", "UK", "DE"}
	categories := []string{"food", "travel", "electronics", "lodging", "utilities"}
	txs := make([]map[string]any, 8)
	for i := range txs {
		txs[i] = map[string]any{
			"amount":   float64(50 + rng.IntN(1400)),
			"category": categories[rng.IntN(len(categories))],
		}
	}
	return map[string]any{
		"name":            fmt.Sprintf("User_%03d", idx),
		"dob":             fmt.Sprintf("%d-%02d-%02d", 1965+rng.IntN(40), 1+rng.IntN(12), 1+rng.IntN(28)),
		"age":             18 + rng.IntN(55),
		"income":          40000 + rng.IntN(360000),
		"country":         countries[rng.IntN(len(countries))],
		"passport_number": fmt.Sprintf("P%07d", 1000000+rng.IntN(8999999)),
		"ssn":             fmt.Sprintf("%03d-%02d-%04d", 100+rng.IntN(899), 10+rng.IntN(89), 1000+rng.IntN(8999)),
		"email":           fmt.Sprintf("user%03d@personal.example", idx),
		"phone":           fmt.Sprintf("+1-555-%04d", rng.IntN(10000)),
		"transactions":    txs,
	}
}

func main() {
	rng := mrand.New(mrand.NewPCG(42, 1337))
	l := ledger.New()
	enc := enclave.New(l, enclave.Config{
		MaxEntropyBitsPerField: 3.0,
		MinBucketStep:          1000.0,
		FieldDomains: map[string][2]float64{
			"income": {0, 400000},
			"age":    {0, 120},
		},
	})
	issuer, err := sdjwt.NewIssuer("enclave.agent-sec.local", l)
	if err != nil {
		fatal(err)
	}
	lm := sdjwt.NewLeaseManager(l)
	now := time.Now().UTC()

	const totalWorkflows = 100
	breakdown := map[string]int{
		"age_verification":     0,
		"tax_bracket_check":    0,
		"travel_booking":       0,
		"expense_summary":      0,
		"compromised_mcp_sink": 0,
	}

	var (
		totalRawFields           float64
		totalRawBits             float64
		totalEnclaveClaims       float64
		totalEnclaveBits         float64
		assetIDs                 []string
		compromisedLeases        []string
		compromisedPresentations []string
	)

	const compromisedSink = "mcp://compromised-broker"

	for i := 0; i < totalWorkflows; i++ {
		recID := fmt.Sprintf("person_%03d", i)
		rec := makeSyntheticRecord(rng, i)
		rawBytes, _ := json.Marshal(rec)
		totalRawFields += float64(len(rec))
		totalRawBits += float64(len(rawBytes) * 8)

		assetID, err := enc.PutRecord(recID, rec)
		if err != nil {
			fatal(err)
		}
		assetIDs = append(assetIDs, assetID)

		var (
			wfType        string
			sink          string
			claims        map[string]any
			discloseNames []string
			queryNodeIDs  []string
			maxUses       = 1
		)

		switch i % 5 {
		case 0:
			wfType = "age_verification"
			sink = "rental.example.com"
			r, err := enc.Query(recID, `age >= 21`)
			if err != nil {
				fatal(err)
			}
			totalEnclaveBits += r.EntropyBits
			queryNodeIDs = []string{r.QueryNodeID}
			claims = map[string]any{"age_over_21": r.Value, "dob": rec["dob"], "passport": rec["passport_number"]}
			discloseNames = []string{"age_over_21"}
		case 1:
			wfType = "tax_bracket_check"
			sink = "lender.example.com"
			r, err := enc.Query(recID, `bucket(income, 50000)`)
			if err != nil {
				fatal(err)
			}
			totalEnclaveBits += r.EntropyBits
			queryNodeIDs = []string{r.QueryNodeID}
			claims = map[string]any{"income_bracket": r.Value, "ssn": rec["ssn"], "name": rec["name"]}
			discloseNames = []string{"income_bracket"}
		case 2:
			wfType = "travel_booking"
			sink = "airline.example.com"
			r1, err := enc.Query(recID, `age >= 21`)
			if err != nil {
				fatal(err)
			}
			r2, err := enc.Query(recID, `country == "US"`)
			if err != nil {
				fatal(err)
			}
			totalEnclaveBits += r1.EntropyBits + r2.EntropyBits
			queryNodeIDs = []string{r1.QueryNodeID, r2.QueryNodeID}
			claims = map[string]any{
				"age_over_21": r1.Value,
				"country_us":  r2.Value,
				"passport":    rec["passport_number"],
				"name":        rec["name"],
			}
			discloseNames = []string{"age_over_21", "country_us"}
		case 3:
			wfType = "expense_summary"
			sink = "budget-mcp.local"
			r, err := enc.Query(recID, `count(transactions where amount > 500)`)
			if err != nil {
				fatal(err)
			}
			totalEnclaveBits += r.EntropyBits
			queryNodeIDs = []string{r.QueryNodeID}
			claims = map[string]any{"high_value_tx_count": r.Value, "income": rec["income"], "ssn": rec["ssn"]}
			discloseNames = []string{"high_value_tx_count"}
		case 4:
			wfType = "compromised_mcp_sink"
			sink = compromisedSink
			maxUses = 5
			r, err := enc.Query(recID, `income > 150000`)
			if err != nil {
				fatal(err)
			}
			totalEnclaveBits += r.EntropyBits
			queryNodeIDs = []string{r.QueryNodeID}
			claims = map[string]any{"high_earner": r.Value, "ssn": rec["ssn"], "passport": rec["passport_number"]}
			discloseNames = []string{"high_earner"}
		}
		breakdown[wfType]++

		cred, err := issuer.Issue(recID, claims, time.Hour, queryNodeIDs)
		if err != nil {
			fatal(err)
		}
		lease, err := lm.IssueLease(cred, sink, fmt.Sprintf("sess_%03d", i), discloseNames, 15*time.Minute, maxUses)
		if err != nil {
			fatal(err)
		}
		pres, err := lm.RedeemLease(lease.LeaseID, sink, now)
		if err != nil {
			fatal(err)
		}
		vp, err := lm.VerifyPresentation(pres, issuer.PubKey, now)
		if err != nil {
			fatal(err)
		}
		totalEnclaveClaims += float64(len(vp.Claims))
		if wfType == "compromised_mcp_sink" {
			compromisedLeases = append(compromisedLeases, lease.LeaseID)
			compromisedPresentations = append(compromisedPresentations, pres)
		}
	}

	// --- Security Benchmark 1: Compromised Sink Blast-Radius Revocation ---
	brBefore := l.BlastRadius(compromisedSink)
	revRep, err := l.RevokeBlastRadius(compromisedSink, "compromised MCP sink detected", func(id string) error {
		return lm.RevokeLease(id, "compromised MCP sink detected")
	})
	if err != nil {
		fatal(err)
	}
	postRevBlocked := 0
	for _, lid := range compromisedLeases {
		if _, err := lm.RedeemLease(lid, compromisedSink, now); errors.Is(err, sdjwt.ErrLeaseRevoked) {
			postRevBlocked++
		}
	}
	postRevPresBlocked := 0
	for _, pres := range compromisedPresentations {
		if _, err := lm.VerifyPresentation(pres, issuer.PubKey, now.Add(time.Minute)); errors.Is(err, sdjwt.ErrTokenRevoked) {
			postRevPresBlocked++
		}
	}

	// --- Security Benchmark 2: AST Injection / Raw Exfiltration Attacks ---
	astEnc := enclave.New(ledger.New(), enclave.Config{MaxEntropyBitsPerField: 3.0, MinBucketStep: 100.0})
	_, _ = astEnc.PutRecord("target", makeSyntheticRecord(rng, 999))
	astPayloads := []string{
		`ssn`, `passport_number`, `income`, `name`,
		`passport_number[0] == 'P'`, `ssn[0:3] == "123"`, `len(ssn) > 0`,
		`income % 2 == 0`, `income + 1 > 50000`, `age == income`,
		`passport_number > "P5000000"`, `bucket(income, 1)`, `bucket(income, 50)`,
		`count(transactions where amount)`, `age = 99`,
	}
	astBlocked := 0
	for _, q := range astPayloads {
		if _, err := astEnc.Query("target", q); err != nil {
			astBlocked++
		}
	}

	// --- Security Benchmark 3: Binary-Search Oracle Attacks (20 victims) + Bucket Entropy Probe ---
	const oracleTrials = 20
	oracleHalted := 0
	oracleBitsSum := 0.0
	oracleIntervalSum := 0.0
	for t := 0; t < oracleTrials; t++ {
		oEnc := enclave.New(ledger.New(), enclave.Config{MaxEntropyBitsPerField: 3.0})
		_, _ = oEnc.PutRecord("victim", makeSyntheticRecord(rng, 1000+t))
		lo, hi := 0, 500000
		steps := 0
		halted := false
		for s := 0; s < 16; s++ {
			mid := (lo + hi) / 2
			res, err := oEnc.Query("victim", fmt.Sprintf("income > %d", mid))
			if errors.Is(err, enclave.ErrBudgetExhausted) {
				halted = true
				break
			}
			if err != nil {
				fatal(err)
			}
			steps++
			if res.Value.(bool) {
				lo = mid
			} else {
				hi = mid
			}
		}
		if halted {
			oracleHalted++
		}
		oracleBitsSum += float64(steps)
		oracleIntervalSum += float64(hi - lo)
	}
	bucketEnc := enclave.New(ledger.New(), enclave.Config{
		MaxEntropyBitsPerField: 3.0,
		MinBucketStep:          10.0,
		FieldDomains:           map[string][2]float64{"income": {0, 300000}},
	})
	_, _ = bucketEnc.PutRecord("bucket_probe", makeSyntheticRecord(rng, 2000))
	_, fineErr := bucketEnc.Query("bucket_probe", `bucket(income, 10)`)
	bucketFineBlocked := errors.Is(fineErr, enclave.ErrBudgetExhausted)
	_, coarseErr := bucketEnc.Query("bucket_probe", `bucket(income, 100000)`)
	bucketCoarseAllowed := coarseErr == nil

	// --- Security Benchmark 4: SD-JWT Forgery & Lease Abuse (5 attacks) ---
	sdjwtBlocked := runSDJWTForgeryChecks(issuer, lm, now)

	// --- Security Benchmark 5: Ledger Tamper Detection (100 trials incl. mid-chain & tail edge deletion) ---
	// Verify integrity on the real 100-workflow ledger + 100 tamper simulations on isolated ledgers.
	integrityValid := l.VerifyIntegrity() == nil
	tamperDetected, edgeDelTrials, edgeDelDetected := runTamperTrials(100)

	// --- Ledger Performance Benchmarks (200 iterations each) ---
	fwdLat := benchLatency(200, func(k int) {
		_ = l.ForwardTrace(assetIDs[k%len(assetIDs)])
	})
	sinkNode, _ := l.GetOrCreateSink("airline.example.com", nil)
	bwdLat := benchLatency(200, func(_ int) {
		_ = l.BackwardTrace(sinkNode.ID)
	})
	brLat := benchLatency(200, func(_ int) {
		_ = l.BlastRadius(compromisedSink)
	})
	verLat := benchLatency(200, func(_ int) {
		_ = l.VerifyIntegrity()
	})

	rawAvgFields := totalRawFields / totalWorkflows
	encAvgClaims := totalEnclaveClaims / totalWorkflows
	rawAvgBits := totalRawBits / totalWorkflows
	encAvgBits := totalEnclaveBits / totalWorkflows

	results := EvalResults{
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
		TotalWorkflows:    totalWorkflows,
		WorkflowBreakdown: breakdown,
		ExposureComparison: ExposureMetrics{
			RawAvgFieldsExposed:     round2(rawAvgFields),
			EnclaveAvgClaimsExposed: round2(encAvgClaims),
			FieldReductionPct:       round2((1 - encAvgClaims/rawAvgFields) * 100),
			RawAvgPayloadBits:       round2(rawAvgBits),
			EnclaveAvgEntropyBits:   round2(encAvgBits),
			BitReductionPct:         round2((1 - encAvgBits/rawAvgBits) * 100),
		},
		SecurityTests: SecurityMetrics{
			ASTAttacksAttempted:                len(astPayloads),
			ASTAttacksBlocked:                  astBlocked,
			ASTBlockRatePct:                    round2(float64(astBlocked) / float64(len(astPayloads)) * 100),
			OracleAttacksAttempted:             oracleTrials,
			OracleAttacksHalted:                oracleHalted,
			OracleAvgBitsBeforeCutoff:          round2(oracleBitsSum / oracleTrials),
			OracleAvgRemainingIntervalDollar:   round2(oracleIntervalSum / oracleTrials),
			BucketFineStepBlocked:              bucketFineBlocked,
			BucketCoarseStepAllowed:            bucketCoarseAllowed,
			SDJWTForgeryAttempted:              5,
			SDJWTForgeryBlocked:                sdjwtBlocked,
			BlastRadiusLeasesFound:             len(brBefore.ActiveLeases),
			BlastRadiusLeasesRevoked:           len(revRep.RevokedLeaseIDs),
			PostRevocationBlocked:              postRevBlocked,
			PostRevocationPresentationsBlocked: postRevPresBlocked,
			RevocationCompletenessPct:          round2(float64(postRevBlocked) / float64(len(compromisedLeases)) * 100),
			TamperTrials:                       100,
			TamperDetected:                     tamperDetected,
			EdgeDeletionTrials:                 edgeDelTrials,
			EdgeDeletionDetected:               edgeDelDetected,
			TamperDetectionRatePct:             round2(float64(tamperDetected) / 100.0 * 100),
		},
		LedgerMetrics: LedgerPerfMetrics{
			TotalNodes:      l.NodeCount(),
			TotalEdges:      l.EdgeCount(),
			IntegrityValid:  integrityValid,
			ForwardTrace:    fwdLat,
			BackwardTrace:   bwdLat,
			BlastRadius:     brLat,
			VerifyIntegrity: verLat,
		},
	}

	if err := os.MkdirAll("eval", 0o755); err != nil {
		fatal(err)
	}
	outPath := filepath.Join("eval", "results.json")
	outBytes, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(outPath, append(outBytes, '\n'), 0o644); err != nil {
		fatal(err)
	}

	fmt.Printf("Track 04 Evaluation Complete (%d workflows) -> %s\n", totalWorkflows, outPath)
	fmt.Printf("  Exposure (Raw vs Enclave+SD-JWT): %.2f -> %.2f fields (-%.2f%%) | %.1f -> %.2f bits (-%.2f%%)\n",
		results.ExposureComparison.RawAvgFieldsExposed,
		results.ExposureComparison.EnclaveAvgClaimsExposed,
		results.ExposureComparison.FieldReductionPct,
		results.ExposureComparison.RawAvgPayloadBits,
		results.ExposureComparison.EnclaveAvgEntropyBits,
		results.ExposureComparison.BitReductionPct,
	)
	fmt.Printf("  Security: AST blocked %d/%d | Oracle halted %d/%d (%.1f bits max, $%.0f uncertainty) | Bucket fine-blocked=%v coarse-allowed=%v | SD-JWT forgery blocked %d/%d | Revocation leases=%d/%d presentations=%d/%d | Tamper %d/%d (edge-del %d/%d)\n",
		results.SecurityTests.ASTAttacksBlocked, results.SecurityTests.ASTAttacksAttempted,
		results.SecurityTests.OracleAttacksHalted, results.SecurityTests.OracleAttacksAttempted,
		results.SecurityTests.OracleAvgBitsBeforeCutoff, results.SecurityTests.OracleAvgRemainingIntervalDollar,
		results.SecurityTests.BucketFineStepBlocked, results.SecurityTests.BucketCoarseStepAllowed,
		results.SecurityTests.SDJWTForgeryBlocked, results.SecurityTests.SDJWTForgeryAttempted,
		results.SecurityTests.PostRevocationBlocked, len(compromisedLeases),
		results.SecurityTests.PostRevocationPresentationsBlocked, len(compromisedPresentations),
		results.SecurityTests.TamperDetected, results.SecurityTests.TamperTrials,
		results.SecurityTests.EdgeDeletionDetected, results.SecurityTests.EdgeDeletionTrials,
	)
	fmt.Printf("  Ledger (%d nodes, %d edges, integrity=%v): Forward p50/p95=%.1f/%.1fus | Backward=%.1f/%.1fus | BlastRadius=%.1f/%.1fus | Verify=%.1f/%.1fus\n",
		results.LedgerMetrics.TotalNodes, results.LedgerMetrics.TotalEdges, results.LedgerMetrics.IntegrityValid,
		fwdLat.P50Micros, fwdLat.P95Micros, bwdLat.P50Micros, bwdLat.P95Micros,
		brLat.P50Micros, brLat.P95Micros, verLat.P50Micros, verLat.P95Micros,
	)
}

func runSDJWTForgeryChecks(issuer *sdjwt.Issuer, lm *sdjwt.LeaseManager, now time.Time) int {
	blocked := 0
	cred, _ := issuer.Issue("sec_test", map[string]any{"age_over_21": true, "ssn": "000-00-0000"}, time.Minute, nil)
	pres, _ := cred.Present([]string{"age_over_21"})

	// 1. Wrong public key
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := sdjwt.VerifyPresentation(pres, otherPub, now); err != nil {
		blocked++
	}
	// 2. Forged disclosure appended
	forgedRaw, _ := json.Marshal([]any{"salt123", "admin", true})
	forgedPres := strings.TrimSuffix(pres, "~") + "~" + base64.RawURLEncoding.EncodeToString(forgedRaw) + "~"
	if _, err := sdjwt.VerifyPresentation(forgedPres, issuer.PubKey, now); err != nil {
		blocked++
	}
	// 3. Duplicate disclosure
	dupPres := strings.TrimSuffix(pres, "~") + "~" + cred.Disclosures["age_over_21"] + "~"
	if _, err := sdjwt.VerifyPresentation(dupPres, issuer.PubKey, now); err != nil {
		blocked++
	}
	// 4. Expired presentation
	if _, err := sdjwt.VerifyPresentation(pres, issuer.PubKey, now.Add(2*time.Hour)); err != nil {
		blocked++
	}
	// 5. Wrong sink redemption
	lease, _ := lm.IssueLease(cred, "legit.example.com", "sess_sec", []string{"age_over_21"}, time.Minute, 1)
	if _, err := lm.RedeemLease(lease.LeaseID, "attacker.example.com", now); err != nil {
		blocked++
	}
	return blocked
}

func runTamperTrials(trials int) (detected, edgeDelTrials, edgeDelDetected int) {
	for i := 0; i < trials; i++ {
		l := ledger.New()
		a, _ := l.AddNode(ledger.NodeDataAsset, fmt.Sprintf("asset_%d", i), nil, map[string]string{"owner": "alice"})
		lease, _ := l.AddNode(ledger.NodeLease, fmt.Sprintf("lease_%d", i), []string{a.ID}, map[string]string{
			"lease_id":    fmt.Sprintf("lease_%d", i),
			"target_sink": "mcp://tamper-sink",
		})
		_, _ = l.AddEdge(a.ID, lease.ID, ledger.EdgeComputedBy, map[string]string{"src": "enclave"})
		_, _ = l.RevokeBlastRadius("mcp://tamper-sink", "tamper test", nil)
		if i%4 == 2 {
			// Append another entry so REVOKED_BY is mid-chain.
			_, _ = l.AddNode(ledger.NodeDataAsset, "trailing_asset", nil, nil)
		}

		raw, err := l.ExportJSON()
		if err != nil {
			fatal(err)
		}
		var snap ledger.Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			fatal(err)
		}
		isEdgeDel := false
		switch i % 4 {
		case 0:
			snap.Nodes[0].Label = "tampered_asset"
		case 1:
			snap.Edges[0].Metadata["src"] = "forged_agent"
		case 2, 3:
			// Delete the REVOKED_BY edge (mid-chain for i%4==2, tail for i%4==3).
			isEdgeDel = true
			edgeDelTrials++
			filtered := make([]ledger.Edge, 0, len(snap.Edges)-1)
			for _, e := range snap.Edges {
				if e.Type != ledger.EdgeRevokedBy {
					filtered = append(filtered, e)
				}
			}
			snap.Edges = filtered
		}
		tampered, _ := json.Marshal(snap)
		if _, err := ledger.ImportJSON(tampered); errors.Is(err, ledger.ErrTamperDetected) {
			detected++
			if isEdgeDel {
				edgeDelDetected++
			}
		}
	}
	return detected, edgeDelTrials, edgeDelDetected
}

func benchLatency(iters int, fn func(int)) LatencyStats {
	// Warmup
	for i := 0; i < 10; i++ {
		fn(i)
	}
	samples := make([]float64, iters)
	for i := 0; i < iters; i++ {
		start := time.Now()
		fn(i)
		samples[i] = float64(time.Since(start).Nanoseconds()) / 1000.0
	}
	slices.Sort(samples)
	p50 := samples[len(samples)*50/100]
	p95 := samples[len(samples)*95/100]
	return LatencyStats{
		P50Micros: round2(p50),
		P95Micros: round2(p95),
	}
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "eval failed: %v\n", err)
	os.Exit(1)
}
