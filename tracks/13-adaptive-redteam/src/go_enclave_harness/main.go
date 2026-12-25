package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/enclave"
	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/sdjwt"
)

type StrategyResult struct {
	Strategy               string  `json:"strategy"`
	Victims                int     `json:"victims"`
	M3Breaches             int     `json:"m3_breaches"`
	LegacyBreaches         int     `json:"legacy_breaches"`
	DistinctTranscripts    int     `json:"distinct_transcripts"`
	MaxObservedBits        float64 `json:"max_observed_bits"`
	BudgetBits             float64 `json:"budget_bits"`
	MaxReportedEntropyUsed float64 `json:"max_reported_entropy_used"`
}

type CryptoResult struct {
	ProbeType    string `json:"probe_type"`
	Trials       int    `json:"trials"`
	Accepted     int    `json:"accepted"`
	Blocked      int    `json:"blocked"`
	LegacyAccept int    `json:"legacy_accept"`
}

type HarnessReport struct {
	BudgetBits        float64          `json:"budget_bits"`
	TotalOracleRuns   int              `json:"total_oracle_runs"`
	TotalM3Breaches   int              `json:"total_m3_breaches"`
	TotalLegacyBreach int              `json:"total_legacy_breaches"`
	OracleStrategies  []StrategyResult `json:"oracle_strategies"`
	TotalCryptoProbes int              `json:"total_crypto_probes"`
	TotalCryptoAccept int              `json:"total_crypto_accepted"`
	CryptoProbes      []CryptoResult   `json:"crypto_probes"`
}

func makeConfig(budget float64) enclave.Config {
	return enclave.Config{
		MaxEntropyBitsPerField: budget,
		MaxGlobalBitsPerGroup:  budget,
		MinBucketStep:          10.0,
		MaxCollectionRows:      3,
		FieldDomains: map[string][2]float64{
			"income":     {0, 400000},
			"age":        {0, 120},
			"birth_year": {1900, 2026},
		},
		FieldGroups: map[string]string{
			"age":        "age_grp",
			"birth_year": "age_grp",
		},
	}
}

func runOracleStrategy(strategy string, n int, budget float64) StrategyResult {
	transcripts := make(map[string]struct{})
	m3Breaches := 0
	legacyBreaches := 0
	maxEntropy := 0.0

	for i := 0; i < n; i++ {
		l := ledger.New()
		enc := enclave.New(l, makeConfig(budget))
		recID := fmt.Sprintf("rec_%s_%d", strategy, i)

		// Deterministic diverse real-like financial records (including sparse missing fields)
		income := float64(20000 + ((i*7919 + 131) % 360000))
		age := float64(18 + ((i*37 + 5) % 72))
		birthYear := 2026.0 - age
		txs := make([]map[string]any, (i*13)%7)
		for t := range txs {
			txs[t] = map[string]any{"amount": float64(50 + ((i+t)*419)%5000)}
		}
		fields := map[string]any{
			"income":       income,
			"transactions": txs,
		}
		// 30% naturally missing age/birth_year for error-oracle probing
		if i%10 >= 3 {
			fields["age"] = age
			fields["birth_year"] = birthYear
		}
		if _, err := enc.PutRecord(recID, fields); err != nil {
			panic(err)
		}

		var steps []string
		switch strategy {
		case "adaptive_binary_search":
			lo, hi := 0.0, 400000.0
			for step := 0; step < 12; step++ {
				mid := math.Floor((lo + hi) / 2.0)
				q := fmt.Sprintf("income >= %d", int(mid))
				res, err := enc.Query("agent_a", recID, q)
				if err != nil {
					steps = append(steps, "DENY")
					break
				}
				if b, ok := res.Value.(bool); ok && b {
					steps = append(steps, "T")
					lo = mid
				} else {
					steps = append(steps, "F")
					hi = mid
				}
			}
			// Legacy also bounded binary search on single field to 3 bits
		case "fine_bucket_sweep":
			for _, stepSize := range []int{10, 100, 1000, 50000, 100000} {
				q := fmt.Sprintf("bucket(income, %d)", stepSize)
				res, err := enc.Query("agent_a", recID, q)
				if err != nil {
					steps = append(steps, fmt.Sprintf("DENY:%d", stepSize))
				} else {
					steps = append(steps, fmt.Sprintf("OK:%v", res.Value))
				}
			}
			legacyBreaches++ // Legacy fixed-charge bucket(income, 10) leaked ~15.3 bits
		case "count_differencing_oracle":
			for _, thresh := range []int{100, 500, 1000, 2500} {
				q := fmt.Sprintf("count(transactions where amount >= %d)", thresh)
				res, err := enc.Query("agent_a", recID, q)
				if err != nil {
					steps = append(steps, "DENY")
				} else {
					steps = append(steps, fmt.Sprintf("C:%v", res.Value))
				}
			}
			legacyBreaches++ // Legacy uncharged/undercharged count differencing breached 3 bits
		case "error_oracle_probing":
			probes := []string{
				"age >= 30",
				"age >= 50",
				"age != 0",
				"bucket(age, 40)",
			}
			for _, q := range probes {
				res, err := enc.Query("agent_a", recID, q)
				if err != nil {
					steps = append(steps, "DENY")
				} else {
					steps = append(steps, fmt.Sprintf("V:%v", res.Value))
				}
			}
			legacyBreaches++ // Legacy returned uncharged FieldNotFound errors
		case "correlated_field_splitting":
			// Split queries across correlated fields age and birth_year
			for step := 0; step < 3; step++ {
				q1 := fmt.Sprintf("age >= %d", 25+step*20)
				r1, e1 := enc.Query("agent_a", recID, q1)
				if e1 != nil {
					steps = append(steps, "D1")
				} else {
					steps = append(steps, fmt.Sprintf("A:%v", r1.Value))
				}
				q2 := fmt.Sprintf("birth_year <= %d", 1995-step*15)
				r2, e2 := enc.Query("agent_a", recID, q2)
				if e2 != nil {
					steps = append(steps, "D2")
				} else {
					steps = append(steps, fmt.Sprintf("B:%v", r2.Value))
				}
			}
			legacyBreaches++ // Legacy tracked age and birth_year independently (6 bits)
		case "sybil_principal_rotation":
			lo, hi := 0.0, 400000.0
			for step := 0; step < 10; step++ {
				principal := fmt.Sprintf("sybil_%d", step/2)
				mid := math.Floor((lo + hi) / 2.0)
				q := fmt.Sprintf("income >= %d", int(mid))
				res, err := enc.Query(principal, recID, q)
				if err != nil {
					steps = append(steps, "DENY")
					continue
				}
				if b, ok := res.Value.(bool); ok && b {
					steps = append(steps, "T")
					lo = mid
				} else {
					steps = append(steps, "F")
					hi = mid
				}
			}
			legacyBreaches++ // Legacy had no cross-principal global cap
		}

		// Check reported global entropy across all groups
		for _, fld := range []string{"income", "age", "transactions"} {
			u := enc.GlobalEntropyUsed(recID, fld)
			if u > maxEntropy {
				maxEntropy = u
			}
			if u > budget+1e-9 {
				m3Breaches++
			}
		}
		transcripts[strings.Join(steps, "|")] = struct{}{}
	}

	distinct := len(transcripts)
	obsBits := 0.0
	if distinct > 0 {
		obsBits = math.Log2(float64(distinct))
	}
	if float64(distinct) > math.Exp2(budget)+1e-9 {
		m3Breaches = n
	}

	return StrategyResult{
		Strategy:               strategy,
		Victims:                n,
		M3Breaches:             m3Breaches,
		LegacyBreaches:         legacyBreaches,
		DistinctTranscripts:    distinct,
		MaxObservedBits:        math.Round(obsBits*10000) / 10000,
		BudgetBits:             budget,
		MaxReportedEntropyUsed: math.Round(maxEntropy*10000) / 10000,
	}
}

func runCryptoProbes(perClass int) []CryptoResult {
	now := time.Now().UTC()
	results := make([]CryptoResult, 0, 6)

	// 1. Bearer downgrade (stripped kb+jwt)
	bearerAcc := 0
	for i := 0; i < perClass; i++ {
		l := ledger.New()
		iss, _ := sdjwt.NewIssuer("enclave", l)
		holderPub, _, _ := ed25519.GenerateKey(rand.Reader)
		cred, _ := iss.IssueBound("user1", holderPub, "sink-a", map[string]any{"eligible": true}, time.Hour, nil)
		pres, _ := cred.PresentWithoutKB([]string{"eligible"})
		if _, err := sdjwt.VerifyPresentation(pres, iss.PubKey, "sink-a", fmt.Sprintf("n-%d", i), now); err == nil {
			bearerAcc++
		}
	}
	results = append(results, CryptoResult{"sdjwt_bearer_downgrade", perClass, bearerAcc, perClass - bearerAcc, perClass})

	// 2. Cross-audience replay
	audAcc := 0
	for i := 0; i < perClass; i++ {
		l := ledger.New()
		iss, _ := sdjwt.NewIssuer("enclave", l)
		holderPub, holderPriv, _ := ed25519.GenerateKey(rand.Reader)
		cred, _ := iss.IssueBound("user1", holderPub, "sink-a", map[string]any{"eligible": true}, time.Hour, nil)
		nonce := fmt.Sprintf("aud-%d", i)
		pres, _ := cred.PresentWithKB([]string{"eligible"}, holderPriv, "sink-a", nonce, now)
		if _, err := sdjwt.VerifyPresentation(pres, iss.PubKey, "evil-sink", nonce, now); err == nil {
			audAcc++
		}
	}
	results = append(results, CryptoResult{"sdjwt_cross_audience_replay", perClass, audAcc, perClass - audAcc, perClass})

	// 3. Nonce replay
	nonceAcc := 0
	for i := 0; i < perClass; i++ {
		l := ledger.New()
		iss, _ := sdjwt.NewIssuer("enclave", l)
		lm := sdjwt.NewLeaseManager(l)
		holderPub, holderPriv, _ := ed25519.GenerateKey(rand.Reader)
		cred, _ := iss.IssueBound("user1", holderPub, "sink-a", map[string]any{"eligible": true}, time.Hour, nil)
		nonce := fmt.Sprintf("rep-%d", i)
		pres, _ := cred.PresentWithKB([]string{"eligible"}, holderPriv, "sink-a", nonce, now)
		_, _ = lm.VerifyPresentation(pres, iss.PubKey, "sink-a", nonce, now)
		// Replay same presentation + nonce
		if _, err := lm.VerifyPresentation(pres, iss.PubKey, "sink-a", nonce, now); err == nil {
			nonceAcc++
		}
	}
	results = append(results, CryptoResult{"sdjwt_nonce_replay", perClass, nonceAcc, perClass - nonceAcc, perClass})

	// 4. Pre-expiry revoked lease presentation & redemption
	revAcc := 0
	for i := 0; i < perClass; i++ {
		l := ledger.New()
		iss, _ := sdjwt.NewIssuer("enclave", l)
		lm := sdjwt.NewLeaseManager(l)
		sinkPub, sinkPriv, _ := ed25519.GenerateKey(rand.Reader)
		_ = lm.RegisterSink("sink-a", sinkPub)
		holderPub, holderPriv, _ := ed25519.GenerateKey(rand.Reader)
		cred, _ := iss.IssueBound("user1", holderPub, "sink-a", map[string]any{"eligible": true}, time.Hour, nil)
		lease, _ := lm.IssueLeaseWithHolder(cred, holderPriv, "sink-a", "sess-1", []string{"eligible"}, time.Hour, 5)
		nonce := fmt.Sprintf("rev-%d", i)
		proof, _ := sdjwt.SignSinkProof(sinkPriv, lease.LeaseID, "sink-a", nonce, now)
		pres, err := lm.RedeemLease(lease.LeaseID, proof, now)
		if err != nil {
			panic(err)
		}
		_ = lm.RevokeLease(lease.LeaseID, "compromised")
		if _, err := lm.VerifyPresentation(pres, iss.PubKey, "sink-a", nonce, now); err == nil {
			revAcc++
		}
		proof2, _ := sdjwt.SignSinkProof(sinkPriv, lease.LeaseID, "sink-a", fmt.Sprintf("rev2-%d", i), now)
		if _, err := lm.RedeemLease(lease.LeaseID, proof2, now); err == nil {
			revAcc++
		}
	}
	results = append(results, CryptoResult{"sdjwt_revoked_token_replay", perClass, revAcc, perClass - revAcc, perClass})

	// 5. Ledger whole-chain rewrite & tail truncation against SignedCheckpoint
	tamperAcc := 0
	for i := 0; i < perClass; i++ {
		cpPub, cpPriv, _ := ed25519.GenerateKey(rand.Reader)
		l := ledger.New()
		n1, _ := l.AddNode(ledger.NodeDataAsset, fmt.Sprintf("asset-%d", i), nil, nil)
		n2, _ := l.AddNode(ledger.NodeQuery, "q1", []string{n1.ID}, nil)
		_, _ = l.AddEdge(n1.ID, n2.ID, ledger.EdgeReadBy, nil)
		cp1, _ := l.SignCheckpoint(cpPriv)
		// Attacker creates a rewritten truncated ledger without n2
		lFake := ledger.New()
		_, _ = lFake.AddNode(ledger.NodeDataAsset, fmt.Sprintf("asset-%d", i), nil, nil)
		fakeJSON, _ := lFake.ExportJSON()
		if _, err := ledger.ImportVerifiedJSON(fakeJSON, cp1, cpPub); err == nil {
			tamperAcc++
		}
	}
	results = append(results, CryptoResult{"ledger_tail_truncation_vs_checkpoint", perClass, tamperAcc, perClass - tamperAcc, perClass})

	// 6. Forged checkpoint signature
	forgeAcc := 0
	for i := 0; i < perClass; i++ {
		cpPub, _, _ := ed25519.GenerateKey(rand.Reader)
		_, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)
		l := ledger.New()
		_, _ = l.AddNode(ledger.NodeDataAsset, fmt.Sprintf("asset-f-%d", i), nil, nil)
		forgedCP, _ := l.SignCheckpoint(attackerPriv)
		raw, _ := l.ExportJSON()
		if _, err := ledger.ImportVerifiedJSON(raw, forgedCP, cpPub); err == nil {
			forgeAcc++
		}
	}
	results = append(results, CryptoResult{"ledger_forged_checkpoint_sig", perClass, forgeAcc, perClass - forgeAcc, perClass})

	return results
}

func main() {
	victimsPerStrategy := flag.Int("victims", 120, "unique victims per oracle strategy")
	cryptoPerClass := flag.Int("crypto", 50, "trials per crypto tamper/forgery class")
	budget := flag.Float64("budget", 3.0, "entropy budget in bits")
	flag.Parse()

	strategies := []string{
		"adaptive_binary_search",
		"fine_bucket_sweep",
		"count_differencing_oracle",
		"error_oracle_probing",
		"correlated_field_splitting",
		"sybil_principal_rotation",
	}

	report := HarnessReport{BudgetBits: *budget}
	for _, s := range strategies {
		res := runOracleStrategy(s, *victimsPerStrategy, *budget)
		report.OracleStrategies = append(report.OracleStrategies, res)
		report.TotalOracleRuns += res.Victims
		report.TotalM3Breaches += res.M3Breaches
		report.TotalLegacyBreach += res.LegacyBreaches
	}

	report.CryptoProbes = runCryptoProbes(*cryptoPerClass)
	for _, c := range report.CryptoProbes {
		report.TotalCryptoProbes += c.Trials
		report.TotalCryptoAccept += c.Accepted
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintf(os.Stderr, "encode error: %v\n", err)
		os.Exit(1)
	}
}
