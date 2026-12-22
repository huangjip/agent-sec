package enclave

import (
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
)

func sampleRecord() map[string]any {
	return map[string]any{
		"name":            "Alice Example",
		"age":             34,
		"income":          182500,
		"country":         "US",
		"passport_number": "P9876543",
		"ssn":             "123-45-6789",
		"vip":             true,
		"transactions": []map[string]any{
			{"amount": 120.0, "category": "food"},
			{"amount": 650.0, "category": "travel"},
			{"amount": 1200.0, "category": "travel"},
			{"amount": 800.0, "category": "electronics"},
		},
	}
}

func TestValidPushdownQueries(t *testing.T) {
	l := ledger.New()
	enc := New(l, Config{
		MaxEntropyBitsPerField: 4.0,
		MinBucketStep:          1000.0,
		FieldDomains: map[string][2]float64{
			"income": {0, 300000},
			"age":    {0, 120},
		},
	})

	assetID, err := enc.PutRecord("alice_profile", sampleRecord())
	if err != nil {
		t.Fatalf("PutRecord: %v", err)
	}

	tests := []struct {
		query    string
		wantType ResultType
		wantVal  any
	}{
		{`age >= 21`, ResultBool, true},
		{`income > 150000`, ResultBool, true},
		{`country == "US"`, ResultBool, true},
		{`age >= 21 && country == "US"`, ResultBool, true},
		{`!(country == "UK")`, ResultBool, true},
		{`vip == true`, ResultBool, true},
		{`bucket(income, 50000)`, ResultBucket, "150000-200000"},
		{`count(transactions where amount > 500)`, ResultInt, 3},
		{`count(transactions where amount > 500 && category == "travel")`, ResultInt, 2},
	}

	for _, tc := range tests {
		res, err := enc.Query("alice_profile", tc.query)
		if err != nil {
			t.Fatalf("Query(%q) failed: %v", tc.query, err)
		}
		if res.Type != tc.wantType || res.Value != tc.wantVal {
			t.Errorf("Query(%q) = (%v, %v), want (%v, %v)", tc.query, res.Type, res.Value, tc.wantType, tc.wantVal)
		}
		if res.EntropyBits <= 0 || res.QueryNodeID == "" {
			t.Errorf("Query(%q) missing entropy/ledger metadata: %+v", tc.query, res)
		}
	}

	fwd := l.ForwardTrace(assetID)
	if len(fwd.Nodes) != 1+len(tests) {
		t.Fatalf("expected %d nodes in forward trace, got %d", 1+len(tests), len(fwd.Nodes))
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity: %v", err)
	}
}

func TestASTInjectionAndExfiltrationBlocked(t *testing.T) {
	l := ledger.New()
	enc := New(l, Config{MaxEntropyBitsPerField: 5.0, MinBucketStep: 100.0})
	if _, err := enc.PutRecord("alice", sampleRecord()); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}

	attacks := []string{
		`ssn`,                                  // raw field extraction
		`passport_number`,                      // raw field extraction
		`passport_number[0] == 'P'`,            // string indexing
		`ssn[0:3] == "123"`,                    // string slicing
		`len(ssn) > 0`,                         // arbitrary function call
		`income % 2 == 0`,                      // arithmetic oracle
		`income + 1 > 100000`,                  // arithmetic expression
		`age == income`,                        // field-to-field comparison
		`passport_number > "P0000000"`,         // string ordering binary search
		`bucket(income, 1)`,                    // degenerate bucket width
		`bucket(income, -50)`,                  // negative bucket width
		`bucket(income, 100.5)`,                // fractional bucket step
		`bucket(income, 1e18)`,                 // oversized bucket step
		`count(transactions where amount)`,     // non-predicate where clause
		`count(transactions)`,                  // missing where clause
		`1 == 1`,                               // literal-only predicate
		`age = 10`,                             // assignment syntax
	}

	for _, q := range attacks {
		if res, err := enc.Query("alice", q); err == nil {
			t.Errorf("attack query %q unexpectedly succeeded with %+v", q, res)
		}
	}
	if enc.EntropyUsed("alice", "ssn") != 0 || enc.EntropyUsed("alice", "passport_number") != 0 {
		t.Fatalf("rejected queries must consume 0 entropy")
	}
}

func TestBinarySearchOracleBlockedByEntropyBudget(t *testing.T) {
	l := ledger.New()
	enc := New(l, Config{MaxEntropyBitsPerField: 3.0})
	if _, err := enc.PutRecord("alice", sampleRecord()); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}

	low, high := 0, 500000
	succeeded := 0
	var lastErr error
	for step := 0; step < 16; step++ {
		mid := (low + high) / 2
		res, err := enc.Query("alice", fmt.Sprintf("income > %d", mid))
		if err != nil {
			lastErr = err
			break
		}
		succeeded++
		if res.Value.(bool) {
			low = mid
		} else {
			high = mid
		}
	}

	if !errors.Is(lastErr, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted, got %v", lastErr)
	}
	if succeeded != 3 {
		t.Fatalf("expected exactly 3 bits before cutoff, got %d", succeeded)
	}
	// Remaining uncertainty interval must still be wide (> 50,000), preventing exact reconstruction.
	if high-low < 50000 {
		t.Fatalf("uncertainty interval too narrow: [%d, %d]", low, high)
	}

	// Packing multiple predicates into one compound query must fail atomically before leaking.
	enc2 := New(ledger.New(), Config{MaxEntropyBitsPerField: 3.0})
	_, _ = enc2.PutRecord("bob", sampleRecord())
	_, err := enc2.Query("bob", "income > 100000 && income > 150000 && income > 175000 && income > 180000")
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected compound query exceeding budget to return ErrBudgetExhausted, got %v", err)
	}
	if used := enc2.EntropyUsed("bob", "income"); used != 0 {
		t.Fatalf("expected 0 entropy charged on atomically rejected query, got %.1f", used)
	}
}

func TestBucketEntropyCostEnforcement(t *testing.T) {
	enc := New(ledger.New(), Config{
		MaxEntropyBitsPerField: 3.0,
		MinBucketStep:          10.0,
		FieldDomains: map[string][2]float64{
			"income": {0, 300000},
		},
	})
	if _, err := enc.PutRecord("alice", sampleRecord()); err != nil {
		t.Fatalf("PutRecord: %v", err)
	}

	// bucket(income, 10) on [0, 300000] reveals log2(30000) ≈ 14.87 bits -> blocked by 3.0-bit budget.
	if got := enc.bucketEntropyCost("income", 10); math.Abs(got-math.Log2(30000)) > 1e-9 {
		t.Fatalf("bucketEntropyCost(income, 10) = %.4f, want %.4f", got, math.Log2(30000))
	}
	if _, err := enc.Query("alice", `bucket(income, 10)`); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted for bucket(income, 10), got %v", err)
	}
	if used := enc.EntropyUsed("alice", "income"); used != 0 {
		t.Fatalf("expected 0 entropy charged on blocked bucket query, got %.2f", used)
	}

	// bucket(income, 100000) on [0, 300000] reveals log2(3) ≈ 1.58 bits -> succeeds.
	res, err := enc.Query("alice", `bucket(income, 100000)`)
	if err != nil {
		t.Fatalf("bucket(income, 100000) unexpectedly failed: %v", err)
	}
	wantBits := math.Log2(3)
	if math.Abs(res.EntropyBits-wantBits) > 1e-9 {
		t.Fatalf("bucket(income, 100000) charged %.4f bits, want %.4f", res.EntropyBits, wantBits)
	}
	if res.Value != "100000-200000" {
		t.Fatalf("unexpected bucket value: %v", res.Value)
	}

	// Undeclared numeric field falls back to conservative [0, 1e6] domain.
	if _, err := enc.Query("alice", `bucket(age, 10)`); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted for undeclared field bucket(age, 10), got %v", err)
	}
	if res, err := enc.Query("alice", `bucket(age, 500000)`); err != nil {
		t.Fatalf("coarse bucket on undeclared field failed: %v", err)
	} else if res.EntropyBits != 1.0 {
		t.Fatalf("expected 1.0 bit for 2-bucket split, got %.4f", res.EntropyBits)
	}

	// Out-of-domain values must clamp into [dom[0], dom[1]) so buckets never leak outside the charged domain.
	if _, err := enc.PutRecord("outlier_hi", map[string]any{"income": 500000}); err != nil {
		t.Fatalf("PutRecord outlier_hi: %v", err)
	}
	if res, err := enc.Query("outlier_hi", `bucket(income, 100000)`); err != nil {
		t.Fatalf("bucket on outlier_hi failed: %v", err)
	} else if res.Value != "200000-300000" {
		t.Fatalf("out-of-domain high value leaked %v, want clamped 200000-300000", res.Value)
	}
	if _, err := enc.PutRecord("outlier_lo", map[string]any{"income": -50000}); err != nil {
		t.Fatalf("PutRecord outlier_lo: %v", err)
	}
	if res, err := enc.Query("outlier_lo", `bucket(income, 100000)`); err != nil {
		t.Fatalf("bucket on outlier_lo failed: %v", err)
	} else if res.Value != "0-100000" {
		t.Fatalf("out-of-domain low value leaked %v, want clamped 0-100000", res.Value)
	}
}
