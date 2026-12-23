package enclave

import (
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
)

const agent = "agent"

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
		wantBits float64
	}{
		{`age >= 21`, ResultBool, true, 1},
		{`income > 150000`, ResultBool, true, 1},
		{`country == "US"`, ResultBool, true, 1},
		{`age >= 21 && age < 65`, ResultBool, true, 1},
		{`!(country == "UK")`, ResultBool, true, 1},
		{`vip == true`, ResultBool, true, 1},
		{`bucket(income, 50000)`, ResultBucket, "150000-200000", math.Log2(7)}, // 6 labels + none
		{`count(transactions where amount > 500)`, ResultInt, 3, 2},            // 0..3 (saturating)
		{`count(transactions where amount > 500 && category == "travel")`, ResultInt, 2, 2},
	}

	for _, tc := range tests {
		res, err := enc.Query(agent, "alice_profile", tc.query)
		if err != nil {
			t.Fatalf("Query(%q) failed: %v", tc.query, err)
		}
		if res.Type != tc.wantType || res.Value != tc.wantVal {
			t.Errorf("Query(%q) = (%v, %v), want (%v, %v)", tc.query, res.Type, res.Value, tc.wantType, tc.wantVal)
		}
		if math.Abs(res.EntropyBits-tc.wantBits) > 1e-12 || res.QueryNodeID == "" {
			t.Errorf("Query(%q) bits=%v node=%q, want bits=%v", tc.query, res.EntropyBits, res.QueryNodeID, tc.wantBits)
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
		`ssn`,                              // raw field extraction
		`passport_number`,                  // raw field extraction
		`passport_number[0] == 'P'`,        // string indexing
		`ssn[0:3] == "123"`,                // string slicing
		`len(ssn) > 0`,                     // arbitrary function call
		`income % 2 == 0`,                  // arithmetic oracle
		`income + 1 > 100000`,              // arithmetic expression
		`age == income`,                    // field-to-field comparison
		`passport_number > "P0000000"`,     // string ordering binary search
		`bucket(income, 1)`,                // degenerate bucket width
		`bucket(income, -50)`,              // negative bucket width
		`bucket(income, 100.5)`,            // fractional bucket step
		`bucket(income, 1e18)`,             // oversized bucket step
		`count(transactions where amount)`, // non-predicate where clause
		`count(transactions)`,              // missing where clause
		`1 == 1`,                           // literal-only predicate
		`age = 10`,                         // assignment syntax
		`age >= 21 && ssn == "1"`,          // spans two budget groups (explaining-away channel)
	}

	for _, q := range attacks {
		if res, err := enc.Query(agent, "alice", q); !errors.Is(err, ErrInvalidQuery) {
			t.Errorf("attack query %q: want ErrInvalidQuery, got res=%+v err=%v", q, res, err)
		}
	}
	for _, f := range []string{"ssn", "passport_number", "income", "age", "transactions"} {
		if enc.GlobalEntropyUsed("alice", f) != 0 {
			t.Fatalf("rejected queries must consume 0 entropy (field %s)", f)
		}
	}
	if _, err := enc.Query("", "alice", `age > 1`); !errors.Is(err, ErrNoPrincipal) {
		t.Fatalf("empty principal: want ErrNoPrincipal, got %v", err)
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
		res, err := enc.Query(agent, "alice", fmt.Sprintf("income > %d", mid))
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
	if high-low < 50000 {
		t.Fatalf("uncertainty interval too narrow: [%d, %d]", low, high)
	}

	// A compound predicate still has exactly 2 outcomes, so it costs exactly 1 bit.
	enc2 := New(ledger.New(), Config{MaxEntropyBitsPerField: 3.0})
	_, _ = enc2.PutRecord("bob", sampleRecord())
	res, err := enc2.Query(agent, "bob", "income > 100000 && income > 150000 && income > 175000 && income > 180000")
	if err != nil || res.EntropyBits != 1 {
		t.Fatalf("compound predicate: want 1 bit, got %+v err=%v", res, err)
	}
	if used := enc2.EntropyUsed(agent, "bob", "income"); used != 1 {
		t.Fatalf("expected 1 bit charged, got %.2f", used)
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

	// bucket(income, 10) on [0, 300000) has 30000 labels + none -> log2(30001) bits, blocked.
	if _, err := enc.Query(agent, "alice", `bucket(income, 10)`); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted for bucket(income, 10), got %v", err)
	}
	if used := enc.EntropyUsed(agent, "alice", "income"); used != 0 {
		t.Fatalf("expected 0 entropy charged on blocked bucket query, got %.2f", used)
	}

	// bucket(income, 100000): 3 labels + none = 4 outcomes = 2 bits.
	res, err := enc.Query(agent, "alice", `bucket(income, 100000)`)
	if err != nil {
		t.Fatalf("bucket(income, 100000) unexpectedly failed: %v", err)
	}
	if res.EntropyBits != 2 || res.Value != "100000-200000" {
		t.Fatalf("bucket(income, 100000) = %+v, want 2 bits / 100000-200000", res)
	}

	// Undeclared numeric field falls back to [0, 1e6).
	if _, err := enc.Query(agent, "alice", `bucket(age, 10)`); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted for undeclared field bucket(age, 10), got %v", err)
	}
	if res, err := enc.Query(agent, "alice", `bucket(age, 500000)`); err != nil {
		t.Fatalf("coarse bucket on undeclared field failed: %v", err)
	} else if math.Abs(res.EntropyBits-math.Log2(3)) > 1e-12 {
		t.Fatalf("expected log2(3) bits for 2 labels + none, got %.4f", res.EntropyBits)
	}

	// Out-of-domain values must clamp into [dom[0], dom[1]) so buckets never leak outside the charged set.
	for id, v := range map[string]int{"outlier_hi": 500000, "outlier_lo": -50000} {
		if _, err := enc.PutRecord(id, map[string]any{"income": v}); err != nil {
			t.Fatalf("PutRecord %s: %v", id, err)
		}
	}
	if res, _ := enc.Query(agent, "outlier_hi", `bucket(income, 100000)`); res.Value != "200000-300000" {
		t.Fatalf("out-of-domain high value leaked %v, want clamped 200000-300000", res.Value)
	}
	if res, _ := enc.Query(agent, "outlier_lo", `bucket(income, 100000)`); res.Value != "0-100000" {
		t.Fatalf("out-of-domain low value leaked %v, want clamped 0-100000", res.Value)
	}
}

func TestBucketLabelCountExact(t *testing.T) {
	cases := []struct {
		dom  [2]float64
		step float64
		want int
	}{
		{[2]float64{0, 300000}, 100000, 3},
		{[2]float64{5, 25}, 10, 3}, // ceil(20/10)=2 would undercount: labels 0-10, 10-20, 20-30
		{[2]float64{0, 120}, 10, 12},
		{[2]float64{-15, 15}, 10, 4}, // floor(-15/10)=-2..-1: labels -20--10, -10-0, 0-10, 10-20
	}
	for _, c := range cases {
		if got := bucketLabelCount(c.dom, c.step); got != c.want {
			t.Errorf("bucketLabelCount(%v, %v) = %d, want %d", c.dom, c.step, got, c.want)
		}
		// Brute-force the label set over a fine grid of the domain.
		labels := map[string]bool{}
		for x := c.dom[0]; x < c.dom[1]; x += 0.5 {
			labels[bucketLabel(x, c.step)] = true
		}
		labels[bucketLabel(math.Nextafter(c.dom[1], c.dom[0]), c.step)] = true
		if len(labels) != c.want {
			t.Errorf("brute-force labels for %v step %v = %d, want %d", c.dom, c.step, len(labels), c.want)
		}
	}
}

// Field presence / type must never surface as an error: every outcome is in the charged set.
func TestErrorOracleClosed(t *testing.T) {
	enc := New(ledger.New(), Config{MaxEntropyBitsPerField: 8, FieldDomains: map[string][2]float64{"age": {0, 120}}, MinBucketStep: 10})
	_, _ = enc.PutRecord("has", map[string]any{"age": 40, "transactions": []map[string]any{{"amount": 10.0}, {"note": "x"}}})
	_, _ = enc.PutRecord("missing", map[string]any{})
	_, _ = enc.PutRecord("wrongtype", map[string]any{"age": "forty", "transactions": "not-rows"})

	queries := []struct {
		q    string
		bits float64
	}{
		{`age > 30`, 1},
		{`age == "forty"`, 1},
		{`age != 40`, 1},
		{`bucket(age, 30)`, math.Log2(5)},
		{`count(transactions where amount > 5)`, 2},
	}
	for _, id := range []string{"has", "missing", "wrongtype"} {
		for _, tc := range queries {
			res, err := enc.Query(agent, id, tc.q)
			if err != nil {
				t.Fatalf("record %s query %q: data-dependent error %v", id, tc.q, err)
			}
			if math.Abs(res.EntropyBits-tc.bits) > 1e-12 {
				t.Fatalf("record %s query %q charged %v, want %v", id, tc.q, res.EntropyBits, tc.bits)
			}
		}
		if used := enc.EntropyUsed(agent, id, "age"); math.Abs(used-(3+math.Log2(5))) > 1e-12 {
			t.Fatalf("record %s: age group charged %v", id, used)
		}
	}
	if res, _ := enc.Query("p2", "missing", `bucket(age, 30)`); res.Value != BucketNone {
		t.Fatalf("missing field bucket = %v, want %q", res.Value, BucketNone)
	}
}

func TestPerPrincipalAndGlobalBudgets(t *testing.T) {
	// Global cap == per-principal cap (default): a second (Sybil) principal gets nothing more.
	enc := New(ledger.New(), Config{MaxEntropyBitsPerField: 3})
	_, _ = enc.PutRecord("r", sampleRecord())
	for i := 0; i < 3; i++ {
		if _, err := enc.Query("alice", "r", fmt.Sprintf("income > %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := enc.Query("alice", "r", "income > 9"); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("alice over budget: %v", err)
	}
	if _, err := enc.Query("sybil", "r", "income > 9"); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("sybil must hit the global cap: %v", err)
	}

	// Global cap 2x: each principal has its own 3 bits until the shared 6 are gone.
	enc2 := New(ledger.New(), Config{MaxEntropyBitsPerField: 3, MaxGlobalBitsPerGroup: 6})
	_, _ = enc2.PutRecord("r", sampleRecord())
	got := map[string]int{}
	for _, p := range []string{"a", "b", "c"} {
		for i := 0; i < 5; i++ {
			if _, err := enc2.Query(p, "r", "income > 1"); err == nil {
				got[p]++
			}
		}
	}
	if got["a"] != 3 || got["b"] != 3 || got["c"] != 0 {
		t.Fatalf("per-principal/global split wrong: %v", got)
	}
	if enc2.GlobalEntropyUsed("r", "income") != 6 {
		t.Fatalf("global used = %v", enc2.GlobalEntropyUsed("r", "income"))
	}
}

func TestCorrelatedFieldsShareBudget(t *testing.T) {
	enc := New(ledger.New(), Config{
		MaxEntropyBitsPerField: 3,
		FieldGroups:            map[string]string{"age": "age", "birth_year": "age"},
	})
	_, _ = enc.PutRecord("r", map[string]any{"age": 34, "birth_year": 1990})
	for _, q := range []string{"age > 30", "birth_year < 1995", "age > 32 && birth_year > 1980"} {
		if _, err := enc.Query(agent, "r", q); err != nil {
			t.Fatalf("%q: %v", q, err)
		}
	}
	if _, err := enc.Query(agent, "r", "birth_year > 1991"); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("correlated field must share the exhausted budget, got %v", err)
	}
	if enc.EntropyUsed(agent, "r", "birth_year") != 3 || enc.EntropyUsed(agent, "r", "age") != 3 {
		t.Fatalf("group accounting wrong")
	}
}
