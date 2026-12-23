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
		if got, ok := bucketLabelCount(c.dom, c.step); !ok || got != int64(c.want) {
			t.Errorf("bucketLabelCount(%v, %v) = (%d, %v), want (%d, true)", c.dom, c.step, got, ok, c.want)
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

func TestIEEE754Log2AndSumRoundingCounterexamplesClosed(t *testing.T) {
	// Counterexample (a): MaxCollectionRows = 4 (outcomes = 5), B = 2 * math.Log2(5).
	// Because math.Log2(5) rounds DOWN in IEEE-754 float64, 2^B = 24.999999999999993 < 25.
	// Admitting two 5-outcome count() queries would produce 25 > 2^B transcripts.
	t.Run("counterexample_a_two_log2_5_counts", func(t *testing.T) {
		bA := 2 * math.Log2(5)
		if !(math.Exp2(bA) < 25) {
			t.Fatalf("expected IEEE-754 2^(2*Log2(5)) < 25, got %.17g", math.Exp2(bA))
		}
		enc := New(ledger.New(), Config{
			MaxEntropyBitsPerField: bA,
			MaxCollectionRows:      4,
		})
		_, _ = enc.PutRecord("r", sampleRecord())

		r1, err := enc.Query(agent, "r", `count(transactions where amount > 100)`)
		if err != nil {
			t.Fatalf("first 5-outcome count query failed: %v", err)
		}
		if !(r1.EntropyBits > math.Log2(5)) {
			t.Fatalf("expected non-power-of-two Log2(5) to round upward by 1 ULP, got %.17g <= %.17g",
				r1.EntropyBits, math.Log2(5))
		}
		if _, err := enc.Query(agent, "r", `count(transactions where amount > 500)`); !errors.Is(err, ErrBudgetExhausted) {
			t.Fatalf("second 5-outcome count query under 2^B < 25 must fail with ErrBudgetExhausted, got %v", err)
		}

		// Also verify across all 25 possible (c1, c2) secret records in {0..4}x{0..4} that
		// observable transcripts under B = 2*math.Log2(5) never exceed 2^B.
		transcripts := make(map[string]bool)
		for c1 := 0; c1 <= 4; c1++ {
			for c2 := 0; c2 <= c1; c2++ {
				var rows []map[string]any
				for i := 0; i < c2; i++ {
					rows = append(rows, map[string]any{"amount": 1000.0})
				}
				for i := c2; i < c1; i++ {
					rows = append(rows, map[string]any{"amount": 200.0})
				}
				e := New(nil, Config{MaxEntropyBitsPerField: bA, MaxCollectionRows: 4})
				_, _ = e.PutRecord("s", map[string]any{"transactions": rows})
				a1, e1 := e.Query(agent, "s", `count(transactions where amount > 100)`)
				a2, e2 := e.Query(agent, "s", `count(transactions where amount > 500)`)
				// Follow-up 4-outcome boolean predicates (5 * 2 * 2 = 20 <= 24.999999999999993) ARE allowed,
				// while 25 transcripts are impossible.
				a3, e3 := e.Query(agent, "s", `transactions == "x"`)
				a4, e4 := e.Query(agent, "s", `transactions == "y"`)
				transcripts[fmt.Sprintf("%v/%v|%v/%v|%v/%v|%v/%v", a1.Value, e1 != nil, a2.Value, e2 != nil, a3.Value, e3 != nil, a4.Value, e4 != nil)] = true
			}
		}
		if float64(len(transcripts)) > math.Exp2(bA) {
			t.Fatalf("observed %d transcripts > 2^B (%.17g)", len(transcripts), math.Exp2(bA))
		}
	})

	// Counterexample (b): B = math.Nextafter(math.Log2(20), 0) => 2^B = 19.999999999999993 < 20.
	// 1.0 + 1.0 + log2(5) (2 * 2 * 5 = 20 outcomes) MUST be rejected!
	t.Run("counterexample_b_nextafter_log2_20", func(t *testing.T) {
		bB := math.Nextafter(math.Log2(20), 0)
		if !(math.Exp2(bB) < 20) {
			t.Fatalf("expected 2^B < 20, got %.17g", math.Exp2(bB))
		}
		enc := New(ledger.New(), Config{
			MaxEntropyBitsPerField: bB,
			MinBucketStep:          100000,
			FieldDomains:           map[string][2]float64{"income": {0, 400000}}, // 4 buckets + none = 5 outcomes
		})
		_, _ = enc.PutRecord("r", sampleRecord())

		if _, err := enc.Query(agent, "r", `income > 100000`); err != nil {
			t.Fatalf("1st 1-bit query failed: %v", err)
		}
		if _, err := enc.Query(agent, "r", `income > 200000`); err != nil {
			t.Fatalf("2nd 1-bit query failed: %v", err)
		}
		if _, err := enc.Query(agent, "r", `bucket(income, 100000)`); !errors.Is(err, ErrBudgetExhausted) {
			t.Fatalf("1 + 1 + log2(5) = log2(20) under B = Nextafter(Log2(20), 0) must fail with ErrBudgetExhausted, got %v", err)
		}

		// Exhaustive adaptive game-tree DP over all 18 secrets with 2-, 4-, and 5-outcome queries at B = Nextafter(Log2(20), 0), zero slack!
		eDP := New(nil, adaptiveConfig(bB))
		secrets := adaptiveSecrets("a")
		for _, sec := range secrets {
			if _, err := eDP.PutRecord(sec.id, sec.fields); err != nil {
				t.Fatal(err)
			}
		}
		savedAlpha := adaptiveAlphabet
		adaptiveAlphabet = []string{
			`age < 4`, `age < 8`, `age < 12`, `age == 5`, `age == "x"`,
			`birth_year > 2015`, `bucket(age, 4)`, `count(tx where amount > 3)`,
		}
		defer func() { adaptiveAlphabet = savedAlpha }()
		dp := &searcher{t: t, e: eDP, ask: realQuery, memo: map[string]int{}}
		worst := dp.value(secrets)
		if float64(worst) > math.Exp2(bB) {
			t.Fatalf("adaptive DP at B=Nextafter(Log2(20),0): %d transcripts > 2^B (%.17g)", worst, math.Exp2(bB))
		}
	})
}

func TestMaxCollectionRowsMaxIntOverflowClosed(t *testing.T) {
	// Under 3.0-bit default budget, MaxCollectionRows: math.MaxInt clamps to 1<<20 (>20 bits)
	// and fails closed with ErrBudgetExhausted instead of overflowing limit+1 to negative -> NaN -> unlimited queries.
	enc := New(ledger.New(), Config{
		MaxEntropyBitsPerField: 3.0,
		MaxCollectionRows:      math.MaxInt,
	})
	_, _ = enc.PutRecord("r", sampleRecord())
	if res, err := enc.Query(agent, "r", `count(transactions where amount > 0)`); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("MaxCollectionRows=math.MaxInt under 3.0-bit cap: want ErrBudgetExhausted, got res=%+v err=%v", res, err)
	}
	if used := enc.EntropyUsed(agent, "r", "transactions"); used != 0 || math.IsNaN(used) {
		t.Fatalf("blocked overflow probe corrupted EntropyUsed: %v", used)
	}

	// Under a 21.0-bit budget, clamping to 1<<20 charges finite >20 bits once and blocks the 2nd query.
	encWide := New(ledger.New(), Config{
		MaxEntropyBitsPerField: 21.0,
		MaxCollectionRows:      math.MaxInt,
	})
	_, _ = encWide.PutRecord("r", sampleRecord())
	res, err := encWide.Query(agent, "r", `count(transactions where amount > 500)`)
	if err != nil {
		t.Fatalf("clamped count under 21-bit budget failed: %v", err)
	}
	if math.IsNaN(res.EntropyBits) || math.IsInf(res.EntropyBits, 0) || !(res.EntropyBits > 20.0) || res.Value != 3 {
		t.Fatalf("unexpected clamped count result: %+v", res)
	}
	if _, err := encWide.Query(agent, "r", `count(transactions where amount > 100)`); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("2nd clamped >20-bit count under 21-bit cap must fail with ErrBudgetExhausted, got %v", err)
	}
}

func TestFieldGroupsCyclesAndTransitiveChainsCollapsed(t *testing.T) {
	cases := []struct {
		name   string
		groups map[string]string
		fields []string
	}{
		{
			name:   "2_cycle",
			groups: map[string]string{"age": "birth_year", "birth_year": "age"},
			fields: []string{"age", "birth_year"},
		},
		{
			name:   "3_cycle",
			groups: map[string]string{"age": "dob", "dob": "birth_year", "birth_year": "age"},
			fields: []string{"age", "dob", "birth_year"},
		},
		{
			name:   "3_hop_chain",
			groups: map[string]string{"f1": "f2", "f2": "f3", "f3": "age"},
			fields: []string{"f1", "f2", "f3", "age"},
		},
		{
			name:   "chain_into_cycle",
			groups: map[string]string{"dob": "birth_year", "birth_year": "age", "age": "birth_year"},
			fields: []string{"dob", "birth_year", "age"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc := New(ledger.New(), Config{
				MaxEntropyBitsPerField: 3.0,
				FieldGroups:            tc.groups,
			})
			rec := map[string]any{"age": 34, "birth_year": 1992, "dob": 19920512, "f1": 1, "f2": 2, "f3": 3, "income": 100000}
			_, _ = enc.PutRecord("r", rec)

			// Cross-group predicate with unrelated `income` is still rejected at 0 bits.
			if _, err := enc.Query(agent, "r", fmt.Sprintf("%s > 0 && income > 0", tc.fields[0])); !errors.Is(err, ErrInvalidQuery) {
				t.Fatalf("cross-group query must be rejected: %v", err)
			}

			// Compound predicate across endpoints of the cycle/chain is recognized as ONE shared group (1 bit).
			compound := fmt.Sprintf("%s > 0 && %s > 0", tc.fields[0], tc.fields[len(tc.fields)-1])
			if res, err := enc.Query(agent, "r", compound); err != nil || res.EntropyBits != 1.0 {
				t.Fatalf("same-component compound %q failed: res=%+v err=%v", compound, res, err)
			}

			// Spend remaining 2 bits across rotating members of the component; 4th bit on ANY member must fail!
			if _, err := enc.Query(agent, "r", fmt.Sprintf("%s > 1", tc.fields[1%len(tc.fields)])); err != nil {
				t.Fatalf("2nd bit failed: %v", err)
			}
			if _, err := enc.Query(agent, "r", fmt.Sprintf("%s > 2", tc.fields[2%len(tc.fields)])); err != nil {
				t.Fatalf("3rd bit failed: %v", err)
			}
			for _, f := range tc.fields {
				if _, err := enc.Query(agent, "r", fmt.Sprintf("%s > 3", f)); !errors.Is(err, ErrBudgetExhausted) {
					t.Fatalf("field %q escaped shared component budget (want ErrBudgetExhausted, got %v)", f, err)
				}
				if used := enc.EntropyUsed(agent, "r", f); used != 3.0 {
					t.Fatalf("EntropyUsed(%q) = %v, want 3.0", f, used)
				}
			}
		})
	}
}

