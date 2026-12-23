package enclave

import (
	"fmt"
	"maps"
	"math"
	"os/exec"
	"strings"
	"testing"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
)

// Exhaustive check of the adaptive leakage bound on a small domain.
//
// Claim: if every query's charge c(q) = log2|O(q)| is a function of (query text, Config) only,
// and the enclave answers only while the per-group total stays <= B, then for ANY adaptive
// strategy the number of distinguishable answer transcripts over the secrets of one budget
// group is <= 2^B. Proof sketch: induction on remaining budget b, N(b) <= max_q |O(q)| * N(b - c(q))
// <= 2^c * 2^(b-c) = 2^b; denials and validation errors are deterministic given the transcript
// prefix, so they never branch.
//
// The test below does not trust the proof: it runs the real Enclave and computes, by game-tree
// search over every adaptive strategy over a finite query alphabet,
//
//	V(S, state) = max(1, max_q sum_{o in outcomes of q on S} V(S_o, state after q))
//
// where S is the set of secrets still consistent with the transcript and outcome o includes any
// error string. It also asserts that charges and denials are identical for every secret in S
// (data independence, the lemma the proof rests on).

type secret struct {
	id     string
	fields map[string]any
}

func adaptiveSecrets(zip string) []secret {
	var out []secret
	add := func(id string, f map[string]any) {
		f["zip"] = zip
		out = append(out, secret{id: id + "_" + zip, fields: f})
	}
	for a := 0; a < 16; a++ {
		rows := []map[string]any{{"amount": float64(a)}, {"amount": float64(a) / 2}}
		if a%2 == 1 {
			rows = append(rows, map[string]any{"note": "row without amount"}) // per-row presence probe
		}
		if a%3 == 0 {
			rows = append(rows, map[string]any{"amount": "str"}) // per-row type probe
		}
		add(fmt.Sprintf("a%d", a), map[string]any{"age": a, "birth_year": 2025 - a, "tx": rows})
	}
	add("missing", map[string]any{})                                                    // field-presence probe
	add("mistyped", map[string]any{"age": "x", "birth_year": "y", "tx": "not-a-table"}) // type probe
	return out
}

var adaptiveAlphabet = []string{
	`age < 2`, `age < 4`, `age < 6`, `age < 8`, `age < 10`, `age < 12`, `age < 14`,
	`age == 0`, `age == 5`, `age == 15`, `age == "x"`, `age != 7`,
	`birth_year > 2015`, `birth_year == 2020`,
	`age > 3 && birth_year < 2018`, `!(age < 8) || age == 1`,
	`bucket(age, 4)`, `bucket(age, 8)`, `bucket(birth_year, 8)`,
	`count(tx where amount > 3)`, `count(tx where amount < 6 || amount == 7)`,
	`zip == "a"`,                // other budget group: allowed, but cannot split S (zip fixed)
	`age > 3 && zip == "a"`,     // spans groups: must be rejected
	`count(tx where note == "row without amount")`,
}

func adaptiveConfig(b float64) Config {
	return Config{
		MaxEntropyBitsPerField: b,
		MinBucketStep:          4,
		MaxCollectionRows:      3,
		FieldDomains:           map[string][2]float64{"age": {0, 16}, "birth_year": {2000, 2026}},
		FieldGroups:            map[string]string{"age": "age", "birth_year": "age", "tx": "age"},
	}
}

// queryFn answers q for one record; returns (outcome, charged bits, err).
type queryFn func(e *Enclave, recordID, q string) (string, float64, error)

func realQuery(e *Enclave, recordID, q string) (string, float64, error) {
	res, err := e.Query(agent, recordID, q)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprint(res.Value), res.EntropyBits, nil
}

type searcher struct {
	t     *testing.T
	e     *Enclave
	ask   queryFn
	memo  map[string]int
	nodes int
}

func (s *searcher) value(S []secret) int {
	key := s.stateKey(S)
	if v, ok := s.memo[key]; ok {
		return v
	}
	best := 1
	for _, q := range adaptiveAlphabet {
		saved := maps.Clone(s.e.budgetUsed)
		savedProd := maps.Clone(s.e.outcomeProd)
		classes := map[string][]secret{}
		var errStr string
		bits := -1.0
		for i, sec := range S {
			out, b, err := s.ask(s.e, sec.id, q)
			es := ""
			if err != nil {
				es = err.Error() // full text: must be identical for every secret
				b = 0
			}
			if i == 0 {
				errStr, bits = es, b
			} else if es != errStr || b != bits {
				s.t.Fatalf("data-dependent charge/denial for %q: secret %s got (%q, %v), first got (%q, %v)",
					q, sec.id, es, b, errStr, bits)
			}
			if err == nil {
				classes[out] = append(classes[out], sec)
			}
		}
		s.nodes++
		if errStr == "" {
			sum := 0
			for _, sub := range classes {
				sum += s.value(sub)
			}
			best = max(best, sum)
		}
		s.e.budgetUsed = saved
		s.e.outcomeProd = savedProd
	}
	s.memo[key] = best
	return best
}

func (s *searcher) stateKey(S []secret) string {
	var b strings.Builder
	for _, sec := range S {
		b.WriteString(sec.id)
		b.WriteByte(',')
	}
	if len(S) > 0 {
		for _, g := range []string{"age", "zip"} {
			bk := budgetKey{agent, S[0].id, g}
			pStr := "1"
			if p := s.e.outcomeProd[bk]; p != nil {
				pStr = p.String()
			}
			fmt.Fprintf(&b, "|%s=%016x/%s", g, math.Float64bits(s.e.budgetUsed[bk]), pStr)
		}
	}
	return b.String()
}

func runAdaptive(t *testing.T, b float64, ask queryFn) (int, int) {
	worst, nodes := 0, 0
	for _, zip := range []string{"a", "b"} {
		var l *ledger.Ledger
		if b <= 3.0 {
			l = ledger.New()
		}
		e := New(l, adaptiveConfig(b))
		S := adaptiveSecrets(zip)
		for _, sec := range S {
			if _, err := e.PutRecord(sec.id, sec.fields); err != nil {
				t.Fatal(err)
			}
		}
		s := &searcher{t: t, e: e, ask: ask, memo: map[string]int{}}
		worst = max(worst, s.value(S))
		nodes += s.nodes
	}
	return worst, nodes
}

func TestAdaptiveTranscriptBound(t *testing.T) {
	for _, b := range []float64{1, 1.6, 2.5, 3, math.Nextafter(math.Log2(10), 0), 4} {
		worst, nodes := runAdaptive(t, b, realQuery)
		t.Logf("B=%.6f: max distinguishable transcripts over all adaptive strategies = %d (2^B = %.6f, %d query nodes)",
			b, worst, math.Exp2(b), nodes)
		if float64(worst) > math.Exp2(b) {
			t.Fatalf("B=%.16f: %d transcripts > 2^B (%.16f)", b, worst, math.Exp2(b))
		}
	}
}

// The checker has teeth: re-introducing the old bucket undercount (ceil(span/step) labels,
// no "none" outcome) is caught as a bound violation.
func TestAdaptiveCheckerDetectsUndercharge(t *testing.T) {
	undercharge := func(e *Enclave, recordID, q string) (string, float64, error) {
		plan, err := e.planQuery(q)
		if err != nil {
			return "", 0, err
		}
		outcomes := plan.outcomes
		bits := plan.bits()
		if plan.typ == ResultBucket {
			outcomes = max(2, plan.outcomes-1) // legacy: drops BucketNone
			bits = math.Log2(float64(outcomes))
		}
		if err := e.debitBudgetLocked(agent, recordID, plan.group, outcomes, bits); err != nil {
			return "", 0, err
		}
		return fmt.Sprint(plan.eval(e.records[recordID].fields)), bits, nil
	}
	worst, _ := runAdaptive(t, 2, undercharge)
	if float64(worst) <= 4 {
		t.Fatalf("expected the undercharging variant to exceed 2^B=4 transcripts, got %d", worst)
	}
	t.Logf("undercharging variant at B=2 reaches %d transcripts > 4", worst)
}

// Multi-principal Sybil adaptive game tree: at every node the attacker adaptively chooses
// BOTH which principal p in {"p1", "p2", "p3"} AND which query q to ask. Total distinguishable
// transcripts must remain <= 2^MaxGlobalBitsPerGroup regardless of per-principal caps.
func TestAdaptiveMultiPrincipalSybilBound(t *testing.T) {
	principals := []string{"p1", "p2", "p3"}
	sybilAlphabet := []string{
		`age < 4`, `age < 8`, `age < 12`, `age == 5`, `age == "x"`,
		`birth_year > 2015`, `bucket(age, 8)`, `count(tx where amount > 3)`,
	}
	for _, globalCap := range []float64{2.0, 3.0} {
		cfg := adaptiveConfig(3.0) // each principal gets 3.0 bits individually...
		cfg.MaxGlobalBitsPerGroup = globalCap
		e := New(ledger.New(), cfg)
		S := adaptiveSecrets("a")
		for _, sec := range S {
			if _, err := e.PutRecord(sec.id, sec.fields); err != nil {
				t.Fatal(err)
			}
		}

		memo := map[string]int{}
		var search func(sub []secret) int
		search = func(sub []secret) int {
			var kb strings.Builder
			for _, sec := range sub {
				kb.WriteString(sec.id)
				kb.WriteByte(',')
			}
			if len(sub) > 0 {
				for _, p := range principals {
					bk := budgetKey{p, sub[0].id, "age"}
					fmt.Fprintf(&kb, "|%s=%016x", p, math.Float64bits(e.budgetUsed[bk]))
				}
				gk := budgetKey{"", sub[0].id, "age"}
				gStr := "1"
				if gp := e.outcomeProd[gk]; gp != nil {
					gStr = gp.String()
				}
				fmt.Fprintf(&kb, "|G=%016x/%s", math.Float64bits(e.budgetUsed[gk]), gStr)
			}
			key := kb.String()
			if v, ok := memo[key]; ok {
				return v
			}
			best := 1
			for _, p := range principals {
				for _, q := range sybilAlphabet {
					saved := maps.Clone(e.budgetUsed)
					savedProd := maps.Clone(e.outcomeProd)
					classes := map[string][]secret{}
					var errStr string
					bits := -1.0
					for i, sec := range sub {
						res, err := e.Query(p, sec.id, q)
						es, b, out := "", 0.0, ""
						if err != nil {
							es = err.Error()
						} else {
							b = res.EntropyBits
							out = fmt.Sprint(res.Value)
						}
						if i == 0 {
							errStr, bits = es, b
						} else if es != errStr || b != bits {
							t.Fatalf("Sybil data-dependent charge/denial for (%s, %q): %s got (%q,%v) vs (%q,%v)",
								p, q, sec.id, es, b, errStr, bits)
						}
						if err == nil {
							classes[out] = append(classes[out], sec)
						}
					}
					if errStr == "" {
						sum := 0
						for _, child := range classes {
							sum += search(child)
						}
						best = max(best, sum)
					}
					e.budgetUsed = saved
					e.outcomeProd = savedProd
				}
			}
			memo[key] = best
			return best
		}

		worst := search(S)
		t.Logf("Sybil 3-principal adaptive tree (globalCap=%.1f): max transcripts = %d (2^B_global = %.1f)",
			globalCap, worst, math.Exp2(globalCap))
		if float64(worst) > math.Exp2(globalCap) {
			t.Fatalf("Sybil adaptive bound exceeded: %d > 2^%.1f", worst, globalCap)
		}
	}
}

func TestConfigNaNAndInfHardening(t *testing.T) {
	enc := New(ledger.New(), Config{
		MaxEntropyBitsPerField: math.NaN(),
		MaxGlobalBitsPerGroup:  math.Inf(1),
		MinBucketStep:          math.NaN(),
	})
	_, _ = enc.PutRecord("r", sampleRecord())
	// Must fall back to 3.0-bit default rather than allowing infinite NaN/Inf queries.
	for i := 0; i < 3; i++ {
		if _, err := enc.Query(agent, "r", fmt.Sprintf("income > %d", i*1000)); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	if _, err := enc.Query(agent, "r", "income > 9999"); err == nil {
		t.Fatalf("NaN/Inf config bypassed 3.0-bit default budget cap")
	}
}

func TestZ3FormalAdaptiveBoundProof(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	checkZ3 := exec.Command("python3", "-c", "import z3")
	if err := checkZ3.Run(); err != nil {
		t.Skip("python3 z3-solver not installed")
	}
	cmd := exec.Command("python3", "-B", "../verification/prove_adaptive_bound.py")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Z3 formal adaptive bound proof failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), `"UNSAT_PROVEN"`) {
		t.Fatalf("unexpected Z3 proof output: %s", string(out))
	}
	t.Logf("Z3 proof verified: %s", strings.TrimSpace(string(out)))
}


