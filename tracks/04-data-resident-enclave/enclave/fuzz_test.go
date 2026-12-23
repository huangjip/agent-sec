package enclave

import (
	"encoding/binary"
	"errors"
	"math"
	"testing"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
)

func buildFuzzRecord(seed []byte) map[string]any {
	rec := make(map[string]any)
	if len(seed) == 0 {
		return rec
	}
	fieldNames := []string{"age", "birth_year", "income", "country", "vip", "ssn", "tx"}
	pos := 0
	for _, name := range fieldNames {
		if pos >= len(seed) {
			break
		}
		tag := seed[pos] % 11
		pos++
		switch tag {
		case 0:
			// omit field (missing-field probe)
		case 1:
			var v int64
			if pos+8 <= len(seed) {
				v = int64(binary.LittleEndian.Uint64(seed[pos : pos+8]))
				pos += 8
			} else if pos < len(seed) {
				v = int64(int8(seed[pos]))
				pos++
			}
			rec[name] = v
		case 2:
			if pos < len(seed) {
				rec[name] = int(int8(seed[pos]))
				pos++
			}
		case 3:
			var f float64
			if pos+8 <= len(seed) {
				f = math.Float64frombits(binary.LittleEndian.Uint64(seed[pos : pos+8]))
				pos += 8
			}
			rec[name] = f
		case 4:
			rec[name] = math.NaN()
		case 5:
			rec[name] = math.Inf(1)
		case 6:
			rec[name] = math.Inf(-1)
		case 7:
			n := 0
			if pos < len(seed) {
				n = int(seed[pos] % 8)
				pos++
			}
			end := min(len(seed), pos+n)
			rec[name] = string(seed[pos:end])
			pos = end
		case 8:
			rec[name] = (pos%2 == 0)
		case 9:
			// Collection of rows with heterogeneous/missing fields
			rowCount := 0
			if pos < len(seed) {
				rowCount = int(seed[pos] % 6)
				pos++
			}
			rows := make([]map[string]any, 0, rowCount)
			for r := 0; r < rowCount; r++ {
				row := map[string]any{}
				if pos < len(seed) {
					switch seed[pos] % 4 {
					case 0:
						row["amount"] = float64(int8(seed[pos])) * 10
					case 1:
						row["amount"] = "mistyped"
					case 2:
						row["amount"] = math.NaN()
					case 3:
						row["note"] = "no_amount"
					}
					pos++
				}
				rows = append(rows, row)
			}
			rec[name] = rows
		case 10:
			// Mistyped non-row slice/struct value
			rec[name] = []int{1, 2, 3}
		}
	}
	return rec
}

func FuzzValidateAndEval(f *testing.F) {
	seeds := []struct {
		q string
		b []byte
	}{
		{`age >= 21`, []byte{1, 34, 0, 0, 0, 0, 0, 0, 0}},
		{`age >= 21 && birth_year < 2005`, []byte{0, 2, 90}},
		{`!(country == "US") || country == "CA"`, []byte{7, 2, 'U', 'S'}},
		{`bucket(income, 50000)`, []byte{4, 4, 4}},
		{`bucket(age, 10)`, []byte{5, 6, 3, 0, 0, 0, 0, 0, 0, 240, 127}},
		{`count(tx where amount > 20)`, []byte{0, 0, 0, 0, 0, 0, 9, 4, 4, 1, 2, 3}},
		{`count(tx where note == "a where b")`, []byte{0}},
		{`ssn`, []byte{7, 3, '1', '2', '3'}},
		{`age > 21 && income > 100`, []byte{2, 30, 2, 50}},
		{`bucket(income, 1)`, []byte{2, 10}},
		{`bucket(income, -10)`, []byte{2, 10}},
		{`count(true where amount > 1)`, []byte{0}},
		{`age == -9223372036854775808`, []byte{2, 1}},
	}
	for _, s := range seeds {
		f.Add(s.q, s.b)
	}

	cfg := Config{
		MaxEntropyBitsPerField: 20.0,
		MaxGlobalBitsPerGroup:  20.0,
		MinBucketStep:          10.0,
		MaxCollectionRows:      3,
		FieldDomains: map[string][2]float64{
			"income": {0, 400000},
			"age":    {-15, 120},
		},
		FieldGroups: map[string]string{
			"age":        "age",
			"birth_year": "age",
		},
	}

	f.Fuzz(func(t *testing.T, query string, recSeed []byte) {
		eA := New(ledger.New(), cfg)
		eB := New(ledger.New(), cfg)

		recA := buildFuzzRecord(recSeed)
		recB := map[string]any{} // contrasting empty record (all fields missing)

		if _, err := eA.PutRecord("r", recA); err != nil {
			t.Fatalf("PutRecord A: %v", err)
		}
		if _, err := eB.PutRecord("r", recB); err != nil {
			t.Fatalf("PutRecord B: %v", err)
		}

		resA, errA := eA.Query("p1", "r", query)
		resB, errB := eB.Query("p1", "r", query)

		// 1. Strict data-independence of errors and charges between arbitrary recA and empty recB.
		if (errA == nil) != (errB == nil) {
			t.Fatalf("data-dependent error presence on %q: errA=%v vs errB=%v", query, errA, errB)
		}
		if errA != nil {
			if errA.Error() != errB.Error() {
				t.Fatalf("data-dependent error message on %q: %q vs %q", query, errA.Error(), errB.Error())
			}
			// Validator-rejected queries must never touch records (even missing record ID returns ErrInvalidQuery).
			if errors.Is(errA, ErrInvalidQuery) {
				if _, errMissing := eA.Query("p1", "nonexistent_record", query); !errors.Is(errMissing, ErrInvalidQuery) {
					t.Fatalf("validator-rejected query touched records table: got %v", errMissing)
				}
			}
			return
		}

		if resA.EntropyBits != resB.EntropyBits || resA.Type != resB.Type {
			t.Fatalf("data-dependent metadata on %q: (%v, %v) vs (%v, %v)",
				query, resA.Type, resA.EntropyBits, resB.Type, resB.EntropyBits)
		}
		if !(resA.EntropyBits >= 1.0) || math.IsNaN(resA.EntropyBits) || math.IsInf(resA.EntropyBits, 0) {
			t.Fatalf("invalid entropy charge %v on %q", resA.EntropyBits, query)
		}

		// 2. Outcome-set totality checks.
		for _, res := range []QueryResult{resA, resB} {
			switch res.Type {
			case ResultBool:
				if _, ok := res.Value.(bool); !ok || res.EntropyBits != 1.0 {
					t.Fatalf("invalid bool result %+v", res)
				}
			case ResultInt:
				n, ok := res.Value.(int)
				if !ok || n < 0 || n > cfg.MaxCollectionRows {
					t.Fatalf("out-of-range count result %+v", res)
				}
			case ResultBucket:
				s, ok := res.Value.(string)
				if !ok || s == "" {
					t.Fatalf("invalid bucket result %+v", res)
				}
			default:
				t.Fatalf("unexpected result type %q", res.Type)
			}
		}
	})
}
