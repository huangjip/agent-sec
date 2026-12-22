package enclave

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"math"
	"strconv"
	"strings"
	"sync"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
)

// ResultType classifies the minimal typed output allowed out of the enclave.
type ResultType string

const (
	ResultBool   ResultType = "bool"
	ResultBucket ResultType = "bucket"
	ResultInt    ResultType = "int"
)

var (
	ErrRecordNotFound  = errors.New("enclave: record not found")
	ErrFieldNotFound   = errors.New("enclave: field not found")
	ErrInvalidQuery    = errors.New("enclave: query rejected by AST validator")
	ErrTypeMismatch    = errors.New("enclave: type mismatch in predicate")
	ErrBudgetExhausted = errors.New("enclave: per-field entropy budget exhausted")
)

var defaultFieldDomain = [2]float64{0, 1e6}

// Config controls enclave privacy and query-budget enforcement.
type Config struct {
	// MaxEntropyBitsPerField caps cumulative entropy bits queried per (record, field)
	// to defeat binary-search oracle attacks. Default: 3.0 bits.
	MaxEntropyBitsPerField float64
	// MinBucketStep prevents degenerate bucket(field, 1) exact-value extraction. Default: 10.0.
	MinBucketStep float64
	// FieldDomains maps numeric field names to [min, max] bounds used to compute
	// exact bucket() entropy cost: max(1, log2(ceil((max-min)/step))).
	// Undeclared fields default to [0, 1e6].
	FieldDomains map[string][2]float64
}

func (c Config) withDefaults() Config {
	if c.MaxEntropyBitsPerField <= 0 {
		c.MaxEntropyBitsPerField = 3.0
	}
	if c.MinBucketStep <= 0 {
		c.MinBucketStep = 10.0
	}
	if c.FieldDomains != nil {
		c.FieldDomains = maps.Clone(c.FieldDomains)
	}
	return c
}

// QueryResult is the minimal typed answer returned to an agent, never raw personal data.
type QueryResult struct {
	Value       any        `json:"value"`
	Type        ResultType `json:"type"`
	EntropyBits float64    `json:"entropy_bits"`
	QueryNodeID string     `json:"query_node_id"`
}

type storedRecord struct {
	id          string
	assetNodeID string
	fields      map[string]any
}

// Enclave stores personal records locally and executes only AST-validated,
// side-effect-free pushdown predicates and aggregations under an entropy budget.
type Enclave struct {
	mu      sync.Mutex
	cfg     Config
	ledger  *ledger.Ledger
	records map[string]*storedRecord
	// budgetUsed maps "recordID\x00fieldName" -> cumulative entropy bits consumed.
	budgetUsed map[string]float64
}

// New creates a Data-Resident Compute Enclave backed by the given provenance ledger.
func New(l *ledger.Ledger, cfg Config) *Enclave {
	return &Enclave{
		cfg:        cfg.withDefaults(),
		ledger:     l,
		records:    make(map[string]*storedRecord),
		budgetUsed: make(map[string]float64),
	}
}

// PutRecord ingests a personal record into the enclave and registers a DataAsset node.
// Returns only the provenance DataAsset node ID; raw fields are never returned.
func (e *Enclave) PutRecord(recordID string, fields map[string]any) (string, error) {
	if recordID == "" {
		return "", errors.New("enclave: recordID must be non-empty")
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	copied := make(map[string]any, len(fields))
	for k, v := range fields {
		if rows, ok := v.([]map[string]any); ok {
			rowsCopy := make([]map[string]any, len(rows))
			for i, r := range rows {
				rowsCopy[i] = maps.Clone(r)
			}
			copied[k] = rowsCopy
		} else {
			copied[k] = v
		}
	}

	assetNode, err := e.ledger.AddNode(ledger.NodeDataAsset, recordID, nil, map[string]string{
		"record_id":   recordID,
		"field_count": strconv.Itoa(len(copied)),
	})
	if err != nil {
		return "", err
	}

	e.records[recordID] = &storedRecord{
		id:          recordID,
		assetNodeID: assetNode.ID,
		fields:      copied,
	}
	return assetNode.ID, nil
}

// AssetNodeID returns the ledger DataAsset node ID for a stored record.
func (e *Enclave) AssetNodeID(recordID string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok := e.records[recordID]
	if !ok {
		return "", false
	}
	return rec.assetNodeID, true
}

// EntropyUsed returns the cumulative entropy bits consumed for (recordID, field).
func (e *Enclave) EntropyUsed(recordID, field string) float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.budgetUsed[budgetKey(recordID, field)]
}

func budgetKey(recordID, field string) string {
	return recordID + "\x00" + field
}

// Query parses, AST-validates, budget-checks, and executes a pushdown query on recordID.
// Supported forms:
//   - Boolean predicate: `age >= 21`, `income > 150000 && country == "US"`, `!(country == "XX")`
//   - Bucketing:         `bucket(income, 50000)`
//   - Filtered count:    `count(transactions where amount > 500)`
func (e *Enclave) Query(recordID, queryStr string) (QueryResult, error) {
	q := strings.TrimSpace(queryStr)
	if q == "" {
		return QueryResult{}, fmt.Errorf("%w: empty query", ErrInvalidQuery)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	rec, ok := e.records[recordID]
	if !ok {
		return QueryResult{}, fmt.Errorf("%w: %s", ErrRecordNotFound, recordID)
	}

	// 1. Check for filtered count aggregation: count(<collection> where <predicate>)
	if col, predStr, isCount, err := parseCountSyntax(q); err != nil {
		return QueryResult{}, err
	} else if isCount {
		return e.execCountLocked(rec, q, col, predStr)
	}

	// 2. Parse with Go's standard AST parser (expression only, no statements/assignments).
	expr, err := parser.ParseExpr(q)
	if err != nil {
		return QueryResult{}, fmt.Errorf("%w: %v", ErrInvalidQuery, err)
	}

	// 3. Check for top-level bucket(field, step)
	if call, ok := expr.(*ast.CallExpr); ok {
		return e.execBucketLocked(rec, q, call)
	}

	// 4. Otherwise must be a strict boolean predicate (rejects bare identifiers / raw extraction).
	costs := make(map[string]float64)
	if err := validateBoolExpr(expr, costs); err != nil {
		return QueryResult{}, err
	}
	if len(costs) == 0 {
		return QueryResult{}, fmt.Errorf("%w: predicate must reference at least one field", ErrInvalidQuery)
	}

	// Pre-check type validity and entropy budget atomically before returning any answer.
	if err := e.checkBudgetLocked(recordID, costs); err != nil {
		return QueryResult{}, err
	}
	val, err := evalBoolExpr(expr, rec.fields)
	if err != nil {
		return QueryResult{}, err
	}

	totalBits := e.chargeBudgetLocked(recordID, costs)
	qNodeID, err := e.recordQueryLocked(rec, q, ResultBool, totalBits)
	if err != nil {
		return QueryResult{}, err
	}
	return QueryResult{
		Value:       val,
		Type:        ResultBool,
		EntropyBits: totalBits,
		QueryNodeID: qNodeID,
	}, nil
}

func parseCountSyntax(q string) (collection, pred string, ok bool, err error) {
	if !strings.HasPrefix(q, "count(") {
		return "", "", false, nil
	}
	if !strings.HasSuffix(q, ")") {
		return "", "", false, fmt.Errorf("%w: unclosed count(...)", ErrInvalidQuery)
	}
	inner := strings.TrimSpace(q[len("count(") : len(q)-1])
	parts := strings.SplitN(inner, " where ", 2)
	if len(parts) != 2 {
		return "", "", false, fmt.Errorf("%w: count requires syntax count(<collection> where <predicate>)", ErrInvalidQuery)
	}
	col := strings.TrimSpace(parts[0])
	predStr := strings.TrimSpace(parts[1])
	if !token.IsIdentifier(col) || token.Lookup(col).IsKeyword() {
		return "", "", false, fmt.Errorf("%w: invalid collection name %q", ErrInvalidQuery, col)
	}
	if predStr == "" {
		return "", "", false, fmt.Errorf("%w: empty where predicate", ErrInvalidQuery)
	}
	return col, predStr, true, nil
}

func (e *Enclave) execCountLocked(rec *storedRecord, rawQuery, collection, predStr string) (QueryResult, error) {
	expr, err := parser.ParseExpr(predStr)
	if err != nil {
		return QueryResult{}, fmt.Errorf("%w: invalid where predicate: %v", ErrInvalidQuery, err)
	}

	subCosts := make(map[string]float64)
	if err := validateBoolExpr(expr, subCosts); err != nil {
		return QueryResult{}, err
	}
	if len(subCosts) == 0 {
		return QueryResult{}, fmt.Errorf("%w: where predicate must reference at least one field", ErrInvalidQuery)
	}

	costs := map[string]float64{collection: 2.0}
	for f, c := range subCosts {
		costs[collection+"."+f] += c
	}
	if err := e.checkBudgetLocked(rec.id, costs); err != nil {
		return QueryResult{}, err
	}

	rawCol, exists := rec.fields[collection]
	if !exists {
		return QueryResult{}, fmt.Errorf("%w: %s", ErrFieldNotFound, collection)
	}
	rows, ok := rawCol.([]map[string]any)
	if !ok {
		return QueryResult{}, fmt.Errorf("%w: field %s is not a record collection", ErrTypeMismatch, collection)
	}

	count := 0
	for _, row := range rows {
		matched, err := evalBoolExpr(expr, row)
		if err != nil {
			return QueryResult{}, err
		}
		if matched {
			count++
		}
	}

	totalBits := e.chargeBudgetLocked(rec.id, costs)
	qNodeID, err := e.recordQueryLocked(rec, rawQuery, ResultInt, totalBits)
	if err != nil {
		return QueryResult{}, err
	}
	return QueryResult{
		Value:       count,
		Type:        ResultInt,
		EntropyBits: totalBits,
		QueryNodeID: qNodeID,
	}, nil
}

func (e *Enclave) execBucketLocked(rec *storedRecord, rawQuery string, call *ast.CallExpr) (QueryResult, error) {
	fnIdent, ok := call.Fun.(*ast.Ident)
	if !ok || fnIdent.Name != "bucket" {
		return QueryResult{}, fmt.Errorf("%w: unsupported function call", ErrInvalidQuery)
	}
	if len(call.Args) != 2 {
		return QueryResult{}, fmt.Errorf("%w: bucket requires (field, step)", ErrInvalidQuery)
	}
	fieldIdent, ok := call.Args[0].(*ast.Ident)
	if !ok || isBoolLit(fieldIdent.Name) {
		return QueryResult{}, fmt.Errorf("%w: bucket first arg must be a field name", ErrInvalidQuery)
	}
	stepVal, err := parseLiteral(call.Args[1])
	if err != nil {
		return QueryResult{}, fmt.Errorf("%w: bucket step must be a numeric literal", ErrInvalidQuery)
	}
	const maxBucketBound = 1e15
	step, ok := toFloat64(stepVal)
	if !ok || math.IsNaN(step) || math.IsInf(step, 0) || math.Trunc(step) != step || step < e.cfg.MinBucketStep || step > maxBucketBound {
		return QueryResult{}, fmt.Errorf("%w: bucket step must be an integer in [%.0f, %.0f]", ErrInvalidQuery, e.cfg.MinBucketStep, maxBucketBound)
	}

	cost := e.bucketEntropyCost(fieldIdent.Name, step)
	costs := map[string]float64{fieldIdent.Name: cost}
	if err := e.checkBudgetLocked(rec.id, costs); err != nil {
		return QueryResult{}, err
	}

	rawVal, exists := rec.fields[fieldIdent.Name]
	if !exists {
		return QueryResult{}, fmt.Errorf("%w: %s", ErrFieldNotFound, fieldIdent.Name)
	}
	num, ok := toFloat64(rawVal)
	if !ok {
		return QueryResult{}, fmt.Errorf("%w: bucket requires numeric field %s", ErrTypeMismatch, fieldIdent.Name)
	}
	if math.IsNaN(num) || math.IsInf(num, 0) || math.Abs(num) > maxBucketBound {
		return QueryResult{}, fmt.Errorf("%w: field %s value out of bucketable range", ErrInvalidQuery, fieldIdent.Name)
	}

	dom := e.fieldDomain(fieldIdent.Name)
	if num < dom[0] {
		num = dom[0]
	} else if num >= dom[1] {
		num = math.Nextafter(dom[1], dom[0])
	}

	stepInt := int64(step)
	low := int64(math.Floor(num/step)) * stepInt
	high := low + stepInt
	bucketStr := fmt.Sprintf("%d-%d", low, high)

	totalBits := e.chargeBudgetLocked(rec.id, costs)
	qNodeID, err := e.recordQueryLocked(rec, rawQuery, ResultBucket, totalBits)
	if err != nil {
		return QueryResult{}, err
	}
	return QueryResult{
		Value:       bucketStr,
		Type:        ResultBucket,
		EntropyBits: totalBits,
		QueryNodeID: qNodeID,
	}, nil
}

func (e *Enclave) fieldDomain(field string) [2]float64 {
	dom, ok := e.cfg.FieldDomains[field]
	if !ok || math.IsNaN(dom[0]) || math.IsNaN(dom[1]) || math.IsInf(dom[0], 0) || math.IsInf(dom[1], 0) || dom[1] <= dom[0] {
		return defaultFieldDomain
	}
	return dom
}

func (e *Enclave) bucketEntropyCost(field string, step float64) float64 {
	dom := e.fieldDomain(field)
	buckets := math.Ceil((dom[1] - dom[0]) / step)
	if buckets < 1 {
		buckets = 1
	}
	return math.Max(1.0, math.Log2(buckets))
}

// validateBoolExpr enforces a strict AST whitelist: only logical combinations
// (&&, ||, !) of simple `<field> <cmp> <literal>` comparisons are permitted.
// This blocks raw field extraction, indexing/slicing, selectors, arithmetic, and calls.
func validateBoolExpr(expr ast.Expr, costs map[string]float64) error {
	switch n := expr.(type) {
	case *ast.ParenExpr:
		return validateBoolExpr(n.X, costs)
	case *ast.UnaryExpr:
		if n.Op != token.NOT {
			return fmt.Errorf("%w: disallowed unary operator %s", ErrInvalidQuery, n.Op)
		}
		return validateBoolExpr(n.X, costs)
	case *ast.BinaryExpr:
		switch n.Op {
		case token.LAND, token.LOR:
			if err := validateBoolExpr(n.X, costs); err != nil {
				return err
			}
			return validateBoolExpr(n.Y, costs)
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			field, ok := n.X.(*ast.Ident)
			if !ok || isBoolLit(field.Name) {
				return fmt.Errorf("%w: comparison LHS must be a field identifier", ErrInvalidQuery)
			}
			lit, err := parseLiteral(n.Y)
			if err != nil {
				return fmt.Errorf("%w: comparison RHS must be a literal constant", ErrInvalidQuery)
			}
			if n.Op != token.EQL && n.Op != token.NEQ {
				if _, isNum := toFloat64(lit); !isNum {
					return fmt.Errorf("%w: ordering operator %s requires numeric literal", ErrInvalidQuery, n.Op)
				}
			}
			// Each boolean predicate comparison leaks up to 1 bit of information on the field.
			costs[field.Name] += 1.0
			return nil
		default:
			return fmt.Errorf("%w: disallowed binary operator %s", ErrInvalidQuery, n.Op)
		}
	default:
		return fmt.Errorf("%w: disallowed AST node %T", ErrInvalidQuery, expr)
	}
}

func evalBoolExpr(expr ast.Expr, fields map[string]any) (bool, error) {
	switch n := expr.(type) {
	case *ast.ParenExpr:
		return evalBoolExpr(n.X, fields)
	case *ast.UnaryExpr:
		v, err := evalBoolExpr(n.X, fields)
		if err != nil {
			return false, err
		}
		return !v, nil
	case *ast.BinaryExpr:
		switch n.Op {
		case token.LAND:
			l, err := evalBoolExpr(n.X, fields)
			if err != nil {
				return false, err
			}
			r, err := evalBoolExpr(n.Y, fields)
			if err != nil {
				return false, err
			}
			return l && r, nil
		case token.LOR:
			l, err := evalBoolExpr(n.X, fields)
			if err != nil {
				return false, err
			}
			r, err := evalBoolExpr(n.Y, fields)
			if err != nil {
				return false, err
			}
			return l || r, nil
		default:
			fieldName := n.X.(*ast.Ident).Name
			rawVal, exists := fields[fieldName]
			if !exists {
				return false, fmt.Errorf("%w: %s", ErrFieldNotFound, fieldName)
			}
			lit, err := parseLiteral(n.Y)
			if err != nil {
				return false, err
			}
			return compareValues(rawVal, lit, n.Op)
		}
	default:
		return false, fmt.Errorf("%w: unexpected AST node %T", ErrInvalidQuery, expr)
	}
}

func compareValues(lhs, rhs any, op token.Token) (bool, error) {
	if lf, lok := toFloat64(lhs); lok {
		rf, rok := toFloat64(rhs)
		if !rok {
			return false, fmt.Errorf("%w: cannot compare number with %T", ErrTypeMismatch, rhs)
		}
		switch op {
		case token.EQL:
			return lf == rf, nil
		case token.NEQ:
			return lf != rf, nil
		case token.LSS:
			return lf < rf, nil
		case token.LEQ:
			return lf <= rf, nil
		case token.GTR:
			return lf > rf, nil
		case token.GEQ:
			return lf >= rf, nil
		}
	}
	if ls, lok := lhs.(string); lok {
		rs, rok := rhs.(string)
		if !rok {
			return false, fmt.Errorf("%w: cannot compare string with %T", ErrTypeMismatch, rhs)
		}
		switch op {
		case token.EQL:
			return ls == rs, nil
		case token.NEQ:
			return ls != rs, nil
		default:
			return false, fmt.Errorf("%w: ordering not allowed on strings", ErrInvalidQuery)
		}
	}
	if lb, lok := lhs.(bool); lok {
		rb, rok := rhs.(bool)
		if !rok {
			return false, fmt.Errorf("%w: cannot compare bool with %T", ErrTypeMismatch, rhs)
		}
		switch op {
		case token.EQL:
			return lb == rb, nil
		case token.NEQ:
			return lb != rb, nil
		default:
			return false, fmt.Errorf("%w: ordering not allowed on bools", ErrInvalidQuery)
		}
	}
	return false, fmt.Errorf("%w: unsupported field type %T", ErrTypeMismatch, lhs)
}

func parseLiteral(expr ast.Expr) (any, error) {
	switch n := expr.(type) {
	case *ast.BasicLit:
		switch n.Kind {
		case token.INT:
			return strconv.ParseInt(n.Value, 0, 64)
		case token.FLOAT:
			return strconv.ParseFloat(n.Value, 64)
		case token.STRING:
			return strconv.Unquote(n.Value)
		default:
			return nil, fmt.Errorf("unsupported literal kind %s", n.Kind)
		}
	case *ast.UnaryExpr:
		if n.Op != token.SUB {
			return nil, fmt.Errorf("unsupported unary op %s in literal", n.Op)
		}
		v, err := parseLiteral(n.X)
		if err != nil {
			return nil, err
		}
		f, ok := toFloat64(v)
		if !ok {
			return nil, errors.New("cannot negate non-numeric literal")
		}
		return -f, nil
	case *ast.Ident:
		if n.Name == "true" {
			return true, nil
		}
		if n.Name == "false" {
			return false, nil
		}
		return nil, fmt.Errorf("identifier %q is not a literal", n.Name)
	default:
		return nil, fmt.Errorf("expression %T is not a literal", expr)
	}
}

func isBoolLit(name string) bool {
	return name == "true" || name == "false"
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	default:
		return 0, false
	}
}

func (e *Enclave) checkBudgetLocked(recordID string, costs map[string]float64) error {
	for field, cost := range costs {
		used := e.budgetUsed[budgetKey(recordID, field)]
		if used+cost > e.cfg.MaxEntropyBitsPerField {
			return fmt.Errorf("%w: field %q used %.1f + %.1f > limit %.1f bits",
				ErrBudgetExhausted, field, used, cost, e.cfg.MaxEntropyBitsPerField)
		}
	}
	return nil
}

func (e *Enclave) chargeBudgetLocked(recordID string, costs map[string]float64) float64 {
	total := 0.0
	for field, cost := range costs {
		e.budgetUsed[budgetKey(recordID, field)] += cost
		total += cost
	}
	return total
}

func (e *Enclave) recordQueryLocked(rec *storedRecord, query string, resType ResultType, bits float64) (string, error) {
	qNode, err := e.ledger.AddNode(ledger.NodeQuery, query, []string{rec.assetNodeID}, map[string]string{
		"record_id":    rec.id,
		"result_type":  string(resType),
		"entropy_bits": strconv.FormatFloat(bits, 'f', 2, 64),
	})
	if err != nil {
		return "", err
	}
	if _, err := e.ledger.AddEdge(rec.assetNodeID, qNode.ID, ledger.EdgeReadBy, map[string]string{
		"entropy_bits": strconv.FormatFloat(bits, 'f', 2, 64),
	}); err != nil {
		return "", err
	}
	return qNode.ID, nil
}
