package enclave

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"math"
	"math/big"
	"slices"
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

// BucketNone is the bucket() outcome for a missing, non-numeric, or NaN field. It is part of
// every bucket query's declared outcome set, so field presence/type is charged, never free.
const BucketNone = "none"

var (
	ErrRecordNotFound  = errors.New("enclave: record not found")
	ErrInvalidQuery    = errors.New("enclave: query rejected by AST validator")
	ErrBudgetExhausted = errors.New("enclave: entropy budget exhausted")
	ErrNoPrincipal     = errors.New("enclave: principal must be non-empty")
)

var defaultFieldDomain = [2]float64{0, 1e6}

const (
	maxQueryLen       = 4096
	maxCollectionRows = 1 << 20
)

// Config controls enclave privacy and query-budget enforcement.
//
// Charging rule: every accepted query has an outcome set O fixed by the query text and this
// public Config alone (never by record contents), and costs log2|O| bits (rounded upward by
// 1 ULP when |O| is not a power of two), charged before evaluation to the single budget group
// the query references. Denials and validation errors are functions of (query text, Config,
// prior charges) only, so they reveal nothing.
type Config struct {
	// MaxEntropyBitsPerField caps cumulative bits released per (principal, record, budget group).
	// Default: 3.0 bits.
	MaxEntropyBitsPerField float64
	// MaxGlobalBitsPerGroup caps cumulative bits per (record, budget group) summed over ALL
	// principals, so colluding (Sybil) principals cannot multiply leakage.
	// Default: MaxEntropyBitsPerField.
	MaxGlobalBitsPerGroup float64
	// MinBucketStep prevents degenerate bucket(field, 1) exact-value extraction. Default: 10.0.
	MinBucketStep float64
	// FieldDomains maps numeric field names to [min, max) bounds used to derive the exact
	// bucket() label set. Undeclared fields default to [0, 1e6).
	FieldDomains map[string][2]float64
	// FieldGroups maps correlated fields to one shared budget group (e.g. age, dob,
	// birth_year -> "age"). Ungrouped fields are their own group. A query may reference
	// only one group; see WRITEUP for the cross-group "explaining away" counterexample.
	FieldGroups map[string]string
	// MaxCollectionRows is the public saturation cap of count(): results are min(count, cap),
	// so count has cap+1 outcomes. Default: 3 (2 bits), clamped to [1, 1<<20].
	MaxCollectionRows int
}

func (c Config) withDefaults() Config {
	if !(c.MaxEntropyBitsPerField > 0) || math.IsInf(c.MaxEntropyBitsPerField, 0) {
		c.MaxEntropyBitsPerField = 3.0
	}
	if !(c.MaxGlobalBitsPerGroup > 0) || math.IsInf(c.MaxGlobalBitsPerGroup, 0) {
		c.MaxGlobalBitsPerGroup = c.MaxEntropyBitsPerField
	}
	if !(c.MinBucketStep >= 1) || math.IsInf(c.MinBucketStep, 0) {
		if c.MinBucketStep > 0 && c.MinBucketStep < 1 {
			c.MinBucketStep = 1.0
		} else {
			c.MinBucketStep = 10.0
		}
	} else {
		c.MinBucketStep = math.Ceil(c.MinBucketStep)
	}
	if c.MaxCollectionRows <= 0 {
		c.MaxCollectionRows = 3
	} else if c.MaxCollectionRows > maxCollectionRows {
		c.MaxCollectionRows = maxCollectionRows
	}
	if c.FieldDomains != nil {
		c.FieldDomains = maps.Clone(c.FieldDomains)
	}
	c.FieldGroups = canonicalizeFieldGroups(c.FieldGroups)
	return c
}

// canonicalizeFieldGroups collapses arbitrary chains, trees, and cycles in FieldGroups into
// connected components via union-find so every correlated member maps to one canonical group name.
func canonicalizeFieldGroups(raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	parent := make(map[string]string, len(raw)*2)
	next := make(map[string]string, len(raw))
	ensure := func(x string) {
		if _, ok := parent[x]; !ok {
			parent[x] = x
		}
	}
	find := func(x string) string {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	for k, v := range raw {
		if k == "" || v == "" {
			continue
		}
		ensure(k)
		ensure(v)
		if k != v {
			next[k] = v
		}
		rk, rv := find(k), find(v)
		if rk != rv {
			parent[rk] = rv
		}
	}
	if len(parent) == 0 {
		return nil
	}
	comps := make(map[string][]string)
	for node := range parent {
		r := find(node)
		comps[r] = append(comps[r], node)
	}
	out := make(map[string]string, len(parent))
	for _, members := range comps {
		slices.Sort(members)
		rep := members[0]
		for _, m := range members {
			if _, hasOut := next[m]; !hasOut {
				rep = m
				break
			}
		}
		for _, m := range members {
			out[m] = rep
		}
	}
	return out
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

type budgetKey struct{ principal, record, group string }

// Enclave stores personal records locally and executes only AST-validated,
// side-effect-free pushdown predicates and aggregations under an entropy budget.
type Enclave struct {
	mu      sync.Mutex
	cfg     Config
	ledger  *ledger.Ledger
	records map[string]*storedRecord
	// budgetUsed maps (principal, record, group) -> cumulative bits; principal "" is the global total.
	budgetUsed map[budgetKey]float64
	// outcomeProd maps (principal, record, group) -> exact cumulative outcome-multiplicity product.
	outcomeProd map[budgetKey]*big.Int
}

// New creates a Data-Resident Compute Enclave backed by the given provenance ledger.
func New(l *ledger.Ledger, cfg Config) *Enclave {
	return &Enclave{
		cfg:         cfg.withDefaults(),
		ledger:      l,
		records:     make(map[string]*storedRecord),
		budgetUsed:  make(map[budgetKey]float64),
		outcomeProd: make(map[budgetKey]*big.Int),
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

	assetID := "asset:" + recordID
	if e.ledger != nil {
		assetNode, err := e.ledger.AddNode(ledger.NodeDataAsset, recordID, nil, map[string]string{
			"record_id":   recordID,
			"field_count": strconv.Itoa(len(copied)),
		})
		if err != nil {
			return "", err
		}
		assetID = assetNode.ID
	}

	e.records[recordID] = &storedRecord{
		id:          recordID,
		assetNodeID: assetID,
		fields:      copied,
	}
	return assetID, nil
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

// EntropyUsed returns the cumulative bits principal has consumed on field's budget group of recordID.
func (e *Enclave) EntropyUsed(principal, recordID, field string) float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.budgetUsed[budgetKey{principal, recordID, e.group(field)}]
}

// GlobalEntropyUsed returns the cumulative bits consumed by all principals on field's group of recordID.
func (e *Enclave) GlobalEntropyUsed(recordID, field string) float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.budgetUsed[budgetKey{"", recordID, e.group(field)}]
}

func (e *Enclave) group(field string) string {
	if g, ok := e.cfg.FieldGroups[field]; ok && g != "" {
		return g
	}
	return field
}

// queryPlan is the data-independent result of validation: everything the budget check needs,
// plus a total evaluator that cannot fail. The evaluator is only reachable through a plan.
type queryPlan struct {
	typ      ResultType
	group    string
	outcomes int64
	eval     func(fields map[string]any) any
}

func (p queryPlan) bits() float64 {
	if p.outcomes <= 0 {
		return math.NaN()
	}
	b := math.Log2(float64(p.outcomes))
	if (p.outcomes & (p.outcomes - 1)) != 0 {
		b = math.Nextafter(b, math.Inf(1))
	}
	return b
}

// Query parses, AST-validates, budget-checks, and executes a pushdown query on recordID on
// behalf of principal (authenticated by the caller). Supported forms:
//   - Boolean predicate: `age >= 21`, `age >= 21 && birth_year < 2000`, `!(country == "XX")` (2 outcomes)
//   - Bucketing:         `bucket(income, 50000)` (exact label count + "none")
//   - Filtered count:    `count(transactions where amount > 500)` (0..MaxCollectionRows)
func (e *Enclave) Query(principal, recordID, queryStr string) (QueryResult, error) {
	if principal == "" {
		return QueryResult{}, ErrNoPrincipal
	}
	q := strings.TrimSpace(queryStr)
	// Validate and plan purely against public Config before acquiring lock or touching records.
	plan, err := e.planQuery(q)
	if err != nil {
		return QueryResult{}, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	// Record existence is public metadata (asset IDs are in the ledger).
	rec, ok := e.records[recordID]
	if !ok {
		return QueryResult{}, fmt.Errorf("%w: %s", ErrRecordNotFound, recordID)
	}
	bits := plan.bits()
	if err := e.debitBudgetLocked(principal, recordID, plan.group, plan.outcomes, bits); err != nil {
		return QueryResult{}, err
	}
	val := plan.eval(rec.fields)

	qNodeID, err := e.recordQueryLocked(rec, principal, q, plan.typ, bits)
	if err != nil {
		return QueryResult{}, err
	}
	return QueryResult{Value: val, Type: plan.typ, EntropyBits: bits, QueryNodeID: qNodeID}, nil
}

// planQuery validates q using only its text and the public Config.
func (e *Enclave) planQuery(q string) (queryPlan, error) {
	if q == "" {
		return queryPlan{}, fmt.Errorf("%w: empty query", ErrInvalidQuery)
	}
	if len(q) > maxQueryLen {
		return queryPlan{}, fmt.Errorf("%w: query longer than %d bytes", ErrInvalidQuery, maxQueryLen)
	}
	if col, predStr, isCount, err := parseCountSyntax(q); err != nil {
		return queryPlan{}, err
	} else if isCount {
		return e.planCount(col, predStr)
	}
	expr, err := parser.ParseExpr(q)
	if err != nil {
		return queryPlan{}, fmt.Errorf("%w: %v", ErrInvalidQuery, err)
	}
	if call, ok := expr.(*ast.CallExpr); ok {
		return e.planBucket(call)
	}
	// Otherwise must be a strict boolean predicate (rejects bare identifiers / raw extraction).
	fields := make(map[string]bool)
	if err := validateBoolExpr(expr, fields); err != nil {
		return queryPlan{}, err
	}
	group, err := e.singleGroup(fields)
	if err != nil {
		return queryPlan{}, err
	}
	return queryPlan{
		typ:      ResultBool,
		group:    group,
		outcomes: 2,
		eval:     func(f map[string]any) any { return evalBoolExpr(expr, f) },
	}, nil
}

func (e *Enclave) singleGroup(fields map[string]bool) (string, error) {
	if len(fields) == 0 {
		return "", fmt.Errorf("%w: predicate must reference at least one field", ErrInvalidQuery)
	}
	groups := make([]string, 0, len(fields))
	for f := range fields {
		groups = append(groups, e.group(f))
	}
	slices.Sort(groups)
	groups = slices.Compact(groups)
	if len(groups) > 1 {
		return "", fmt.Errorf("%w: predicate spans budget groups %q and %q", ErrInvalidQuery, groups[0], groups[1])
	}
	return groups[0], nil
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
	if !token.IsIdentifier(col) || token.Lookup(col).IsKeyword() || isBoolLit(col) {
		return "", "", false, fmt.Errorf("%w: invalid collection name %q", ErrInvalidQuery, col)
	}
	if predStr == "" {
		return "", "", false, fmt.Errorf("%w: empty where predicate", ErrInvalidQuery)
	}
	return col, predStr, true, nil
}

func (e *Enclave) planCount(collection, predStr string) (queryPlan, error) {
	expr, err := parser.ParseExpr(predStr)
	if err != nil {
		return queryPlan{}, fmt.Errorf("%w: invalid where predicate: %v", ErrInvalidQuery, err)
	}
	fields := make(map[string]bool)
	if err := validateBoolExpr(expr, fields); err != nil {
		return queryPlan{}, err
	}
	if len(fields) == 0 {
		return queryPlan{}, fmt.Errorf("%w: where predicate must reference at least one field", ErrInvalidQuery)
	}
	limit := e.cfg.MaxCollectionRows
	return queryPlan{
		typ: ResultInt,
		// Row fields are scoped to the collection, so the whole collection is one budget group.
		group:    e.group(collection),
		outcomes: int64(limit) + 1,
		eval: func(f map[string]any) any {
			rows, _ := f[collection].([]map[string]any) // missing / non-collection counts as 0 rows
			n := 0
			for _, row := range rows {
				if n == limit {
					break
				}
				if evalBoolExpr(expr, row) {
					n++
				}
			}
			return n
		},
	}, nil
}

func (e *Enclave) planBucket(call *ast.CallExpr) (queryPlan, error) {
	fnIdent, ok := call.Fun.(*ast.Ident)
	if !ok || fnIdent.Name != "bucket" {
		return queryPlan{}, fmt.Errorf("%w: unsupported function call", ErrInvalidQuery)
	}
	if len(call.Args) != 2 {
		return queryPlan{}, fmt.Errorf("%w: bucket requires (field, step)", ErrInvalidQuery)
	}
	fieldIdent, ok := call.Args[0].(*ast.Ident)
	if !ok || isBoolLit(fieldIdent.Name) {
		return queryPlan{}, fmt.Errorf("%w: bucket first arg must be a field name", ErrInvalidQuery)
	}
	stepVal, err := parseLiteral(call.Args[1])
	if err != nil {
		return queryPlan{}, fmt.Errorf("%w: bucket step must be a numeric literal", ErrInvalidQuery)
	}
	const maxBucketBound = 1e15
	step, ok := toFloat64(stepVal)
	if !ok || math.IsNaN(step) || math.IsInf(step, 0) || math.Trunc(step) != step || step < e.cfg.MinBucketStep || step > maxBucketBound {
		return queryPlan{}, fmt.Errorf("%w: bucket step must be an integer in [%.0f, %.0f]", ErrInvalidQuery, e.cfg.MinBucketStep, maxBucketBound)
	}
	field := fieldIdent.Name
	dom := e.fieldDomain(field)
	labelCount, ok := bucketLabelCount(dom, step)
	if !ok {
		return queryPlan{}, fmt.Errorf("%w: bucket label count overflow", ErrInvalidQuery)
	}
	return queryPlan{
		typ:      ResultBucket,
		group:    e.group(field),
		outcomes: labelCount + 1, // +1 for BucketNone
		eval: func(f map[string]any) any {
			num, ok := toFloat64(f[field])
			if !ok || math.IsNaN(num) {
				return BucketNone
			}
			return bucketLabel(clampToDomain(num, dom), step)
		},
	}, nil
}

func (e *Enclave) fieldDomain(field string) [2]float64 {
	dom, ok := e.cfg.FieldDomains[field]
	if !ok || math.IsNaN(dom[0]) || math.IsNaN(dom[1]) || math.IsInf(dom[0], 0) || math.IsInf(dom[1], 0) ||
		dom[1] <= dom[0] || math.Abs(dom[0]) > 1e15 || math.Abs(dom[1]) > 1e15 {
		return defaultFieldDomain
	}
	return dom
}

func clampToDomain(num float64, dom [2]float64) float64 {
	if num < dom[0] {
		return dom[0]
	}
	if num >= dom[1] {
		return math.Nextafter(dom[1], dom[0])
	}
	return num
}

// bucketLabelCount is the exact number of distinct labels floor(x/step) for x in [dom0, dom1);
// ceil((dom1-dom0)/step) undercounts by one when dom0 is not step-aligned.
func bucketLabelCount(dom [2]float64, step float64) (int64, bool) {
	if !(step >= 1) || math.IsNaN(step) || math.IsInf(step, 0) {
		return 0, false
	}
	lo := math.Floor(dom[0] / step)
	hi := math.Floor(math.Nextafter(dom[1], dom[0]) / step)
	diff := hi - lo
	if math.IsNaN(diff) || math.IsInf(diff, 0) || diff < 0 || diff >= float64(int64(1)<<52) {
		return 0, false
	}
	return int64(diff) + 1, true
}

func bucketLabel(num, step float64) string {
	stepInt := int64(step)
	low := int64(math.Floor(num/step)) * stepInt
	return fmt.Sprintf("%d-%d", low, low+stepInt)
}

// validateBoolExpr enforces a strict AST whitelist: only logical combinations
// (&&, ||, !) of simple `<field> <cmp> <literal>` comparisons are permitted.
// This blocks raw field extraction, indexing/slicing, selectors, arithmetic, and calls.
// Referenced field names are collected into fields.
func validateBoolExpr(expr ast.Expr, fields map[string]bool) error {
	switch n := expr.(type) {
	case *ast.ParenExpr:
		return validateBoolExpr(n.X, fields)
	case *ast.UnaryExpr:
		if n.Op != token.NOT {
			return fmt.Errorf("%w: disallowed unary operator %s", ErrInvalidQuery, n.Op)
		}
		return validateBoolExpr(n.X, fields)
	case *ast.BinaryExpr:
		switch n.Op {
		case token.LAND, token.LOR:
			if err := validateBoolExpr(n.X, fields); err != nil {
				return err
			}
			return validateBoolExpr(n.Y, fields)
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
			fields[field.Name] = true
			return nil
		default:
			return fmt.Errorf("%w: disallowed binary operator %s", ErrInvalidQuery, n.Op)
		}
	default:
		return fmt.Errorf("%w: disallowed AST node %T", ErrInvalidQuery, expr)
	}
}

// evalBoolExpr is total over validated expressions: a comparison whose field is missing or whose
// operands are not comparable (type mismatch, string/bool ordering) is false, including `!=`.
// It never returns an error, so record contents cannot surface as an uncharged error outcome.
func evalBoolExpr(expr ast.Expr, fields map[string]any) bool {
	switch n := expr.(type) {
	case *ast.ParenExpr:
		return evalBoolExpr(n.X, fields)
	case *ast.UnaryExpr:
		return !evalBoolExpr(n.X, fields)
	case *ast.BinaryExpr:
		switch n.Op {
		case token.LAND:
			l := evalBoolExpr(n.X, fields)
			r := evalBoolExpr(n.Y, fields)
			return l && r
		case token.LOR:
			l := evalBoolExpr(n.X, fields)
			r := evalBoolExpr(n.Y, fields)
			return l || r
		default:
			rawVal, exists := fields[n.X.(*ast.Ident).Name]
			if !exists {
				return false
			}
			lit, _ := parseLiteral(n.Y) // validated by validateBoolExpr
			return compareValues(rawVal, lit, n.Op)
		}
	default:
		return false // unreachable for validated expressions
	}
}

func compareValues(lhs, rhs any, op token.Token) bool {
	if lf, lok := toFloat64(lhs); lok {
		rf, rok := toFloat64(rhs)
		if !rok {
			return false
		}
		switch op {
		case token.EQL:
			return lf == rf
		case token.NEQ:
			return lf != rf
		case token.LSS:
			return lf < rf
		case token.LEQ:
			return lf <= rf
		case token.GTR:
			return lf > rf
		case token.GEQ:
			return lf >= rf
		}
		return false
	}
	if ls, lok := lhs.(string); lok {
		rs, rok := rhs.(string)
		if !rok {
			return false
		}
		switch op {
		case token.EQL:
			return ls == rs
		case token.NEQ:
			return ls != rs
		}
		return false
	}
	if lb, lok := lhs.(bool); lok {
		rb, rok := rhs.(bool)
		if !rok {
			return false
		}
		switch op {
		case token.EQL:
			return lb == rb
		case token.NEQ:
			return lb != rb
		}
	}
	return false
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
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float32:
		return float64(n), true
	case float64:
		return n, true
	default:
		return 0, false
	}
}

func addBitsUp(used, bits float64) float64 {
	sum := used + bits
	if !math.IsNaN(sum) && !math.IsInf(sum, 0) && ((sum-used != bits) || (sum-bits != used)) {
		sum = math.Nextafter(sum, math.Inf(1))
	}
	return sum
}

func nextOutcomeProduct(prev *big.Int, outcomes int64) *big.Int {
	if prev == nil {
		return big.NewInt(outcomes)
	}
	return new(big.Int).Mul(prev, big.NewInt(outcomes))
}

func exceedsExp2Limit(nextProd *big.Int, limit float64) bool {
	if nextProd == nil || nextProd.Sign() <= 0 || math.IsNaN(limit) || math.IsInf(limit, 0) || !(limit > 0) {
		return true
	}
	prec := uint(max(64, nextProd.BitLen()+16))
	prodBF := new(big.Float).SetPrec(prec).SetInt(nextProd)
	if limit < 1024 {
		capF := math.Exp2(limit)
		if math.IsNaN(capF) || math.IsInf(capF, 0) {
			return true
		}
		capBF := new(big.Float).SetPrec(prec).SetFloat64(capF)
		return prodBF.Cmp(capBF) > 0
	}
	if float64(nextProd.BitLen()-1) > limit {
		return true
	}
	if limit < 1e7 {
		ip := math.Floor(limit)
		capBF := new(big.Float).SetPrec(prec).SetFloat64(math.Exp2(limit - ip))
		exp := capBF.MantExp(capBF)
		capBF.SetMantExp(capBF, exp+int(ip))
		return prodBF.Cmp(capBF) > 0
	}
	return false
}

func (e *Enclave) debitBudgetLocked(principal, recordID, group string, outcomes int64, bits float64) error {
	if !(outcomes >= 2) || math.IsNaN(bits) || math.IsInf(bits, 0) || !(bits > 0) {
		return fmt.Errorf("%w: invalid outcome charge %.4f (outcomes=%d)", ErrBudgetExhausted, bits, outcomes)
	}
	pKey := budgetKey{principal, recordID, group}
	used := e.budgetUsed[pKey]
	nextUsed := addBitsUp(used, bits)
	nextProd := nextOutcomeProduct(e.outcomeProd[pKey], outcomes)
	if math.IsNaN(nextUsed) || math.IsInf(nextUsed, 0) || !(nextUsed <= e.cfg.MaxEntropyBitsPerField) ||
		exceedsExp2Limit(nextProd, e.cfg.MaxEntropyBitsPerField) {
		return fmt.Errorf("%w: group %q used %.2f + %.2f > per-principal limit %.2f bits",
			ErrBudgetExhausted, group, used, bits, e.cfg.MaxEntropyBitsPerField)
	}

	gKey := budgetKey{"", recordID, group}
	global := e.budgetUsed[gKey]
	nextGlobal := addBitsUp(global, bits)
	nextGlobalProd := nextOutcomeProduct(e.outcomeProd[gKey], outcomes)
	if math.IsNaN(nextGlobal) || math.IsInf(nextGlobal, 0) || !(nextGlobal <= e.cfg.MaxGlobalBitsPerGroup) ||
		exceedsExp2Limit(nextGlobalProd, e.cfg.MaxGlobalBitsPerGroup) {
		return fmt.Errorf("%w: group %q used %.2f + %.2f > global limit %.2f bits",
			ErrBudgetExhausted, group, global, bits, e.cfg.MaxGlobalBitsPerGroup)
	}

	e.budgetUsed[pKey] = nextUsed
	e.budgetUsed[gKey] = nextGlobal
	e.outcomeProd[pKey] = nextProd
	e.outcomeProd[gKey] = nextGlobalProd
	return nil
}

func (e *Enclave) recordQueryLocked(rec *storedRecord, principal, query string, resType ResultType, bits float64) (string, error) {
	if e.ledger == nil {
		return "", nil
	}
	qNode, err := e.ledger.AddNode(ledger.NodeQuery, query, []string{rec.assetNodeID}, map[string]string{
		"record_id":    rec.id,
		"principal":    principal,
		"result_type":  string(resType),
		"entropy_bits": strconv.FormatFloat(bits, 'f', 4, 64),
	})
	if err != nil {
		return "", err
	}
	if _, err := e.ledger.AddEdge(rec.assetNodeID, qNode.ID, ledger.EdgeReadBy, map[string]string{
		"entropy_bits": strconv.FormatFloat(bits, 'f', 4, 64),
	}); err != nil {
		return "", err
	}
	return qNode.ID, nil
}
