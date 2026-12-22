package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

// NodeType classifies provenance vertices grounded in W3C PROV-DM.
type NodeType string

const (
	NodeDataAsset  NodeType = "DataAsset"
	NodeQuery      NodeType = "Query"
	NodeCredential NodeType = "Credential"
	NodeLease      NodeType = "Lease"
	NodeSink       NodeType = "Sink"
)

// EdgeType classifies directed provenance relations between vertices.
type EdgeType string

const (
	EdgeReadBy      EdgeType = "READ_BY"
	EdgeComputedBy  EdgeType = "COMPUTED_BY"
	EdgeDisclosedTo EdgeType = "DISCLOSED_TO"
	EdgeRevokedBy   EdgeType = "REVOKED_BY"
)

var (
	ErrNodeNotFound   = errors.New("ledger: node not found")
	ErrCycleDetected  = errors.New("ledger: edge would introduce a cycle")
	ErrTamperDetected = errors.New("ledger: integrity verification failed")
)

// Node is a content-addressed provenance vertex.
type Node struct {
	ID           string            `json:"id"`
	Seq          uint64            `json:"seq"`
	Type         NodeType          `json:"type"`
	Label        string            `json:"label"`
	Timestamp    int64             `json:"timestamp"`
	ParentHashes []string          `json:"parent_hashes,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// Edge is a content-addressed directed provenance edge (From -> To).
type Edge struct {
	ID        string            `json:"id"`
	Seq       uint64            `json:"seq"`
	From      string            `json:"from"`
	To        string            `json:"to"`
	Type      EdgeType          `json:"type"`
	Timestamp int64             `json:"timestamp"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// TraceResult contains the reachable subgraph from a forward or backward traversal.
type TraceResult struct {
	RootID string `json:"root_id"`
	Nodes  []Node `json:"nodes"`
	Edges  []Edge `json:"edges"`
}

// BlastRadiusReport summarizes personal assets and leases affected by a sink or session.
type BlastRadiusReport struct {
	Target        string `json:"target"`
	MatchedNodes  []Node `json:"matched_nodes"`
	Assets        []Node `json:"assets"`
	Credentials   []Node `json:"credentials"`
	ActiveLeases  []Node `json:"active_leases"`
	RevokedLeases []Node `json:"revoked_leases"`
}

// RevocationReport records the result of revoking all active leases in a blast radius.
type RevocationReport struct {
	Target           string   `json:"target"`
	RevocationNodeID string   `json:"revocation_node_id"`
	RevokedLeaseIDs  []string `json:"revoked_lease_ids"`
	AffectedAssets   []string `json:"affected_assets"`
}

// Ledger is a thread-safe, tamper-evident content-addressed provenance DAG.
type Ledger struct {
	mu      sync.RWMutex
	seq     uint64
	nodes   map[string]*Node
	order   []string
	edges   []*Edge
	outAdj  map[string][]*Edge
	inAdj   map[string][]*Edge
	revoked map[string]bool // lease node ID -> revoked
}

// New creates an empty provenance DAG ledger.
func New() *Ledger {
	return &Ledger{
		nodes:   make(map[string]*Node),
		outAdj:  make(map[string][]*Edge),
		inAdj:   make(map[string][]*Edge),
		revoked: make(map[string]bool),
	}
}

type nodeHashPayload struct {
	Seq          uint64            `json:"seq"`
	Type         NodeType          `json:"type"`
	Label        string            `json:"label"`
	Timestamp    int64             `json:"timestamp"`
	ParentHashes []string          `json:"parent_hashes,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

type edgeHashPayload struct {
	Seq       uint64            `json:"seq"`
	From      string            `json:"from"`
	To        string            `json:"to"`
	Type      EdgeType          `json:"type"`
	Timestamp int64             `json:"timestamp"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// hashCanonical relies on encoding/json deterministic struct field order and sorted map keys.
func hashCanonical(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("ledger: canonical marshal failed: %v", err))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func cloneNode(n *Node) Node {
	c := *n
	if n.ParentHashes != nil {
		c.ParentHashes = slices.Clone(n.ParentHashes)
	}
	if n.Metadata != nil {
		c.Metadata = maps.Clone(n.Metadata)
	}
	return c
}

func cloneEdge(e *Edge) Edge {
	c := *e
	if e.Metadata != nil {
		c.Metadata = maps.Clone(e.Metadata)
	}
	return c
}

// AddNode inserts a content-addressed node into the DAG after verifying parent hashes exist.
func (l *Ledger) AddNode(nodeType NodeType, label string, parents []string, meta map[string]string) (Node, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.addNodeLocked(nodeType, label, parents, meta)
}

func (l *Ledger) addNodeLocked(nodeType NodeType, label string, parents []string, meta map[string]string) (Node, error) {
	var sortedParents []string
	if len(parents) > 0 {
		sortedParents = slices.Clone(parents)
		slices.Sort(sortedParents)
		sortedParents = slices.Compact(sortedParents)
		for _, p := range sortedParents {
			if _, ok := l.nodes[p]; !ok {
				return Node{}, fmt.Errorf("%w: parent %s", ErrNodeNotFound, p)
			}
		}
	}

	l.seq++
	ts := time.Now().UTC().UnixNano()
	metaCopy := maps.Clone(meta)

	id := hashCanonical(nodeHashPayload{
		Seq:          l.seq,
		Type:         nodeType,
		Label:        label,
		Timestamp:    ts,
		ParentHashes: sortedParents,
		Metadata:     metaCopy,
	})

	n := &Node{
		ID:           id,
		Seq:          l.seq,
		Type:         nodeType,
		Label:        label,
		Timestamp:    ts,
		ParentHashes: sortedParents,
		Metadata:     metaCopy,
	}
	l.nodes[id] = n
	l.order = append(l.order, id)
	return cloneNode(n), nil
}

// AddEdge inserts a content-addressed directed edge (from -> to), rejecting cycles.
func (l *Ledger) AddEdge(from, to string, edgeType EdgeType, meta map[string]string) (Edge, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if _, ok := l.nodes[from]; !ok {
		return Edge{}, fmt.Errorf("%w: from %s", ErrNodeNotFound, from)
	}
	if _, ok := l.nodes[to]; !ok {
		return Edge{}, fmt.Errorf("%w: to %s", ErrNodeNotFound, to)
	}
	if from == to || l.isReachableLocked(to, from) {
		return Edge{}, fmt.Errorf("%w: %s -> %s", ErrCycleDetected, from, to)
	}

	l.seq++
	ts := time.Now().UTC().UnixNano()
	metaCopy := maps.Clone(meta)

	id := hashCanonical(edgeHashPayload{
		Seq:       l.seq,
		From:      from,
		To:        to,
		Type:      edgeType,
		Timestamp: ts,
		Metadata:  metaCopy,
	})

	e := &Edge{
		ID:        id,
		Seq:       l.seq,
		From:      from,
		To:        to,
		Type:      edgeType,
		Timestamp: ts,
		Metadata:  metaCopy,
	}
	l.edges = append(l.edges, e)
	l.outAdj[from] = append(l.outAdj[from], e)
	l.inAdj[to] = append(l.inAdj[to], e)
	if edgeType == EdgeRevokedBy {
		l.revoked[from] = true
	}
	return cloneEdge(e), nil
}

// GetOrCreateSink returns an existing Sink node with the given label, or creates one atomically.
func (l *Ledger) GetOrCreateSink(label string, meta map[string]string) (Node, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, id := range l.order {
		n := l.nodes[id]
		if n.Type == NodeSink && n.Label == label {
			return cloneNode(n), nil
		}
	}
	return l.addNodeLocked(NodeSink, label, nil, meta)
}

// NodeCount returns the number of vertices in the ledger.
func (l *Ledger) NodeCount() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.nodes)
}

// EdgeCount returns the number of directed edges in the ledger.
func (l *Ledger) EdgeCount() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.edges)
}

func (l *Ledger) isReachableLocked(start, target string) bool {
	visited := map[string]bool{start: true}
	queue := []string{start}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, e := range l.outAdj[curr] {
			if e.To == target {
				return true
			}
			if !visited[e.To] {
				visited[e.To] = true
				queue = append(queue, e.To)
			}
		}
	}
	return false
}

// VerifyIntegrity recomputes all content-addressed hashes and checks DAG structure.
func (l *Ledger) VerifyIntegrity() error {
	l.mu.RLock()
	defer l.mu.RUnlock()

	for mapKey, n := range l.nodes {
		expected := hashCanonical(nodeHashPayload{
			Seq:          n.Seq,
			Type:         n.Type,
			Label:        n.Label,
			Timestamp:    n.Timestamp,
			ParentHashes: n.ParentHashes,
			Metadata:     n.Metadata,
		})
		if n.ID != expected || mapKey != expected {
			return fmt.Errorf("%w: node %s hash mismatch (expected %s)", ErrTamperDetected, mapKey, expected)
		}
		for _, p := range n.ParentHashes {
			if _, ok := l.nodes[p]; !ok {
				return fmt.Errorf("%w: node %s missing parent %s", ErrTamperDetected, n.ID, p)
			}
		}
	}

	// Verify edges and detect cycles via Kahn's topological sort.
	inDegree := make(map[string]int, len(l.nodes))
	adj := make(map[string][]string, len(l.nodes))
	for id := range l.nodes {
		inDegree[id] = 0
	}

	for _, e := range l.edges {
		expected := hashCanonical(edgeHashPayload{
			Seq:       e.Seq,
			From:      e.From,
			To:        e.To,
			Type:      e.Type,
			Timestamp: e.Timestamp,
			Metadata:  e.Metadata,
		})
		if e.ID != expected {
			return fmt.Errorf("%w: edge %s hash mismatch (expected %s)", ErrTamperDetected, e.ID, expected)
		}
		if _, ok := l.nodes[e.From]; !ok {
			return fmt.Errorf("%w: edge %s missing from node %s", ErrTamperDetected, e.ID, e.From)
		}
		if _, ok := l.nodes[e.To]; !ok {
			return fmt.Errorf("%w: edge %s missing to node %s", ErrTamperDetected, e.ID, e.To)
		}
		adj[e.From] = append(adj[e.From], e.To)
		inDegree[e.To]++
	}

	queue := make([]string, 0, len(l.nodes))
	for id, deg := range inDegree {
		if deg == 0 {
			queue = append(queue, id)
		}
	}
	visited := 0
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		visited++
		for _, next := range adj[curr] {
			inDegree[next]--
			if inDegree[next] == 0 {
				queue = append(queue, next)
			}
		}
	}
	if visited != len(l.nodes) {
		return fmt.Errorf("%w: cycle detected in provenance DAG", ErrTamperDetected)
	}
	return nil
}

// ForwardTrace answers "where did my personal asset flow?" by traversing outgoing edges.
func (l *Ledger) ForwardTrace(assetID string) TraceResult {
	l.mu.RLock()
	defer l.mu.RUnlock()

	res := TraceResult{RootID: assetID}
	root, ok := l.nodes[assetID]
	if !ok {
		return res
	}

	visited := map[string]bool{assetID: true}
	queue := []string{assetID}
	res.Nodes = append(res.Nodes, cloneNode(root))

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, e := range l.outAdj[curr] {
			res.Edges = append(res.Edges, cloneEdge(e))
			if !visited[e.To] {
				visited[e.To] = true
				if target, exists := l.nodes[e.To]; exists {
					res.Nodes = append(res.Nodes, cloneNode(target))
					queue = append(queue, e.To)
				}
			}
		}
	}
	return res
}

// BackwardTrace answers "which personal assets contributed to this event?" via incoming edges.
func (l *Ledger) BackwardTrace(eventID string) TraceResult {
	l.mu.RLock()
	defer l.mu.RUnlock()

	res := TraceResult{RootID: eventID}
	root, ok := l.nodes[eventID]
	if !ok {
		return res
	}

	visited := map[string]bool{eventID: true}
	queue := []string{eventID}
	res.Nodes = append(res.Nodes, cloneNode(root))

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, e := range l.inAdj[curr] {
			res.Edges = append(res.Edges, cloneEdge(e))
			if !visited[e.From] {
				visited[e.From] = true
				if src, exists := l.nodes[e.From]; exists {
					res.Nodes = append(res.Nodes, cloneNode(src))
					queue = append(queue, e.From)
				}
			}
		}
	}
	return res
}

// BlastRadius finds all assets, credentials, and leases affected if sinkOrSessionID is compromised.
// Matches by node ID, node label, metadata["session_id"], or metadata["target_sink"].
func (l *Ledger) BlastRadius(sinkOrSessionID string) BlastRadiusReport {
	report := BlastRadiusReport{Target: sinkOrSessionID}
	if sinkOrSessionID == "" {
		return report
	}

	l.mu.RLock()
	defer l.mu.RUnlock()

	visited := make(map[string]bool)
	queue := make([]string, 0)

	for _, id := range l.order {
		n := l.nodes[id]
		if n.ID == sinkOrSessionID ||
			n.Label == sinkOrSessionID ||
			n.Metadata["session_id"] == sinkOrSessionID ||
			n.Metadata["target_sink"] == sinkOrSessionID {
			if !visited[id] {
				visited[id] = true
				queue = append(queue, id)
				report.MatchedNodes = append(report.MatchedNodes, cloneNode(n))
			}
		}
	}

	// Traverse backward from all matched sink/session/lease nodes to collect upstream provenance.
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, e := range l.inAdj[curr] {
			if !visited[e.From] {
				visited[e.From] = true
				queue = append(queue, e.From)
			}
		}
	}

	for _, id := range l.order {
		if !visited[id] {
			continue
		}
		n := l.nodes[id]
		switch n.Type {
		case NodeDataAsset:
			report.Assets = append(report.Assets, cloneNode(n))
		case NodeCredential:
			report.Credentials = append(report.Credentials, cloneNode(n))
		case NodeLease:
			if l.revoked[id] {
				report.RevokedLeases = append(report.RevokedLeases, cloneNode(n))
			} else {
				report.ActiveLeases = append(report.ActiveLeases, cloneNode(n))
			}
		}
	}
	return report
}

// RevokeBlastRadius revokes every active lease in the blast radius of sinkOrSessionID
// and records immutable REVOKED_BY edges in the provenance DAG. Partial failures do not
// abort revocation of remaining leases; only actually revoked leases are recorded as revoked.
func (l *Ledger) RevokeBlastRadius(sinkOrSessionID, reason string, revokeFn func(leaseID string) error) (RevocationReport, error) {
	if sinkOrSessionID == "" {
		return RevocationReport{}, errors.New("ledger: target sinkOrSessionID must be non-empty")
	}
	br := l.BlastRadius(sinkOrSessionID)
	rep := RevocationReport{Target: sinkOrSessionID}
	for _, a := range br.Assets {
		rep.AffectedAssets = append(rep.AffectedAssets, a.ID)
	}
	if len(br.ActiveLeases) == 0 {
		return rep, nil
	}

	type revokedEntry struct {
		nodeID  string
		leaseID string
	}
	var (
		succeeded []revokedEntry
		parentIDs []string
		errs      []error
	)

	for _, leaseNode := range br.ActiveLeases {
		leaseID := leaseNode.Metadata["lease_id"]
		if leaseID == "" {
			leaseID = leaseNode.Label
		}
		if revokeFn != nil {
			if err := revokeFn(leaseID); err != nil {
				errs = append(errs, fmt.Errorf("revoke lease %s: %w", leaseID, err))
				continue
			}
		}
		succeeded = append(succeeded, revokedEntry{nodeID: leaseNode.ID, leaseID: leaseID})
		parentIDs = append(parentIDs, leaseNode.ID)
	}

	if len(succeeded) == 0 {
		return rep, errors.Join(errs...)
	}

	revNode, err := l.AddNode(NodeQuery, "revoke:"+sinkOrSessionID, parentIDs, map[string]string{
		"action": "blast_radius_revocation",
		"target": sinkOrSessionID,
		"reason": reason,
	})
	if err != nil {
		errs = append(errs, err)
		return rep, errors.Join(errs...)
	}
	rep.RevocationNodeID = revNode.ID

	for _, s := range succeeded {
		if _, err := l.AddEdge(s.nodeID, revNode.ID, EdgeRevokedBy, map[string]string{
			"reason":   reason,
			"lease_id": s.leaseID,
		}); err != nil {
			errs = append(errs, err)
			continue
		}
		rep.RevokedLeaseIDs = append(rep.RevokedLeaseIDs, s.leaseID)
	}
	return rep, errors.Join(errs...)
}

// Snapshot is the JSON-serializable representation of a provenance DAG.
type Snapshot struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// ExportJSON serializes the ledger DAG to JSON.
func (l *Ledger) ExportJSON() ([]byte, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	snap := Snapshot{
		Nodes: make([]Node, 0, len(l.order)),
		Edges: make([]Edge, 0, len(l.edges)),
	}
	for _, id := range l.order {
		snap.Nodes = append(snap.Nodes, cloneNode(l.nodes[id]))
	}
	for _, e := range l.edges {
		snap.Edges = append(snap.Edges, cloneEdge(e))
	}
	return json.Marshal(snap)
}

// ImportJSON reconstructs a Ledger from JSON and immediately runs VerifyIntegrity().
func ImportJSON(data []byte) (*Ledger, error) {
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("ledger: decode snapshot: %w", err)
	}
	l := New()
	for i := range snap.Nodes {
		n := cloneNode(&snap.Nodes[i])
		if _, dup := l.nodes[n.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate node %s", ErrTamperDetected, n.ID)
		}
		l.nodes[n.ID] = &n
		l.order = append(l.order, n.ID)
		if n.Seq > l.seq {
			l.seq = n.Seq
		}
	}
	seenEdges := make(map[string]bool, len(snap.Edges))
	for i := range snap.Edges {
		e := cloneEdge(&snap.Edges[i])
		if seenEdges[e.ID] {
			return nil, fmt.Errorf("%w: duplicate edge %s", ErrTamperDetected, e.ID)
		}
		seenEdges[e.ID] = true
		l.edges = append(l.edges, &e)
		l.outAdj[e.From] = append(l.outAdj[e.From], &e)
		l.inAdj[e.To] = append(l.inAdj[e.To], &e)
		if e.Type == EdgeRevokedBy {
			l.revoked[e.From] = true
		}
		if e.Seq > l.seq {
			l.seq = e.Seq
		}
	}
	if err := l.VerifyIntegrity(); err != nil {
		return nil, err
	}
	return l, nil
}

