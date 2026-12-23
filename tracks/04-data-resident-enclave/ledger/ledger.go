package ledger

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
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

// GenesisHash is the PrevHash value of the first ledger entry (Seq == 1).
const GenesisHash = "GENESIS"

// SignedCheckpoint anchors a ledger state (Seq, HeadHash) to a pinned Ed25519 key,
// defeating keyless whole-chain recomputation, tail truncation, and rollback attacks.
type SignedCheckpoint struct {
	Seq      uint64 `json:"seq"`
	HeadHash string `json:"head_hash"`
	Sig      string `json:"sig"`
}

// Node is a content-addressed provenance vertex.
type Node struct {
	ID           string            `json:"id"`
	Seq          uint64            `json:"seq"`
	PrevHash     string            `json:"prev_hash"`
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
	PrevHash  string            `json:"prev_hash"`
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

type deferredRevoke struct {
	leaseID string
	reason  string
}

// Ledger is a thread-safe, tamper-evident content-addressed provenance DAG.
type Ledger struct {
	mu             sync.RWMutex
	seq            uint64
	headHash       string
	nodes          map[string]*Node
	order          []string
	edges          []*Edge
	outAdj         map[string][]*Edge
	inAdj          map[string][]*Edge
	revoked        map[string]bool           // lease node ID -> revoked
	pendingRevoke  map[string]int            // lease node ID -> active RevokeBlastRadius count
	deferredRevoke map[string]deferredRevoke // lease node ID -> direct revocation awaiting batch completion
	sinks          map[string]string         // sink label -> first Sink node ID
}

// New creates an empty provenance DAG ledger.
func New() *Ledger {
	return &Ledger{
		nodes:          make(map[string]*Node),
		outAdj:         make(map[string][]*Edge),
		inAdj:          make(map[string][]*Edge),
		revoked:        make(map[string]bool),
		pendingRevoke:  make(map[string]int),
		deferredRevoke: make(map[string]deferredRevoke),
		sinks:          make(map[string]string),
	}
}

type nodeHashPayload struct {
	Seq          uint64            `json:"seq"`
	PrevHash     string            `json:"prev_hash"`
	Type         NodeType          `json:"type"`
	Label        string            `json:"label"`
	Timestamp    int64             `json:"timestamp"`
	ParentHashes []string          `json:"parent_hashes,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

type edgeHashPayload struct {
	Seq       uint64            `json:"seq"`
	PrevHash  string            `json:"prev_hash"`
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

	prevHash := l.headHash
	if prevHash == "" {
		prevHash = GenesisHash
	}
	l.seq++
	ts := time.Now().UTC().UnixNano()
	metaCopy := maps.Clone(meta)

	id := hashCanonical(nodeHashPayload{
		Seq:          l.seq,
		PrevHash:     prevHash,
		Type:         nodeType,
		Label:        label,
		Timestamp:    ts,
		ParentHashes: sortedParents,
		Metadata:     metaCopy,
	})

	n := &Node{
		ID:           id,
		Seq:          l.seq,
		PrevHash:     prevHash,
		Type:         nodeType,
		Label:        label,
		Timestamp:    ts,
		ParentHashes: sortedParents,
		Metadata:     metaCopy,
	}
	l.nodes[id] = n
	l.order = append(l.order, id)
	if nodeType == NodeSink {
		if _, exists := l.sinks[label]; !exists {
			l.sinks[label] = id
		}
	}
	l.headHash = id
	return cloneNode(n), nil
}

// AddEdge inserts a content-addressed directed edge (from -> to), rejecting cycles.
func (l *Ledger) AddEdge(from, to string, edgeType EdgeType, meta map[string]string) (Edge, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.addEdgeLocked(from, to, edgeType, meta)
}

func (l *Ledger) addEdgeLocked(from, to string, edgeType EdgeType, meta map[string]string) (Edge, error) {
	if _, ok := l.nodes[from]; !ok {
		return Edge{}, fmt.Errorf("%w: from %s", ErrNodeNotFound, from)
	}
	if _, ok := l.nodes[to]; !ok {
		return Edge{}, fmt.Errorf("%w: to %s", ErrNodeNotFound, to)
	}
	if from == to || l.isReachableLocked(to, from) {
		return Edge{}, fmt.Errorf("%w: %s -> %s", ErrCycleDetected, from, to)
	}

	prevHash := l.headHash
	if prevHash == "" {
		prevHash = GenesisHash
	}
	l.seq++
	ts := time.Now().UTC().UnixNano()
	metaCopy := maps.Clone(meta)

	id := hashCanonical(edgeHashPayload{
		Seq:       l.seq,
		PrevHash:  prevHash,
		From:      from,
		To:        to,
		Type:      edgeType,
		Timestamp: ts,
		Metadata:  metaCopy,
	})

	e := &Edge{
		ID:        id,
		Seq:       l.seq,
		PrevHash:  prevHash,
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
	l.headHash = id
	return cloneEdge(e), nil
}

// IsRevoked reports whether nodeID has been marked revoked by a REVOKED_BY edge in the ledger
// (or has an accepted direct revocation awaiting pending RevokeBlastRadius completion).
func (l *Ledger) IsRevoked(nodeID string) bool {
	if nodeID == "" {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	_, deferred := l.deferredRevoke[nodeID]
	return l.revoked[nodeID] || deferred
}

func (l *Ledger) appendSingleLeaseRevocationLocked(leaseNodeID, leaseID, reason string) error {
	n, ok := l.nodes[leaseNodeID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrNodeNotFound, leaseNodeID)
	}
	if l.revoked[leaseNodeID] {
		delete(l.deferredRevoke, leaseNodeID)
		return nil
	}
	if leaseID == "" {
		leaseID = n.Label
	}
	revNode, err := l.addNodeLocked(NodeQuery, "revoke:"+leaseID, []string{leaseNodeID}, map[string]string{
		"action":   "lease_revocation",
		"lease_id": leaseID,
		"reason":   reason,
	})
	if err != nil {
		return err
	}
	if _, err := l.addEdgeLocked(leaseNodeID, revNode.ID, EdgeRevokedBy, map[string]string{
		"reason":   reason,
		"lease_id": leaseID,
	}); err != nil {
		return err
	}
	delete(l.deferredRevoke, leaseNodeID)
	return nil
}

func (l *Ledger) releasePendingRevokeLocked(leaseNodeID string) error {
	l.pendingRevoke[leaseNodeID]--
	if l.pendingRevoke[leaseNodeID] > 0 {
		return nil
	}
	delete(l.pendingRevoke, leaseNodeID)
	if l.revoked[leaseNodeID] {
		delete(l.deferredRevoke, leaseNodeID)
		return nil
	}
	if def, ok := l.deferredRevoke[leaseNodeID]; ok {
		return l.appendSingleLeaseRevocationLocked(leaseNodeID, def.leaseID, def.reason)
	}
	return nil
}

func (l *Ledger) flushDeferredRevokesLocked() error {
	if len(l.deferredRevoke) == 0 {
		return nil
	}
	keys := make([]string, 0, len(l.deferredRevoke))
	for nodeID := range l.deferredRevoke {
		keys = append(keys, nodeID)
	}
	slices.Sort(keys)
	for _, nodeID := range keys {
		d := l.deferredRevoke[nodeID]
		if !l.revoked[nodeID] {
			if err := l.appendSingleLeaseRevocationLocked(nodeID, d.leaseID, d.reason); err != nil {
				return err
			}
		}
		delete(l.deferredRevoke, nodeID)
	}
	return nil
}

// RecordLeaseRevocation appends a single-lease revocation event node and REVOKED_BY edge if
// leaseNodeID is not already revoked. If leaseNodeID is currently inside a RevokeBlastRadius
// batch, the revocation is recorded in deferredRevoke and flushed automatically if the batch fails.
func (l *Ledger) RecordLeaseRevocation(leaseNodeID, leaseID, reason string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	n, ok := l.nodes[leaseNodeID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrNodeNotFound, leaseNodeID)
	}
	if l.revoked[leaseNodeID] {
		return nil
	}
	if leaseID == "" {
		leaseID = n.Label
	}
	if l.pendingRevoke[leaseNodeID] > 0 {
		if _, exists := l.deferredRevoke[leaseNodeID]; !exists {
			l.deferredRevoke[leaseNodeID] = deferredRevoke{leaseID: leaseID, reason: reason}
		}
		return nil
	}
	return l.appendSingleLeaseRevocationLocked(leaseNodeID, leaseID, reason)
}

// GetOrCreateSink returns an existing Sink node with the given label, or creates one atomically.
func (l *Ledger) GetOrCreateSink(label string, meta map[string]string) (Node, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if id, ok := l.sinks[label]; ok {
		if n, exists := l.nodes[id]; exists && n.Type == NodeSink && n.Label == label {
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

// HeadHash returns the hash of the latest entry in the append-only ledger chain.
func (l *Ledger) HeadHash() string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.headHash
}

// EntryCount returns the total number of chained entries (nodes + edges).
func (l *Ledger) EntryCount() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.seq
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

// VerifyIntegrity recomputes all content-addressed hashes, verifies the strictly
// sequential append-only hash chain (Seq 1..N, PrevHash links, HeadHash, monotonic
// Node/Edge array order, causal parent/endpoint Seq bounds, and revoked-map consistency),
// and checks DAG acyclicity.
func (l *Ledger) VerifyIntegrity() error {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if len(l.order) != len(l.nodes) {
		return fmt.Errorf("%w: node order length mismatch (have %d, expected %d)", ErrTamperDetected, len(l.order), len(l.nodes))
	}
	total := uint64(len(l.nodes) + len(l.edges))
	if total != l.seq {
		return fmt.Errorf("%w: entry count mismatch (have %d, expected %d)", ErrTamperDetected, total, l.seq)
	}
	if l.seq == 0 {
		if l.headHash != "" || len(l.revoked) != 0 {
			return fmt.Errorf("%w: empty ledger has non-empty state", ErrTamperDetected)
		}
		return nil
	}

	var prevNodeSeq uint64
	for _, id := range l.order {
		n, ok := l.nodes[id]
		if !ok {
			return fmt.Errorf("%w: order references unknown node %s", ErrTamperDetected, id)
		}
		if n.Seq <= prevNodeSeq {
			return fmt.Errorf("%w: node array out of monotonic seq order (%d after %d)", ErrTamperDetected, n.Seq, prevNodeSeq)
		}
		prevNodeSeq = n.Seq
	}

	type chainEntry struct {
		id       string
		prevHash string
		present  bool
	}
	chain := make([]chainEntry, l.seq)

	for mapKey, n := range l.nodes {
		if n.Seq == 0 || n.Seq > l.seq {
			return fmt.Errorf("%w: node %s has out-of-range seq %d", ErrTamperDetected, mapKey, n.Seq)
		}
		if chain[n.Seq-1].present {
			return fmt.Errorf("%w: duplicate seq %d", ErrTamperDetected, n.Seq)
		}
		expected := hashCanonical(nodeHashPayload{
			Seq:          n.Seq,
			PrevHash:     n.PrevHash,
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
			parent, ok := l.nodes[p]
			if !ok {
				return fmt.Errorf("%w: node %s missing parent %s", ErrTamperDetected, n.ID, p)
			}
			if parent.Seq >= n.Seq {
				return fmt.Errorf("%w: node %s parent %s violates causal seq (%d >= %d)", ErrTamperDetected, n.ID, p, parent.Seq, n.Seq)
			}
		}
		chain[n.Seq-1] = chainEntry{id: n.ID, prevHash: n.PrevHash, present: true}
	}

	// Verify edges, monotonic edge order, revoked-set parity, and detect cycles via Kahn's topological sort.
	inDegree := make(map[string]int, len(l.nodes))
	adj := make(map[string][]string, len(l.nodes))
	for id := range l.nodes {
		inDegree[id] = 0
	}
	expectedRevoked := make(map[string]bool)
	var prevEdgeSeq uint64

	for _, e := range l.edges {
		if e.Seq == 0 || e.Seq > l.seq {
			return fmt.Errorf("%w: edge %s has out-of-range seq %d", ErrTamperDetected, e.ID, e.Seq)
		}
		if e.Seq <= prevEdgeSeq {
			return fmt.Errorf("%w: edge array out of monotonic seq order (%d after %d)", ErrTamperDetected, e.Seq, prevEdgeSeq)
		}
		prevEdgeSeq = e.Seq
		if chain[e.Seq-1].present {
			return fmt.Errorf("%w: duplicate seq %d", ErrTamperDetected, e.Seq)
		}
		expected := hashCanonical(edgeHashPayload{
			Seq:       e.Seq,
			PrevHash:  e.PrevHash,
			From:      e.From,
			To:        e.To,
			Type:      e.Type,
			Timestamp: e.Timestamp,
			Metadata:  e.Metadata,
		})
		if e.ID != expected {
			return fmt.Errorf("%w: edge %s hash mismatch (expected %s)", ErrTamperDetected, e.ID, expected)
		}
		fromNode, ok := l.nodes[e.From]
		if !ok {
			return fmt.Errorf("%w: edge %s missing from node %s", ErrTamperDetected, e.ID, e.From)
		}
		toNode, ok := l.nodes[e.To]
		if !ok {
			return fmt.Errorf("%w: edge %s missing to node %s", ErrTamperDetected, e.ID, e.To)
		}
		if fromNode.Seq >= e.Seq || toNode.Seq >= e.Seq {
			return fmt.Errorf("%w: edge %s endpoints violate causal seq", ErrTamperDetected, e.ID)
		}
		if e.Type == EdgeRevokedBy {
			expectedRevoked[e.From] = true
		}
		chain[e.Seq-1] = chainEntry{id: e.ID, prevHash: e.PrevHash, present: true}
		adj[e.From] = append(adj[e.From], e.To)
		inDegree[e.To]++
	}

	if len(expectedRevoked) != len(l.revoked) {
		return fmt.Errorf("%w: revoked index mismatch (have %d, expected %d)", ErrTamperDetected, len(l.revoked), len(expectedRevoked))
	}
	for id := range expectedRevoked {
		if !l.revoked[id] {
			return fmt.Errorf("%w: revoked lease node %s missing from revoked index", ErrTamperDetected, id)
		}
	}

	// Verify contiguous append-only hash chain 1..N and final HeadHash commitment.
	for i := uint64(0); i < l.seq; i++ {
		if !chain[i].present {
			return fmt.Errorf("%w: missing seq %d in chain", ErrTamperDetected, i+1)
		}
		wantPrev := GenesisHash
		if i > 0 {
			wantPrev = chain[i-1].id
		}
		if chain[i].prevHash != wantPrev {
			return fmt.Errorf("%w: seq %d prev_hash mismatch (got %s, want %s)", ErrTamperDetected, i+1, chain[i].prevHash, wantPrev)
		}
	}
	if chain[l.seq-1].id != l.headHash {
		return fmt.Errorf("%w: head hash mismatch (got %s, want %s)", ErrTamperDetected, chain[l.seq-1].id, l.headHash)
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
			_, deferred := l.deferredRevoke[id]
			if l.revoked[id] || deferred {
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
		l.mu.Lock()
		l.pendingRevoke[leaseNode.ID]++
		l.mu.Unlock()

		if revokeFn != nil {
			if err := revokeFn(leaseID); err != nil {
				errs = append(errs, fmt.Errorf("revoke lease %s: %w", leaseID, err))
				l.mu.Lock()
				if fErr := l.releasePendingRevokeLocked(leaseNode.ID); fErr != nil {
					errs = append(errs, fErr)
				}
				l.mu.Unlock()
				continue
			}
		}
		succeeded = append(succeeded, revokedEntry{nodeID: leaseNode.ID, leaseID: leaseID})
		parentIDs = append(parentIDs, leaseNode.ID)
	}

	if len(succeeded) == 0 {
		return rep, errors.Join(errs...)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	var (
		needBatch      []revokedEntry
		batchParentIDs []string
	)
	for _, s := range succeeded {
		if l.revoked[s.nodeID] {
			delete(l.deferredRevoke, s.nodeID)
			rep.RevokedLeaseIDs = append(rep.RevokedLeaseIDs, s.leaseID)
			if fErr := l.releasePendingRevokeLocked(s.nodeID); fErr != nil {
				errs = append(errs, fErr)
			}
			continue
		}
		needBatch = append(needBatch, s)
		batchParentIDs = append(batchParentIDs, s.nodeID)
	}
	if len(needBatch) == 0 {
		return rep, errors.Join(errs...)
	}

	revNode, err := l.addNodeLocked(NodeQuery, "revoke:"+sinkOrSessionID, batchParentIDs, map[string]string{
		"action": "blast_radius_revocation",
		"target": sinkOrSessionID,
		"reason": reason,
	})
	if err != nil {
		errs = append(errs, err)
		for _, s := range needBatch {
			if fErr := l.releasePendingRevokeLocked(s.nodeID); fErr != nil {
				errs = append(errs, fErr)
			}
		}
		return rep, errors.Join(errs...)
	}
	rep.RevocationNodeID = revNode.ID

	for _, s := range needBatch {
		if _, err := l.addEdgeLocked(s.nodeID, revNode.ID, EdgeRevokedBy, map[string]string{
			"reason":   reason,
			"lease_id": s.leaseID,
		}); err != nil {
			errs = append(errs, err)
		} else {
			delete(l.deferredRevoke, s.nodeID)
			rep.RevokedLeaseIDs = append(rep.RevokedLeaseIDs, s.leaseID)
		}
		if fErr := l.releasePendingRevokeLocked(s.nodeID); fErr != nil {
			errs = append(errs, fErr)
		}
	}
	return rep, errors.Join(errs...)
}

// Snapshot is the JSON-serializable representation of a provenance DAG.
type Snapshot struct {
	HeadHash   string `json:"head_hash"`
	EntryCount uint64 `json:"entry_count"`
	Nodes      []Node `json:"nodes"`
	Edges      []Edge `json:"edges"`
}

// ExportJSON flushes any committed deferred revocations and serializes the ledger DAG to JSON.
func (l *Ledger) ExportJSON() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := l.flushDeferredRevokesLocked(); err != nil {
		return nil, err
	}

	snap := Snapshot{
		HeadHash:   l.headHash,
		EntryCount: l.seq,
		Nodes:      make([]Node, 0, len(l.order)),
		Edges:      make([]Edge, 0, len(l.edges)),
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
// NOTE: Keyless ImportJSON verifies internal SHA-256 chain consistency against the snapshot's
// own head_hash/entry_count; to defeat whole-chain rewrite or tail truncation by an untrusted
// storage attacker, use ImportVerifiedJSON or ImportVerifiedAdvanceJSON with a SignedCheckpoint.
func ImportJSON(data []byte) (*Ledger, error) {
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("ledger: decode snapshot: %w", err)
	}
	l := New()
	l.headHash = snap.HeadHash
	l.seq = snap.EntryCount
	for i := range snap.Nodes {
		n := cloneNode(&snap.Nodes[i])
		if _, dup := l.nodes[n.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate node %s", ErrTamperDetected, n.ID)
		}
		l.nodes[n.ID] = &n
		l.order = append(l.order, n.ID)
		if n.Type == NodeSink {
			if _, exists := l.sinks[n.Label]; !exists {
				l.sinks[n.Label] = n.ID
			}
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
	}
	if err := l.VerifyIntegrity(); err != nil {
		return nil, err
	}
	return l, nil
}

func validCheckpointHead(seq uint64, headHash string) bool {
	if seq == 0 {
		return headHash == ""
	}
	if len(headHash) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(headHash); i++ {
		b := headHash[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func checkpointSigningMessage(seq uint64, headHash string) []byte {
	return []byte(fmt.Sprintf("agent-sec.ledger.checkpoint.v1\x00%d\x00%d:%s", seq, len(headHash), headHash))
}

// SignCheckpoint flushes any committed deferred revocations and signs the ledger's
// current (Seq, HeadHash) state with an Ed25519 private key.
func (l *Ledger) SignCheckpoint(priv ed25519.PrivateKey) (SignedCheckpoint, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedCheckpoint{}, errors.New("ledger: invalid Ed25519 private key length")
	}
	l.mu.Lock()
	if err := l.flushDeferredRevokesLocked(); err != nil {
		l.mu.Unlock()
		return SignedCheckpoint{}, err
	}
	seq := l.seq
	head := l.headHash
	l.mu.Unlock()

	if !validCheckpointHead(seq, head) {
		return SignedCheckpoint{}, fmt.Errorf("%w: malformed ledger head seq=%d head=%q", ErrTamperDetected, seq, head)
	}

	sig := ed25519.Sign(priv, checkpointSigningMessage(seq, head))
	return SignedCheckpoint{
		Seq:      seq,
		HeadHash: head,
		Sig:      base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}

// VerifyCheckpointSignature verifies a SignedCheckpoint against a pinned Ed25519 public key.
func VerifyCheckpointSignature(cp SignedCheckpoint, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid Ed25519 public key length", ErrTamperDetected)
	}
	if !validCheckpointHead(cp.Seq, cp.HeadHash) {
		return fmt.Errorf("%w: malformed checkpoint seq=%d head=%q", ErrTamperDetected, cp.Seq, cp.HeadHash)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(cp.Sig)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed checkpoint signature", ErrTamperDetected)
	}
	if !ed25519.Verify(pub, checkpointSigningMessage(cp.Seq, cp.HeadHash), sigBytes) {
		return fmt.Errorf("%w: checkpoint Ed25519 signature verification failed", ErrTamperDetected)
	}
	return nil
}

// EntryHashAt returns the content hash of the entry at 1-indexed sequence seq (or "" for seq == 0).
func (l *Ledger) EntryHashAt(seq uint64) (string, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if seq == 0 {
		return "", true
	}
	if seq > l.seq {
		return "", false
	}
	for _, n := range l.nodes {
		if n.Seq == seq {
			return n.ID, true
		}
	}
	for _, e := range l.edges {
		if e.Seq == seq {
			return e.ID, true
		}
	}
	return "", false
}

// VerifyAgainstCheckpoint verifies the checkpoint's Ed25519 signature, runs full VerifyIntegrity(),
// and enforces exact commitment (l.EntryCount() == cp.Seq && l.HeadHash() == cp.HeadHash).
func (l *Ledger) VerifyAgainstCheckpoint(cp SignedCheckpoint, pub ed25519.PublicKey) error {
	if err := VerifyCheckpointSignature(cp, pub); err != nil {
		return err
	}
	if err := l.VerifyIntegrity(); err != nil {
		return err
	}
	l.mu.RLock()
	seq := l.seq
	head := l.headHash
	l.mu.RUnlock()

	if seq < cp.Seq {
		return fmt.Errorf("%w: tail truncation / rollback detected (have seq %d, checkpoint seq %d)", ErrTamperDetected, seq, cp.Seq)
	}
	if seq > cp.Seq {
		return fmt.Errorf("%w: uncommitted trailing entries (have seq %d, checkpoint seq %d)", ErrTamperDetected, seq, cp.Seq)
	}
	if head != cp.HeadHash {
		return fmt.Errorf("%w: head hash mismatch against signed checkpoint (got %s, want %s)", ErrTamperDetected, head, cp.HeadHash)
	}
	return nil
}

// VerifyTrustedPrefix verifies that the ledger matches latest under pub AND monotonically
// extends an earlier pinned checkpoint trustedPrefix (preventing rollback and split-view forks).
func (l *Ledger) VerifyTrustedPrefix(trustedPrefix, latest SignedCheckpoint, pub ed25519.PublicKey) error {
	if err := VerifyCheckpointSignature(trustedPrefix, pub); err != nil {
		return err
	}
	if err := l.VerifyAgainstCheckpoint(latest, pub); err != nil {
		return err
	}
	if latest.Seq < trustedPrefix.Seq {
		return fmt.Errorf("%w: checkpoint rollback detected (latest seq %d < pinned seq %d)", ErrTamperDetected, latest.Seq, trustedPrefix.Seq)
	}
	gotPrefix, ok := l.EntryHashAt(trustedPrefix.Seq)
	if !ok || gotPrefix != trustedPrefix.HeadHash {
		return fmt.Errorf("%w: prefix divergence at seq %d (got %s, want %s)", ErrTamperDetected, trustedPrefix.Seq, gotPrefix, trustedPrefix.HeadHash)
	}
	return nil
}

// ImportVerifiedJSON imports a JSON snapshot and verifies it against a pinned Ed25519 SignedCheckpoint.
func ImportVerifiedJSON(data []byte, cp SignedCheckpoint, pub ed25519.PublicKey) (*Ledger, error) {
	if err := VerifyCheckpointSignature(cp, pub); err != nil {
		return nil, err
	}
	l, err := ImportJSON(data)
	if err != nil {
		return nil, err
	}
	if err := l.VerifyAgainstCheckpoint(cp, pub); err != nil {
		return nil, err
	}
	return l, nil
}

// ImportVerifiedAdvanceJSON imports a JSON snapshot and verifies both latest SignedCheckpoint
// commitment and monotonic prefix inclusion of trustedPrefix.
func ImportVerifiedAdvanceJSON(data []byte, trustedPrefix, latest SignedCheckpoint, pub ed25519.PublicKey) (*Ledger, error) {
	l, err := ImportVerifiedJSON(data, latest, pub)
	if err != nil {
		return nil, err
	}
	if err := l.VerifyTrustedPrefix(trustedPrefix, latest, pub); err != nil {
		return nil, err
	}
	return l, nil
}


