package ledger

import (
	"errors"
	"testing"
)

func TestDAGTracingAndIntegrity(t *testing.T) {
	l := New()

	asset, err := l.AddNode(NodeDataAsset, "passport_record", nil, map[string]string{"owner": "alice"})
	if err != nil {
		t.Fatalf("AddNode asset: %v", err)
	}
	query, err := l.AddNode(NodeQuery, "age >= 21", []string{asset.ID}, map[string]string{"entropy_bits": "1.00"})
	if err != nil {
		t.Fatalf("AddNode query: %v", err)
	}
	if _, err := l.AddEdge(asset.ID, query.ID, EdgeReadBy, nil); err != nil {
		t.Fatalf("AddEdge READ_BY: %v", err)
	}
	cred, err := l.AddNode(NodeCredential, "sd-jwt:alice", []string{query.ID}, nil)
	if err != nil {
		t.Fatalf("AddNode cred: %v", err)
	}
	if _, err := l.AddEdge(query.ID, cred.ID, EdgeComputedBy, nil); err != nil {
		t.Fatalf("AddEdge COMPUTED_BY: %v", err)
	}
	lease, err := l.AddNode(NodeLease, "lease_1", []string{cred.ID}, map[string]string{
		"lease_id":    "lease_1",
		"target_sink": "airline.com",
		"session_id":  "sess_42",
	})
	if err != nil {
		t.Fatalf("AddNode lease: %v", err)
	}
	if _, err := l.AddEdge(cred.ID, lease.ID, EdgeComputedBy, nil); err != nil {
		t.Fatalf("AddEdge cred->lease: %v", err)
	}
	sink, err := l.GetOrCreateSink("airline.com", nil)
	if err != nil {
		t.Fatalf("GetOrCreateSink: %v", err)
	}
	if _, err := l.AddEdge(lease.ID, sink.ID, EdgeDisclosedTo, map[string]string{"claims": "age_over_21"}); err != nil {
		t.Fatalf("AddEdge DISCLOSED_TO: %v", err)
	}

	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity on valid DAG: %v", err)
	}

	// Cycle rejection at insertion time.
	if _, err := l.AddEdge(sink.ID, asset.ID, EdgeReadBy, nil); !errors.Is(err, ErrCycleDetected) {
		t.Fatalf("expected ErrCycleDetected, got %v", err)
	}

	// ForwardTrace from asset must reach sink (5 nodes, 4 edges).
	fwd := l.ForwardTrace(asset.ID)
	if len(fwd.Nodes) != 5 || len(fwd.Edges) != 4 {
		t.Fatalf("ForwardTrace got %d nodes, %d edges; want 5, 4", len(fwd.Nodes), len(fwd.Edges))
	}

	// BackwardTrace from sink must trace back to passport_record.
	bwd := l.BackwardTrace(sink.ID)
	if len(bwd.Nodes) != 5 || len(bwd.Edges) != 4 {
		t.Fatalf("BackwardTrace got %d nodes, %d edges; want 5, 4", len(bwd.Nodes), len(bwd.Edges))
	}
	foundAsset := false
	for _, n := range bwd.Nodes {
		if n.ID == asset.ID {
			foundAsset = true
		}
	}
	if !foundAsset {
		t.Fatalf("BackwardTrace did not include originating asset %s", asset.ID)
	}
}

func TestTamperDetection(t *testing.T) {
	makeLedger := func() (*Ledger, Node, Node) {
		l := New()
		a, _ := l.AddNode(NodeDataAsset, "income_record", nil, map[string]string{"owner": "bob"})
		q, _ := l.AddNode(NodeQuery, "income > 150000", []string{a.ID}, map[string]string{"entropy_bits": "1.00"})
		_, _ = l.AddEdge(a.ID, q.ID, EdgeReadBy, map[string]string{"k": "v"})
		return l, a, q
	}

	t.Run("tamper node metadata", func(t *testing.T) {
		l, a, _ := makeLedger()
		l.nodes[a.ID].Metadata["owner"] = "mallory"
		if err := l.VerifyIntegrity(); !errors.Is(err, ErrTamperDetected) {
			t.Fatalf("expected ErrTamperDetected, got %v", err)
		}
	})

	t.Run("tamper node label", func(t *testing.T) {
		l, _, q := makeLedger()
		l.nodes[q.ID].Label = "income > 0"
		if err := l.VerifyIntegrity(); !errors.Is(err, ErrTamperDetected) {
			t.Fatalf("expected ErrTamperDetected, got %v", err)
		}
	})

	t.Run("tamper edge metadata", func(t *testing.T) {
		l, _, _ := makeLedger()
		l.edges[0].Metadata["k"] = "tampered"
		if err := l.VerifyIntegrity(); !errors.Is(err, ErrTamperDetected) {
			t.Fatalf("expected ErrTamperDetected, got %v", err)
		}
	})
}

func TestBlastRadiusAndRevocation(t *testing.T) {
	l := New()

	a1, _ := l.AddNode(NodeDataAsset, "passport", nil, nil)
	a2, _ := l.AddNode(NodeDataAsset, "tax_return", nil, nil)
	c1, _ := l.AddNode(NodeCredential, "cred1", []string{a1.ID}, nil)
	c2, _ := l.AddNode(NodeCredential, "cred2", []string{a2.ID}, nil)
	_, _ = l.AddEdge(a1.ID, c1.ID, EdgeComputedBy, nil)
	_, _ = l.AddEdge(a2.ID, c2.ID, EdgeComputedBy, nil)

	// Lease 1 redeemed at compromised MCP sink.
	l1, _ := l.AddNode(NodeLease, "lease_redeemed", []string{c1.ID}, map[string]string{
		"lease_id":    "lease_redeemed",
		"target_sink": "mcp://compromised",
	})
	_, _ = l.AddEdge(c1.ID, l1.ID, EdgeComputedBy, nil)
	sink, _ := l.GetOrCreateSink("mcp://compromised", nil)
	_, _ = l.AddEdge(l1.ID, sink.ID, EdgeDisclosedTo, nil)

	// Lease 2 issued for compromised sink but not yet redeemed.
	l2, _ := l.AddNode(NodeLease, "lease_pending", []string{c2.ID}, map[string]string{
		"lease_id":    "lease_pending",
		"target_sink": "mcp://compromised",
	})
	_, _ = l.AddEdge(c2.ID, l2.ID, EdgeComputedBy, nil)

	// Unrelated lease for benign sink.
	l3, _ := l.AddNode(NodeLease, "lease_safe", []string{c1.ID}, map[string]string{
		"lease_id":    "lease_safe",
		"target_sink": "airline.com",
	})
	_, _ = l.AddEdge(c1.ID, l3.ID, EdgeComputedBy, nil)

	br := l.BlastRadius("mcp://compromised")
	if len(br.Assets) != 2 {
		t.Fatalf("expected 2 affected assets, got %d", len(br.Assets))
	}
	if len(br.ActiveLeases) != 2 {
		t.Fatalf("expected 2 active leases in blast radius, got %d", len(br.ActiveLeases))
	}

	revoked := map[string]bool{}
	rep, err := l.RevokeBlastRadius("mcp://compromised", "sink key leaked", func(leaseID string) error {
		revoked[leaseID] = true
		return nil
	})
	if err != nil {
		t.Fatalf("RevokeBlastRadius: %v", err)
	}
	if len(rep.RevokedLeaseIDs) != 2 || !revoked["lease_redeemed"] || !revoked["lease_pending"] || revoked["lease_safe"] {
		t.Fatalf("unexpected revoked set: %+v", revoked)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity after revocation: %v", err)
	}

	brAfter := l.BlastRadius("mcp://compromised")
	if len(brAfter.ActiveLeases) != 0 || len(brAfter.RevokedLeases) != 2 {
		t.Fatalf("expected 0 active / 2 revoked leases after revocation, got %d / %d",
			len(brAfter.ActiveLeases), len(brAfter.RevokedLeases))
	}
}

func TestSnapshotRoundtripAndTamper(t *testing.T) {
	l := New()
	a, _ := l.AddNode(NodeDataAsset, "passport", nil, map[string]string{"owner": "alice"})
	q, _ := l.AddNode(NodeQuery, "age >= 21", []string{a.ID}, nil)
	_, _ = l.AddEdge(a.ID, q.ID, EdgeReadBy, nil)

	raw, err := l.ExportJSON()
	if err != nil {
		t.Fatalf("ExportJSON: %v", err)
	}
	restored, err := ImportJSON(raw)
	if err != nil {
		t.Fatalf("ImportJSON valid: %v", err)
	}
	if restored.NodeCount() != 2 || restored.EdgeCount() != 1 {
		t.Fatalf("unexpected restored counts: %d nodes, %d edges", restored.NodeCount(), restored.EdgeCount())
	}
}

