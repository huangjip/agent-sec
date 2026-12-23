package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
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

	// Tampered node label rejected.
	var snap Snapshot
	_ = json.Unmarshal(raw, &snap)
	snap.Nodes[0].Label = "forged"
	tampered, _ := json.Marshal(snap)
	if _, err := ImportJSON(tampered); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("expected ErrTamperDetected on tampered snapshot, got %v", err)
	}

	// Duplicate edge ID rejected.
	var dupSnap Snapshot
	_ = json.Unmarshal(raw, &dupSnap)
	dupSnap.Edges = append(dupSnap.Edges, dupSnap.Edges[0])
	dupBytes, _ := json.Marshal(dupSnap)
	if _, err := ImportJSON(dupBytes); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("expected ErrTamperDetected on duplicate edge, got %v", err)
	}
}

func TestEmptyBlastRadiusTarget(t *testing.T) {
	l := New()
	a, _ := l.AddNode(NodeDataAsset, "passport", nil, nil)
	l1, _ := l.AddNode(NodeLease, "lease_1", []string{a.ID}, map[string]string{
		"lease_id":    "lease_1",
		"target_sink": "airline.com",
	})
	_, _ = l.AddEdge(a.ID, l1.ID, EdgeComputedBy, nil)

	br := l.BlastRadius("")
	if len(br.MatchedNodes) != 0 || len(br.ActiveLeases) != 0 || len(br.Assets) != 0 {
		t.Fatalf("expected empty BlastRadius for empty target, got %+v", br)
	}
	if _, err := l.RevokeBlastRadius("", "oops", nil); err == nil {
		t.Fatalf("expected error from RevokeBlastRadius with empty target")
	}
}

func TestConcurrentGetOrCreateSink(t *testing.T) {
	l := New()
	const workers = 32
	ids := make([]string, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			n, err := l.GetOrCreateSink("shared-sink.example.com", nil)
			if err != nil {
				t.Errorf("GetOrCreateSink: %v", err)
				return
			}
			ids[idx] = n.ID
		}(i)
	}
	wg.Wait()

	if l.NodeCount() != 1 {
		t.Fatalf("expected exactly 1 sink node under concurrency, got %d", l.NodeCount())
	}
	for i := 1; i < workers; i++ {
		if ids[i] != ids[0] {
			t.Fatalf("mismatched sink IDs: %s vs %s", ids[i], ids[0])
		}
	}
}

func TestPartialBlastRadiusRevocation(t *testing.T) {
	l := New()
	a, _ := l.AddNode(NodeDataAsset, "income", nil, nil)
	l1, _ := l.AddNode(NodeLease, "lease_fail", []string{a.ID}, map[string]string{
		"lease_id":    "lease_fail",
		"target_sink": "mcp://flaky",
	})
	l2, _ := l.AddNode(NodeLease, "lease_ok", []string{a.ID}, map[string]string{
		"lease_id":    "lease_ok",
		"target_sink": "mcp://flaky",
	})
	_, _ = l.AddEdge(a.ID, l1.ID, EdgeComputedBy, nil)
	_, _ = l.AddEdge(a.ID, l2.ID, EdgeComputedBy, nil)

	sentinel := errors.New("backend timeout")
	rep, err := l.RevokeBlastRadius("mcp://flaky", "compromised", func(leaseID string) error {
		if leaseID == "lease_fail" {
			return sentinel
		}
		return nil
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected joined error wrapping sentinel, got %v", err)
	}
	if len(rep.RevokedLeaseIDs) != 1 || rep.RevokedLeaseIDs[0] != "lease_ok" {
		t.Fatalf("expected only lease_ok revoked, got %+v", rep.RevokedLeaseIDs)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity after partial revocation: %v", err)
	}
	br := l.BlastRadius("mcp://flaky")
	if len(br.ActiveLeases) != 1 || br.ActiveLeases[0].Metadata["lease_id"] != "lease_fail" {
		t.Fatalf("expected lease_fail to remain active, got %+v", br.ActiveLeases)
	}
	if len(br.RevokedLeases) != 1 || br.RevokedLeases[0].Metadata["lease_id"] != "lease_ok" {
		t.Fatalf("expected lease_ok to be revoked, got %+v", br.RevokedLeases)
	}
}

func TestEdgeDeletionTamperDetection(t *testing.T) {
	buildRevokedLedger := func(appendAfter bool) (*Ledger, string) {
		l := New()
		a, _ := l.AddNode(NodeDataAsset, "passport", nil, nil)
		lease, _ := l.AddNode(NodeLease, "lease_1", []string{a.ID}, map[string]string{
			"lease_id":    "lease_1",
			"target_sink": "mcp://compromised",
		})
		_, _ = l.AddEdge(a.ID, lease.ID, EdgeComputedBy, nil)
		if _, err := l.RevokeBlastRadius("mcp://compromised", "compromised", nil); err != nil {
			t.Fatalf("RevokeBlastRadius: %v", err)
		}
		var revokedEdgeID string
		for _, e := range l.edges {
			if e.Type == EdgeRevokedBy {
				revokedEdgeID = e.ID
				break
			}
		}
		if appendAfter {
			// Append another node after revocation so REVOKED_BY is mid-chain.
			_, _ = l.AddNode(NodeDataAsset, "later_asset", nil, nil)
		}
		return l, revokedEdgeID
	}

	for _, tc := range []struct {
		name        string
		appendAfter bool
	}{
		{"tail REVOKED_BY edge deletion", false},
		{"mid-chain REVOKED_BY edge deletion", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, revEdgeID := buildRevokedLedger(tc.appendAfter)
			if err := l.VerifyIntegrity(); err != nil {
				t.Fatalf("baseline VerifyIntegrity: %v", err)
			}

			// 1. Snapshot tamper: delete the REVOKED_BY edge and ImportJSON.
			raw, err := l.ExportJSON()
			if err != nil {
				t.Fatalf("ExportJSON: %v", err)
			}
			var snap Snapshot
			if err := json.Unmarshal(raw, &snap); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			filtered := make([]Edge, 0, len(snap.Edges)-1)
			for _, e := range snap.Edges {
				if e.ID != revEdgeID {
					filtered = append(filtered, e)
				}
			}
			if len(filtered) != len(snap.Edges)-1 {
				t.Fatalf("failed to find REVOKED_BY edge in snapshot")
			}
			snap.Edges = filtered
			tampered, _ := json.Marshal(snap)
			if _, err := ImportJSON(tampered); !errors.Is(err, ErrTamperDetected) {
				t.Fatalf("ImportJSON with deleted edge: expected ErrTamperDetected, got %v", err)
			}

			// Even if attacker decrements EntryCount on a mid-chain deletion, PrevHash/Seq gap catches it.
			if tc.appendAfter {
				snap.EntryCount--
				tampered2, _ := json.Marshal(snap)
				if _, err := ImportJSON(tampered2); !errors.Is(err, ErrTamperDetected) {
					t.Fatalf("ImportJSON with adjusted EntryCount on mid-chain deletion: expected ErrTamperDetected, got %v", err)
				}
			}

			// 2. Direct in-memory tamper: delete the REVOKED_BY edge and call VerifyIntegrity().
			memFiltered := make([]*Edge, 0, len(l.edges)-1)
			for _, e := range l.edges {
				if e.ID != revEdgeID {
					memFiltered = append(memFiltered, e)
				}
			}
			l.edges = memFiltered
			if err := l.VerifyIntegrity(); !errors.Is(err, ErrTamperDetected) {
				t.Fatalf("in-memory VerifyIntegrity with deleted edge: expected ErrTamperDetected, got %v", err)
			}
		})
	}
}

func TestSignedCheckpointAndEquivalenceClassTamperClosure(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)

	l := New()
	a, _ := l.AddNode(NodeDataAsset, "passport", nil, map[string]string{"owner": "alice"})
	lease, _ := l.AddNode(NodeLease, "lease_1", []string{a.ID}, map[string]string{
		"lease_id":    "lease_1",
		"target_sink": "mcp://compromised",
	})
	_, _ = l.AddEdge(a.ID, lease.ID, EdgeComputedBy, nil)

	// Checkpoint CP1 BEFORE revocation (Seq == 3).
	cpBeforeRevoke, err := l.SignCheckpoint(priv)
	if err != nil {
		t.Fatalf("SignCheckpoint before revoke: %v", err)
	}
	rawBeforeRevoke, _ := l.ExportJSON()

	// Now revoke the lease (appends revocation node Seq=4 + REVOKED_BY edge Seq=5) and sign CP2.
	if _, err := l.RevokeBlastRadius("mcp://compromised", "compromised", nil); err != nil {
		t.Fatalf("RevokeBlastRadius: %v", err)
	}
	cpAfterRevoke, err := l.SignCheckpoint(priv)
	if err != nil {
		t.Fatalf("SignCheckpoint after revoke: %v", err)
	}
	rawAfterRevoke, _ := l.ExportJSON()

	// 0. Valid ImportVerifiedJSON and ImportVerifiedAdvanceJSON pass.
	verified, err := ImportVerifiedJSON(rawAfterRevoke, cpAfterRevoke, pub)
	if err != nil || verified.EntryCount() != 5 {
		t.Fatalf("ImportVerifiedJSON valid failed: %v", err)
	}
	advanced, err := ImportVerifiedAdvanceJSON(rawAfterRevoke, cpBeforeRevoke, cpAfterRevoke, pub)
	if err != nil || advanced.EntryCount() != 5 {
		t.Fatalf("ImportVerifiedAdvanceJSON valid failed: %v", err)
	}

	// 1. Whole-chain rewrite attack (attacker builds a brand-new internally consistent chain
	// omitting REVOKED_BY, with valid keyless HeadHash/EntryCount). Keyless ImportJSON accepts it,
	// whereas ImportVerifiedJSON MUST reject it with ErrTamperDetected!
	forgedLedger := New()
	fa, _ := forgedLedger.AddNode(NodeDataAsset, "passport", nil, map[string]string{"owner": "mallory"})
	fl, _ := forgedLedger.AddNode(NodeLease, "lease_1", []string{fa.ID}, map[string]string{
		"lease_id":    "lease_1",
		"target_sink": "mcp://compromised",
	})
	_, _ = forgedLedger.AddEdge(fa.ID, fl.ID, EdgeComputedBy, nil)
	_, _ = forgedLedger.AddNode(NodeDataAsset, "filler_4", nil, nil)
	_, _ = forgedLedger.AddNode(NodeDataAsset, "filler_5", nil, nil)
	forgedRaw, _ := forgedLedger.ExportJSON()
	if _, err := ImportVerifiedJSON(forgedRaw, cpAfterRevoke, pub); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("whole-chain rewrite bypassed ImportVerifiedJSON: %v", err)
	}

	// 2. Tail truncation attack (strip REVOKED_BY + revocation node and rewrite HeadHash & EntryCount
	// to Seq=3 pre-revocation snapshot) against pinned cpAfterRevoke.
	if _, err := ImportVerifiedJSON(rawBeforeRevoke, cpAfterRevoke, pub); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("tail truncation bypassed ImportVerifiedJSON: %v", err)
	}

	// 3. Rollback attack: attacker replays genuinely signed older checkpoint cpBeforeRevoke + rawBeforeRevoke
	// against verifier holding watermark cpAfterRevoke.
	if _, err := ImportVerifiedAdvanceJSON(rawBeforeRevoke, cpAfterRevoke, cpBeforeRevoke, pub); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("checkpoint rollback bypassed ImportVerifiedAdvanceJSON: %v", err)
	}

	// 4. Split-view / history fork attack: even if a compromised signer signs forgedLedger at Seq=5,
	// VerifyTrustedPrefix against earlier pinned cpBeforeRevoke catches the prefix divergence at Seq=3!
	cpForked, _ := forgedLedger.SignCheckpoint(priv)
	if _, err := ImportVerifiedAdvanceJSON(forgedRaw, cpBeforeRevoke, cpForked, pub); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("forked history bypassed prefix check: %v", err)
	}

	// 5. Unsigned trailing append attack: attacker appends extra node to valid ledger without new checkpoint.
	_, _ = verified.AddNode(NodeDataAsset, "unsigned_append", nil, nil)
	rawUnsignedTail, _ := verified.ExportJSON()
	if _, err := ImportVerifiedJSON(rawUnsignedTail, cpAfterRevoke, pub); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("unsigned tail append bypassed ImportVerifiedJSON: %v", err)
	}

	// 6. Wrong public key or attacker-signed checkpoint rejected.
	cpAttacker, _ := forgedLedger.SignCheckpoint(otherPriv)
	if _, err := ImportVerifiedJSON(forgedRaw, cpAttacker, pub); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("attacker-signed checkpoint bypassed ImportVerifiedJSON: %v", err)
	}
	if _, err := ImportVerifiedJSON(rawAfterRevoke, cpAfterRevoke, otherPub); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("wrong verifier key bypassed ImportVerifiedJSON: %v", err)
	}

	// 7. Node array reordering in JSON snapshot rejected even with intact hashes.
	var reorderedSnap Snapshot
	_ = json.Unmarshal(rawAfterRevoke, &reorderedSnap)
	reorderedSnap.Nodes[0], reorderedSnap.Nodes[1] = reorderedSnap.Nodes[1], reorderedSnap.Nodes[0]
	reorderedBytes, _ := json.Marshal(reorderedSnap)
	if _, err := ImportVerifiedJSON(reorderedBytes, cpAfterRevoke, pub); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("node reordering bypassed ImportVerifiedJSON: %v", err)
	}

	// 8. In-memory clearing of l.revoked index caught by VerifyIntegrity.
	clear(l.revoked)
	if err := l.VerifyIntegrity(); !errors.Is(err, ErrTamperDetected) {
		t.Fatalf("in-memory revoked-index clear bypassed VerifyIntegrity: %v", err)
	}
}

func TestCheckpointTupleInjectivityAndHexValidation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Length-prefixed encoding is injective even across arbitrary NUL/colon payloads.
	if bytes.Equal(
		checkpointSigningMessage(1, "aa\x002:bb"),
		checkpointSigningMessage(1, "aa"),
	) {
		t.Fatalf("checkpointSigningMessage collided on distinct headHash strings")
	}

	// Malformed HeadHash values (NUL bytes, wrong length, uppercase, non-hex) are rejected
	// even if signed directly with the valid Ed25519 private key.
	malformedHeads := []struct {
		seq  uint64
		head string
	}{
		{0, "00"},
		{1, ""},
		{1, strings.Repeat("a", 63) + "\x00"},
		{1, strings.Repeat("a", 32) + "\x00" + strings.Repeat("b", 31)},
		{1, strings.Repeat("A", 64)},
		{1, strings.Repeat("g", 64)},
		{1, strings.Repeat("a", 63)},
		{1, strings.Repeat("a", 65)},
	}
	for _, tc := range malformedHeads {
		rawSig := ed25519.Sign(priv, checkpointSigningMessage(tc.seq, tc.head))
		cp := SignedCheckpoint{
			Seq:      tc.seq,
			HeadHash: tc.head,
			Sig:      base64.RawURLEncoding.EncodeToString(rawSig),
		}
		if err := VerifyCheckpointSignature(cp, pub); !errors.Is(err, ErrTamperDetected) {
			t.Fatalf("seq=%d head=%q: expected ErrTamperDetected, got %v", tc.seq, tc.head, err)
		}
	}

	// Empty ledger (Seq == 0, HeadHash == "") still signs and verifies cleanly.
	empty := New()
	emptyCP, err := empty.SignCheckpoint(priv)
	if err != nil {
		t.Fatalf("empty SignCheckpoint: %v", err)
	}
	if err := empty.VerifyAgainstCheckpoint(emptyCP, pub); err != nil {
		t.Fatalf("empty VerifyAgainstCheckpoint: %v", err)
	}
}

func TestRecordLeaseRevocationAndIsRevoked(t *testing.T) {
	l := New()
	asset, _ := l.AddNode(NodeDataAsset, "passport", nil, nil)
	leaseNode, _ := l.AddNode(NodeLease, "lease_direct", []string{asset.ID}, map[string]string{
		"lease_id":    "lease_direct",
		"target_sink": "hotel.example.com",
	})
	_, _ = l.AddEdge(asset.ID, leaseNode.ID, EdgeComputedBy, nil)

	if l.IsRevoked(leaseNode.ID) {
		t.Fatalf("fresh lease node must not be revoked")
	}
	if err := l.RecordLeaseRevocation(leaseNode.ID, "lease_direct", "user revoked"); err != nil {
		t.Fatalf("RecordLeaseRevocation: %v", err)
	}
	if !l.IsRevoked(leaseNode.ID) {
		t.Fatalf("expected IsRevoked == true after RecordLeaseRevocation")
	}
	entriesAfterFirst := l.EntryCount()
	// Idempotent second call does not append duplicate revocation nodes/edges.
	if err := l.RecordLeaseRevocation(leaseNode.ID, "lease_direct", "duplicate call"); err != nil {
		t.Fatalf("idempotent RecordLeaseRevocation: %v", err)
	}
	if l.EntryCount() != entriesAfterFirst {
		t.Fatalf("duplicate RecordLeaseRevocation appended entries (%d -> %d)", entriesAfterFirst, l.EntryCount())
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity: %v", err)
	}
}

func TestDeferredRevocationFlushedOnFailedBlastRadiusCallback(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	l := New()
	asset, _ := l.AddNode(NodeDataAsset, "passport", nil, nil)
	leaseNode, _ := l.AddNode(NodeLease, "lease_cb_fail", []string{asset.ID}, map[string]string{
		"lease_id":    "lease_cb_fail",
		"target_sink": "mcp://flaky-sink",
	})
	_, _ = l.AddEdge(asset.ID, leaseNode.ID, EdgeComputedBy, nil)

	sentinel := errors.New("callback failed after local revoke")
	_, err := l.RevokeBlastRadius("mcp://flaky-sink", "batch", func(leaseID string) error {
		if rErr := l.RecordLeaseRevocation(leaseNode.ID, leaseID, "direct"); rErr != nil {
			t.Fatalf("RecordLeaseRevocation inside callback: %v", rErr)
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if !l.IsRevoked(leaseNode.ID) {
		t.Fatalf("expected deferred revocation to flush on callback failure")
	}
	br := l.BlastRadius("mcp://flaky-sink")
	if len(br.ActiveLeases) != 0 || len(br.RevokedLeases) != 1 {
		t.Fatalf("BlastRadius active=%d revoked=%d, want 0 and 1", len(br.ActiveLeases), len(br.RevokedLeases))
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity: %v", err)
	}
	cp, err := l.SignCheckpoint(priv)
	if err != nil {
		t.Fatalf("SignCheckpoint: %v", err)
	}
	raw, _ := l.ExportJSON()
	imported, err := ImportVerifiedJSON(raw, cp, pub)
	if err != nil || !imported.IsRevoked(leaseNode.ID) {
		t.Fatalf("ImportVerifiedJSON missing flushed REVOKED_BY edge: err=%v", err)
	}
}





