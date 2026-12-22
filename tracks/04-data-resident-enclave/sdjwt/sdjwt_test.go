package sdjwt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
)

func TestSelectiveDisclosureAndForgeryRejection(t *testing.T) {
	l := ledger.New()
	issuer, err := NewIssuer("enclave.local", l)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}

	claims := map[string]any{
		"age_over_21": true,
		"dob":         "1990-05-12",
		"name":        "Alice Example",
		"passport":    "P9876543",
	}
	cred, err := issuer.Issue("alice", claims, time.Hour, nil)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Disclose ONLY age_over_21.
	pres, err := cred.Present([]string{"age_over_21"})
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	if strings.Contains(pres, "P9876543") || strings.Contains(pres, "1990-05-12") || strings.Contains(pres, "Alice") {
		t.Fatalf("presentation leaked undisclosed PII")
	}

	verified, err := VerifyPresentation(pres, issuer.PubKey, time.Now().UTC())
	if err != nil {
		t.Fatalf("VerifyPresentation: %v", err)
	}
	if len(verified.Claims) != 1 || verified.Claims["age_over_21"] != true {
		t.Fatalf("unexpected verified claims: %+v", verified.Claims)
	}

	// Wrong public key rejected.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyPresentation(pres, otherPub, time.Now().UTC()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with wrong key, got %v", err)
	}

	// Malformed public key must return ErrInvalidSignature without panicking.
	if _, err := VerifyPresentation(pres, ed25519.PublicKey("short"), time.Now().UTC()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with malformed key, got %v", err)
	}

	// Presentation without RFC 9901 trailing '~' rejected.
	noTrail := strings.TrimSuffix(pres, "~")
	if _, err := VerifyPresentation(noTrail, issuer.PubKey, time.Now().UTC()); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken without trailing tilde, got %v", err)
	}

	// Forged disclosure appended to valid JWT rejected.
	forgedRaw, _ := json.Marshal([]any{"fakesalt", "admin", true})
	forgedDisc := base64.RawURLEncoding.EncodeToString(forgedRaw)
	forgedPres := strings.TrimSuffix(pres, "~") + "~" + forgedDisc + "~"
	if _, err := VerifyPresentation(forgedPres, issuer.PubKey, time.Now().UTC()); !errors.Is(err, ErrForgedDisclosure) {
		t.Fatalf("expected ErrForgedDisclosure, got %v", err)
	}

	// Duplicate disclosure rejected.
	dupPres := strings.TrimSuffix(pres, "~") + "~" + cred.Disclosures["age_over_21"] + "~"
	if _, err := VerifyPresentation(dupPres, issuer.PubKey, time.Now().UTC()); !errors.Is(err, ErrDuplicateClaim) {
		t.Fatalf("expected ErrDuplicateClaim, got %v", err)
	}

	// Expired token rejected.
	if _, err := VerifyPresentation(pres, issuer.PubKey, time.Now().UTC().Add(2*time.Hour)); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
}

func TestLeaseEnforcementAndBlastRadiusRevocation(t *testing.T) {
	l := ledger.New()
	issuer, err := NewIssuer("enclave.local", l)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	asset, _ := l.AddNode(ledger.NodeDataAsset, "alice_passport", nil, nil)
	query, _ := l.AddNode(ledger.NodeQuery, "age >= 21", []string{asset.ID}, nil)
	_, _ = l.AddEdge(asset.ID, query.ID, ledger.EdgeReadBy, nil)

	cred, err := issuer.Issue("alice", map[string]any{
		"age_over_21": true,
		"country_us":  true,
		"passport":    "P9876543",
	}, time.Hour, []string{query.ID})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	lm := NewLeaseManager(l)
	lease, err := lm.IssueLease(cred, "airline.com", "sess_booking_1", []string{"age_over_21"}, 10*time.Minute, 2)
	if err != nil {
		t.Fatalf("IssueLease: %v", err)
	}

	now := time.Now().UTC()

	// Wrong sink rejected.
	if _, err := lm.RedeemLease(lease.LeaseID, "evil.com", now); !errors.Is(err, ErrLeaseSinkMismatch) {
		t.Fatalf("expected ErrLeaseSinkMismatch, got %v", err)
	}

	// Valid redemption #1.
	pres, err := lm.RedeemLease(lease.LeaseID, "airline.com", now)
	if err != nil {
		t.Fatalf("RedeemLease #1: %v", err)
	}
	vp, err := VerifyPresentation(pres, issuer.PubKey, now)
	if err != nil || len(vp.Claims) != 1 || vp.Claims["age_over_21"] != true {
		t.Fatalf("unexpected verified presentation: %+v, err=%v", vp, err)
	}

	// Expired redemption rejected.
	if _, err := lm.RedeemLease(lease.LeaseID, "airline.com", now.Add(15*time.Minute)); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("expected ErrLeaseExpired, got %v", err)
	}

	// Valid redemption #2 (reaches MaxUses=2).
	if _, err := lm.RedeemLease(lease.LeaseID, "airline.com", now); err != nil {
		t.Fatalf("RedeemLease #2: %v", err)
	}

	// Redemption #3 exceeds MaxUses.
	if _, err := lm.RedeemLease(lease.LeaseID, "airline.com", now); !errors.Is(err, ErrLeaseExhausted) {
		t.Fatalf("expected ErrLeaseExhausted, got %v", err)
	}

	// Test BlastRadius + RevokeBlastRadius on a fresh active lease.
	lease2, err := lm.IssueLease(cred, "mcp://compromised-travel", "sess_booking_2", []string{"country_us"}, 10*time.Minute, 5)
	if err != nil {
		t.Fatalf("IssueLease 2: %v", err)
	}
	if _, err := lm.RedeemLease(lease2.LeaseID, "mcp://compromised-travel", now); err != nil {
		t.Fatalf("RedeemLease lease2 #1: %v", err)
	}

	rep, err := l.RevokeBlastRadius("mcp://compromised-travel", "compromised MCP server", func(id string) error {
		return lm.RevokeLease(id, "compromised MCP server")
	})
	if err != nil {
		t.Fatalf("RevokeBlastRadius: %v", err)
	}
	if len(rep.RevokedLeaseIDs) != 1 || rep.RevokedLeaseIDs[0] != lease2.LeaseID {
		t.Fatalf("expected lease2 revoked, got %+v", rep.RevokedLeaseIDs)
	}
	if _, err := lm.RedeemLease(lease2.LeaseID, "mcp://compromised-travel", now); !errors.Is(err, ErrLeaseRevoked) {
		t.Fatalf("expected ErrLeaseRevoked after blast-radius revocation, got %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity: %v", err)
	}
}

func TestRevokedPresentationRejectedBeforeExp(t *testing.T) {
	l := ledger.New()
	issuer, err := NewIssuer("enclave.local", l)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	cred, err := issuer.Issue("alice", map[string]any{
		"age_over_21": true,
		"country_us":  true,
		"passport":    "P9876543",
	}, time.Hour, nil)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	lm := NewLeaseManager(l)
	benignLease, err := lm.IssueLease(cred, "airline.com", "sess_ok", []string{"age_over_21"}, 30*time.Minute, 2)
	if err != nil {
		t.Fatalf("IssueLease benign: %v", err)
	}
	compLease, err := lm.IssueLease(cred, "mcp://compromised", "sess_bad", []string{"country_us"}, 30*time.Minute, 2)
	if err != nil {
		t.Fatalf("IssueLease compromised: %v", err)
	}

	now := time.Now().UTC()
	benignPres, err := lm.RedeemLease(benignLease.LeaseID, "airline.com", now)
	if err != nil {
		t.Fatalf("RedeemLease benign: %v", err)
	}
	compPres, err := lm.RedeemLease(compLease.LeaseID, "mcp://compromised", now)
	if err != nil {
		t.Fatalf("RedeemLease compromised: %v", err)
	}

	// Both presentations verify before revocation and carry unique JTI + LeaseID.
	vpBenign, err := lm.VerifyPresentation(benignPres, issuer.PubKey, now)
	if err != nil {
		t.Fatalf("VerifyPresentation benign before revoke: %v", err)
	}
	vpComp, err := lm.VerifyPresentation(compPres, issuer.PubKey, now)
	if err != nil {
		t.Fatalf("VerifyPresentation comp before revoke: %v", err)
	}
	if vpComp.JTI == "" || vpBenign.JTI == "" || vpComp.JTI == vpBenign.JTI {
		t.Fatalf("expected distinct non-empty JTIs, got benign=%q comp=%q", vpBenign.JTI, vpComp.JTI)
	}
	if vpComp.LeaseID != compLease.LeaseID {
		t.Fatalf("expected lease_id %q, got %q", compLease.LeaseID, vpComp.LeaseID)
	}

	// Revoke compromised sink via BlastRadius before exp.
	if _, err := l.RevokeBlastRadius("mcp://compromised", "sink compromised", func(id string) error {
		return lm.RevokeLease(id, "sink compromised")
	}); err != nil {
		t.Fatalf("RevokeBlastRadius: %v", err)
	}

	// Already-issued presentation MUST fail with ErrTokenRevoked BEFORE exp.
	beforeExp := now.Add(time.Minute)
	if _, err := lm.VerifyPresentation(compPres, issuer.PubKey, beforeExp); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked for revoked presentation before exp, got %v", err)
	}
	if _, err := VerifyPresentationWithRevocation(compPres, issuer.PubKey, beforeExp, lm.IsRevoked); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("VerifyPresentationWithRevocation: expected ErrTokenRevoked, got %v", err)
	}
	if !lm.IsRevoked(vpComp.JTI) || !lm.IsRevoked(compLease.LeaseID) {
		t.Fatalf("expected IsRevoked true for both JTI and LeaseID")
	}

	// Unrelated benign lease presentation from the same credential MUST remain valid.
	if _, err := lm.VerifyPresentation(benignPres, issuer.PubKey, beforeExp); err != nil {
		t.Fatalf("benign presentation unexpectedly rejected: %v", err)
	}

	// Direct RevokeLease also immediately revokes benignPres before exp.
	if err := lm.RevokeLease(benignLease.LeaseID, "manual revoke"); err != nil {
		t.Fatalf("RevokeLease: %v", err)
	}
	if _, err := lm.VerifyPresentation(benignPres, issuer.PubKey, beforeExp); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked after direct RevokeLease, got %v", err)
	}
}
