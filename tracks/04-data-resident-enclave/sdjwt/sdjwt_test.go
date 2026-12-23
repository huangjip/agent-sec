package sdjwt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
)

// Official test vectors taken verbatim from IETF RFC 9901 §5.1 (Issuance) and §5.2 (Presentation).
func TestRFC9901OfficialDigestAndSDHashVectors(t *testing.T) {
	vectors := []struct {
		name       string
		disclosure string
		wantDigest string
	}{
		{"given_name", "WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgImdpdmVuX25hbWUiLCAiSm9obiJd", "jsu9yVulwQQlhFlM_3JlzMaSFzglhQG0DpfayQwLUK4"},
		{"family_name", "WyJlbHVWNU9nM2dTTklJOEVZbnN4QV9BIiwgImZhbWlseV9uYW1lIiwgIkRvZSJd", "TGf4oLbgwd5JQaHyKVQZU9UdGE0w5rtDsrZzfUaomLo"},
		{"email", "WyI2SWo3dE0tYTVpVlBHYm9TNXRtdlZBIiwgImVtYWlsIiwgImpvaG5kb2VAZXhhbXBsZS5jb20iXQ", "JzYjH4svliH0R3PyEMfeZu6Jt69u5qehZo7F7EPYlSE"},
		{"phone_number", "WyJlSThaV205UW5LUHBOUGVOZW5IZGhRIiwgInBob25lX251bWJlciIsICIrMS0yMDItNTU1LTAxMDEiXQ", "PorFbpKuVu6xymJagvkFsFXAbRoc2JGlAUA2BA4o7cI"},
		{"phone_number_verified", "WyJRZ19PNjR6cUF4ZTQxMmExMDhpcm9BIiwgInBob25lX251bWJlcl92ZXJpZmllZCIsIHRydWVd", "XQ_3kPKt1XyX7KANkqVR6yZ2Va5NrPIvPYbyMvRKBMM"},
		{"address", "WyJBSngtMDk1VlBycFR0TjRRTU9xUk9BIiwgImFkZHJlc3MiLCB7InN0cmVldF9hZGRyZXNzIjogIjEyMyBNYWluIFN0IiwgImxvY2FsaXR5IjogIkFueXRvd24iLCAicmVnaW9uIjogIkFueXN0YXRlIiwgImNvdW50cnkiOiAiVVMifV0", "XzFrzwscM6Gn6CJDc6vVK8BkMnfG8vOSKfpPIZdAfdE"},
		{"birthdate", "WyJQYzMzSk0yTGNoY1VfbEhnZ3ZfdWZRIiwgImJpcnRoZGF0ZSIsICIxOTQwLTAxLTAxIl0", "gbOsI4Edq2x2Kw-w5wPEzakob9hV1cRD0ATN3oQL9JM"},
		{"updated_at", "WyJHMDJOU3JRZmpGWFE3SW8wOXN5YWpBIiwgInVwZGF0ZWRfYXQiLCAxNTcwMDAwMDAwXQ", "CrQe7S5kqBAHt-nMYXgc6bdt2SH5aTY1sU_M-PgkjPI"},
		{"nationality_US", "WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIlVTIl0", "pFndjkZ_VCzmyTa6UjlZo3dh-ko8aIKQc9DlGzhaVYo"},
		{"nationality_DE", "WyJuUHVvUW5rUkZxM0JJZUFtN0FuWEZBIiwgIkRFIl0", "7Cf6JkPudry3lcbwHgeZ8khAv1U1OSlerP0VkBJrWZ0"},
	}

	for _, v := range vectors {
		if got := DisclosureDigest(v.disclosure); got != v.wantDigest {
			t.Errorf("RFC 9901 §5.1 %s digest = %q, want %q", v.name, got, v.wantDigest)
		}
	}

	// RFC 9901 §5.2 SD-JWT+KB example presentation (unwrap RFC line-breaks).
	const rfc52IssuerJWT = "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0." +
		"eyJfc2QiOiBbIkNyUWU3UzVrcUJBSHQtbk1ZWGdjNmJkdDJTSDVhVFkxc1VfTS1QZ2tqUEkiLCAiSnpZakg0c3ZsaUgwUjNQeUVNZmVadTZKdDY5dTVxZWhabzdGN0VQWWxTRSIsICJQb3JGYnBLdVZ1Nnh5bUphZ3ZrRnNGWEFiUm9jMkpHbEFVQTJCQTRvN2NJIiwgIlRHZjRvTGJnd2Q1SlFhSHlLVlFaVTlVZEdFMHc1cnREc3JaemZVYW9tTG8iLCAiWFFfM2tQS3QxWHlYN0tBTmtxVlI2eVoyVmE1TnJQSXZQWWJ5TXZSS0JNTSIsICJYekZyendzY002R242Q0pEYzZ2Vks4QmtNbmZHOHZPU0tmcFBJWmRBZmRFIiwgImdiT3NJNEVkcTJ4Mkt3LXc1d1BFemFrb2I5aFYxY1JEMEFUTjNvUUw5Sk0iLCAianN1OXlWdWx3UVFsaEZsTV8zSmx6TWFTRnpnbGhRRzBEcGZheVF3TFVLNCJdLCAiaXNzIjogImh0dHBzOi8vaXNzdWVyLmV4YW1wbGUuY29tIiwgImlhdCI6IDE2ODMwMDAwMDAsICJleHAiOiAxODgzMDAwMDAwLCAic3ViIjogInVzZXJfNDIiLCAibmF0aW9uYWxpdGllcyI6IFt7Ii4uLiI6ICJwRm5kamtaX1ZDem15VGE2VWpsWm8zZGgta284YUlLUWM5RGxHemhhVllvIn0sIHsiLi4uIjogIjdDZjZKa1B1ZHJ5M2xjYndIZ2VaOGtoQXYxVTFPU2xlclAwVmtCSnJXWjAifV0sICJfc2RfYWxnIjogInNoYS0yNTYiLCAiY25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJjcnYiOiAiUC0yNTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9ISVAxSUxpbERsczd2Q2VHZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVjQ0U2dDRqVDlGMkhaUSJ9fX0." +
		"MczwjBFGtzf-6WMT-hIvYbkb11NrV1WMO-jTijpMPNbswNzZ87wY2uHz-CXo6R04b7jYrpj9mNRAvVssXou1iw"

	rfc52CompactWithoutKB := strings.Join([]string{
		rfc52IssuerJWT,
		"WyJlbHVWNU9nM2dTTklJOEVZbnN4QV9BIiwgImZhbWlseV9uYW1lIiwgIkRvZSJd",
		"WyJBSngtMDk1VlBycFR0TjRRTU9xUk9BIiwgImFkZHJlc3MiLCB7InN0cmVldF9hZGRyZXNzIjogIjEyMyBNYWluIFN0IiwgImxvY2FsaXR5IjogIkFueXRvd24iLCAicmVnaW9uIjogIkFueXN0YXRlIiwgImNvdW50cnkiOiAiVVMifV0",
		"WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgImdpdmVuX25hbWUiLCAiSm9obiJd",
		"WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIlVTIl0",
		"",
	}, "~")

	const wantRFC52SDHash = "0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY"
	if got := SDHash(rfc52CompactWithoutKB); got != wantRFC52SDHash {
		t.Fatalf("RFC 9901 §5.2 SDHash = %q, want %q", got, wantRFC52SDHash)
	}
}

func TestSelectiveDisclosureKeyBindingAndReplayClosure(t *testing.T) {
	l := ledger.New()
	issuer, err := NewIssuer("enclave.local", l)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}

	holderPub, holderPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey holder: %v", err)
	}

	claims := map[string]any{
		"age_over_21": true,
		"dob":         "1990-05-12",
		"name":        "Alice Example",
		"passport":    "P9876543",
	}
	cred, err := issuer.IssueBound("alice", holderPub, "", claims, time.Hour, nil)
	if err != nil {
		t.Fatalf("IssueBound: %v", err)
	}

	now := time.Now().UTC()
	const aud = "https://airline.example.com"
	const nonce = "nonce_tx_001"

	pres, err := cred.PresentWithKB([]string{"age_over_21"}, holderPriv, aud, nonce, now)
	if err != nil {
		t.Fatalf("PresentWithKB: %v", err)
	}
	if strings.Contains(pres, "P9876543") || strings.Contains(pres, "1990-05-12") || strings.Contains(pres, "Alice") {
		t.Fatalf("presentation leaked undisclosed PII")
	}

	verified, err := VerifyPresentation(pres, issuer.PubKey, aud, nonce, now)
	if err != nil {
		t.Fatalf("VerifyPresentation: %v", err)
	}
	if len(verified.Claims) != 1 || verified.Claims["age_over_21"] != true || verified.Audience != aud || verified.Nonce != nonce {
		t.Fatalf("unexpected verified presentation: %+v", verified)
	}

	// 1. Bearer downgrade attack: strip trailing KB-JWT (`...~kbjwt` -> `...~`).
	withoutKB, err := cred.PresentWithoutKB([]string{"age_over_21"})
	if err != nil {
		t.Fatalf("PresentWithoutKB: %v", err)
	}
	if _, err := VerifyPresentation(withoutKB, issuer.PubKey, aud, nonce, now); !errors.Is(err, ErrMissingKeyBinding) {
		t.Fatalf("bearer downgrade without KB-JWT: want ErrMissingKeyBinding, got %v", err)
	}

	// 2. Attacker signs KB-JWT with wrong holder key (not matching cnf.jwk).
	_, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)
	wrongHolderPres, _ := SignKeyBinding(withoutKB, attackerPriv, aud, nonce, now)
	if _, err := VerifyPresentation(wrongHolderPres, issuer.PubKey, aud, nonce, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong holder key: want ErrInvalidSignature, got %v", err)
	}

	// 3. Cross-audience / cross-sink replay.
	if _, err := VerifyPresentation(pres, issuer.PubKey, "https://evil.example.com", nonce, now); !errors.Is(err, ErrAudienceMismatch) {
		t.Fatalf("cross-audience replay: want ErrAudienceMismatch, got %v", err)
	}

	// 4. Nonce mismatch & stale KB-JWT iat replay.
	if _, err := VerifyPresentation(pres, issuer.PubKey, aud, "other_nonce", now); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("wrong nonce: want ErrInvalidNonce, got %v", err)
	}
	stalePres, _ := cred.PresentWithKB([]string{"age_over_21"}, holderPriv, aud, nonce, now.Add(-10*time.Minute))
	if _, err := VerifyPresentation(stalePres, issuer.PubKey, aud, nonce, now); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("stale KB-JWT iat: want ErrInvalidNonce, got %v", err)
	}

	// 5. sd_hash substitution attack: attach valid holder-signed KB-JWT from 2-claim presentation onto 1-claim presentation.
	twoClaimPres, _ := cred.PresentWithKB([]string{"age_over_21", "name"}, holderPriv, aud, nonce, now)
	twoClaimSegs := strings.Split(twoClaimPres, "~")
	stolenKB := twoClaimSegs[len(twoClaimSegs)-1]
	substitutedPres := withoutKB + stolenKB
	if _, err := VerifyPresentation(substitutedPres, issuer.PubKey, aud, nonce, now); !errors.Is(err, ErrSDHashMismatch) {
		t.Fatalf("sd_hash substitution: want ErrSDHashMismatch, got %v", err)
	}

	// 6. Wrong issuer public key & malformed key.
	otherIssuerPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyPresentation(pres, otherIssuerPub, aud, nonce, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong issuer key: want ErrInvalidSignature, got %v", err)
	}
	if _, err := VerifyPresentation(pres, ed25519.PublicKey("short"), aud, nonce, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("malformed issuer key: want ErrInvalidSignature, got %v", err)
	}

	// 7. Forged disclosure (even if holder signs KB-JWT over forged disclosure!).
	forgedRaw, _ := json.Marshal([]any{"fakesalt", "admin", true})
	forgedBase := withoutKB + base64.RawURLEncoding.EncodeToString(forgedRaw) + "~"
	forgedPres, _ := SignKeyBinding(forgedBase, holderPriv, aud, nonce, now)
	if _, err := VerifyPresentation(forgedPres, issuer.PubKey, aud, nonce, now); !errors.Is(err, ErrForgedDisclosure) {
		t.Fatalf("forged disclosure: want ErrForgedDisclosure, got %v", err)
	}

	// 8. Duplicate disclosure (even if holder signs KB-JWT over duplicate!).
	dupBase := withoutKB + cred.Disclosures["age_over_21"] + "~"
	dupPres, _ := SignKeyBinding(dupBase, holderPriv, aud, nonce, now)
	if _, err := VerifyPresentation(dupPres, issuer.PubKey, aud, nonce, now); !errors.Is(err, ErrDuplicateClaim) {
		t.Fatalf("duplicate disclosure: want ErrDuplicateClaim, got %v", err)
	}

	// 9. Expired credential rejected even with fresh KB-JWT.
	lateNow := now.Add(2 * time.Hour)
	latePres, _ := cred.PresentWithKB([]string{"age_over_21"}, holderPriv, aud, nonce, lateNow)
	if _, err := VerifyPresentation(latePres, issuer.PubKey, aud, nonce, lateNow); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired credential: want ErrTokenExpired, got %v", err)
	}
}

func TestAuthenticatedSinkLeaseRedemptionAndBlastRadiusRevocation(t *testing.T) {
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
	airlinePub, airlinePriv, _ := ed25519.GenerateKey(rand.Reader)
	evilPub, evilPriv, _ := ed25519.GenerateKey(rand.Reader)
	compPub, compPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = lm.RegisterSink("airline.com", airlinePub)
	_ = lm.RegisterSink("evil.com", evilPub)
	_ = lm.RegisterSink("mcp://compromised-travel", compPub)

	lease, err := lm.IssueLease(cred, "airline.com", "sess_booking_1", []string{"age_over_21"}, 10*time.Minute, 2)
	if err != nil {
		t.Fatalf("IssueLease: %v", err)
	}
	now := time.Now().UTC()

	// 1. Unauthenticated / spoofed sink key attempting to impersonate airline.com fails with ErrSinkAuthFailed.
	spoofProof, _ := SignSinkProof(evilPriv, lease.LeaseID, "airline.com", "n_spoof", now)
	if _, err := lm.RedeemLease(lease.LeaseID, spoofProof, now); !errors.Is(err, ErrSinkAuthFailed) {
		t.Fatalf("spoofed sink proof: want ErrSinkAuthFailed, got %v", err)
	}

	// 2. Registered evil.com authenticating honestly as evil.com fails with ErrLeaseSinkMismatch.
	wrongSinkProof, _ := SignSinkProof(evilPriv, lease.LeaseID, "evil.com", "n_evil", now)
	if _, err := lm.RedeemLease(lease.LeaseID, wrongSinkProof, now); !errors.Is(err, ErrLeaseSinkMismatch) {
		t.Fatalf("wrong authenticated sink: want ErrLeaseSinkMismatch, got %v", err)
	}

	// 3. Valid authenticated redemption #1.
	proof1, _ := SignSinkProof(airlinePriv, lease.LeaseID, "airline.com", "nonce_air_1", now)
	pres1, err := lm.RedeemLease(lease.LeaseID, proof1, now)
	if err != nil {
		t.Fatalf("RedeemLease #1: %v", err)
	}
	// Replaying the exact same SinkProof #1 fails closed with ErrSinkAuthFailed without consuming use #2!
	if _, err := lm.RedeemLease(lease.LeaseID, proof1, now); !errors.Is(err, ErrSinkAuthFailed) {
		t.Fatalf("replayed SinkProof: want ErrSinkAuthFailed, got %v", err)
	}

	vp, err := lm.VerifyPresentation(pres1, issuer.PubKey, "airline.com", "nonce_air_1", now)
	if err != nil || len(vp.Claims) != 1 || vp.Claims["age_over_21"] != true {
		t.Fatalf("unexpected verified presentation: %+v, err=%v", vp, err)
	}
	// Replaying the exact same verified presentation a second time against LeaseManager fails closed!
	if _, err := lm.VerifyPresentation(pres1, issuer.PubKey, "airline.com", "nonce_air_1", now); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("replayed presentation nonce: want ErrInvalidNonce, got %v", err)
	}

	// 4. Malicious holder cannot divert a lease-minted issuer JWT (aud == "airline.com") to "evil.com"
	// even if the holder re-signs a fresh KB-JWT for "evil.com"!
	segs := strings.Split(pres1, "~")
	leaseBaseWithoutKB := strings.Join(segs[:len(segs)-1], "~") + "~"
	divertedPres, _ := SignKeyBinding(leaseBaseWithoutKB, cred.holderPriv, "evil.com", "nonce_divert", now)
	if _, err := VerifyPresentation(divertedPres, issuer.PubKey, "evil.com", "nonce_divert", now); !errors.Is(err, ErrAudienceMismatch) {
		t.Fatalf("holder audience diversion on lease SD-JWT: want ErrAudienceMismatch, got %v", err)
	}

	// 5. Expired redemption rejected.
	lateProof, _ := SignSinkProof(airlinePriv, lease.LeaseID, "airline.com", "nonce_late", now.Add(15*time.Minute))
	if _, err := lm.RedeemLease(lease.LeaseID, lateProof, now.Add(15*time.Minute)); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("expected ErrLeaseExpired, got %v", err)
	}

	// 6. Valid redemption #2 reaches MaxUses=2; redemption #3 fails with ErrLeaseExhausted.
	proof2, _ := SignSinkProof(airlinePriv, lease.LeaseID, "airline.com", "nonce_air_2", now)
	if _, err := lm.RedeemLease(lease.LeaseID, proof2, now); err != nil {
		t.Fatalf("RedeemLease #2: %v", err)
	}
	proof3, _ := SignSinkProof(airlinePriv, lease.LeaseID, "airline.com", "nonce_air_3", now)
	if _, err := lm.RedeemLease(lease.LeaseID, proof3, now); !errors.Is(err, ErrLeaseExhausted) {
		t.Fatalf("expected ErrLeaseExhausted, got %v", err)
	}

	// 7. BlastRadius + pre-expiry revocation of already-issued presentation.
	lease2, err := lm.IssueLease(cred, "mcp://compromised-travel", "sess_booking_2", []string{"country_us"}, 30*time.Minute, 5)
	if err != nil {
		t.Fatalf("IssueLease 2: %v", err)
	}
	compProof1, _ := SignSinkProof(compPriv, lease2.LeaseID, "mcp://compromised-travel", "nonce_comp_1", now)
	compPres, err := lm.RedeemLease(lease2.LeaseID, compProof1, now)
	if err != nil {
		t.Fatalf("RedeemLease lease2 #1: %v", err)
	}

	rep, err := l.RevokeBlastRadius("mcp://compromised-travel", "compromised MCP server", func(id string) error {
		return lm.RevokeLease(id, "compromised MCP server")
	})
	if err != nil || len(rep.RevokedLeaseIDs) != 1 || rep.RevokedLeaseIDs[0] != lease2.LeaseID {
		t.Fatalf("RevokeBlastRadius failed: %+v err=%v", rep, err)
	}

	compProof2, _ := SignSinkProof(compPriv, lease2.LeaseID, "mcp://compromised-travel", "nonce_comp_2", now.Add(time.Minute))
	if _, err := lm.RedeemLease(lease2.LeaseID, compProof2, now.Add(time.Minute)); !errors.Is(err, ErrLeaseRevoked) {
		t.Fatalf("expected ErrLeaseRevoked after blast-radius revocation, got %v", err)
	}
	if _, err := lm.VerifyPresentation(compPres, issuer.PubKey, "mcp://compromised-travel", "nonce_comp_1", now.Add(time.Minute)); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked for revoked presentation before exp, got %v", err)
	}
	if err := l.VerifyIntegrity(); err != nil {
		t.Fatalf("VerifyIntegrity: %v", err)
	}
}

func TestSinkProofNullByteDelimiterCollisionBlocked(t *testing.T) {
	l := ledger.New()
	issuer, _ := NewIssuer("enclave.local", l)
	cred, _ := issuer.Issue("alice", map[string]any{"age_over_21": true}, time.Hour, nil)

	lm := NewLeaseManager(l)
	airlinePub, airlinePriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = lm.RegisterSink("airline.com", airlinePub)

	lease, err := lm.IssueLease(cred, "airline.com", "sess_1", []string{"age_over_21"}, 10*time.Minute, 2)
	if err != nil {
		t.Fatalf("IssueLease: %v", err)
	}
	now := time.Now().UTC()
	iat := now.Unix()

	// 1. Exact re-framing collision attempt from review:
	//    Tuple A: (leaseID + "\x00airline.com\x00evil", "airline.com", "honest", iat)
	//    Tuple B: (leaseID, "airline.com", "evil\x00airline.com\x00honest", iat)
	msgA := sinkProofMessage(lease.LeaseID+"\x00airline.com\x00evil", "airline.com", "honest", iat)
	msgB := sinkProofMessage(lease.LeaseID, "airline.com", "evil\x00airline.com\x00honest", iat)
	if bytes.Equal(msgA, msgB) {
		t.Fatalf("sinkProofMessage tuple collision between re-framed NUL fields")
	}
	// Length-prefixed colon boundary probe without NUL bytes is also injective.
	if bytes.Equal(
		sinkProofMessage("a:1", "b", "c", iat),
		sinkProofMessage("a", "1:b", "c", iat),
	) {
		t.Fatalf("sinkProofMessage collided across colon-bearing fields")
	}

	// 2. SignSinkProof rejects NUL bytes in any field.
	for _, bad := range [][3]string{
		{lease.LeaseID + "\x00x", "airline.com", "n1"},
		{lease.LeaseID, "airline.com\x00x", "n1"},
		{lease.LeaseID, "airline.com", "evil\x00airline.com\x00honest"},
	} {
		if _, err := SignSinkProof(airlinePriv, bad[0], bad[1], bad[2], now); !errors.Is(err, ErrSinkAuthFailed) {
			t.Fatalf("SignSinkProof(%q, %q, %q): want ErrSinkAuthFailed, got %v", bad[0], bad[1], bad[2], err)
		}
	}

	// 3. Even if an oracle signs msgA directly with airlinePriv (or signs msgB containing NUL),
	//    RedeemLease rejects re-framed SinkProof with ErrSinkAuthFailed.
	sigOverA := base64.RawURLEncoding.EncodeToString(ed25519.Sign(airlinePriv, msgA))
	reframed := SinkProof{
		LeaseID:       lease.LeaseID,
		SinkID:        "airline.com",
		VerifierNonce: "evil\x00airline.com\x00honest",
		Iat:           iat,
		Sig:           sigOverA,
	}
	if _, err := lm.RedeemLease(lease.LeaseID, reframed, now); !errors.Is(err, ErrSinkAuthFailed) {
		t.Fatalf("re-framed SinkProof: want ErrSinkAuthFailed, got %v", err)
	}
	sigOverB := base64.RawURLEncoding.EncodeToString(ed25519.Sign(airlinePriv, msgB))
	nulProof := reframed
	nulProof.Sig = sigOverB
	if _, err := lm.RedeemLease(lease.LeaseID, nulProof, now); !errors.Is(err, ErrSinkAuthFailed) {
		t.Fatalf("NUL-containing SinkProof: want ErrSinkAuthFailed, got %v", err)
	}
}

func TestBidirectionalRevocationSyncBetweenLeaseManagerAndLedger(t *testing.T) {
	cpPub, cpPriv, _ := ed25519.GenerateKey(rand.Reader)
	l := ledger.New()
	issuer, _ := NewIssuer("enclave.local", l)
	cred, _ := issuer.Issue("alice", map[string]any{"age_over_21": true, "country_us": true}, time.Hour, nil)

	lm := NewLeaseManager(l)
	airPub, airPriv, _ := ed25519.GenerateKey(rand.Reader)
	hotelPub, hotelPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = lm.RegisterSink("airline.com", airPub)
	_ = lm.RegisterSink("hotel.com", hotelPub)
	now := time.Now().UTC()

	// Direction (A): Ledger.RevokeBlastRadius(..., nil) called directly without LeaseManager callback
	// must immediately block LeaseManager.RedeemLease, IsRevoked, GetLease, and VerifyPresentation.
	leaseA, err := lm.IssueLease(cred, "airline.com", "sess_A", []string{"age_over_21"}, 15*time.Minute, 3)
	if err != nil {
		t.Fatalf("IssueLease A: %v", err)
	}
	proofA1, _ := SignSinkProof(airPriv, leaseA.LeaseID, "airline.com", "nonce_A1", now)
	presA1, err := lm.RedeemLease(leaseA.LeaseID, proofA1, now)
	if err != nil {
		t.Fatalf("RedeemLease A1: %v", err)
	}
	if _, err := l.RevokeBlastRadius("airline.com", "ledger-only blast radius", nil); err != nil {
		t.Fatalf("RevokeBlastRadius(nil callback): %v", err)
	}
	if !l.IsRevoked(leaseA.LedgerNodeID) || !lm.IsRevoked(leaseA.LeaseID) {
		t.Fatalf("Direction A: expected both ledger and LeaseManager to report leaseA revoked")
	}
	if snapLease, ok := lm.GetLease(leaseA.LeaseID); !ok || !snapLease.Revoked {
		t.Fatalf("Direction A: GetLease must reflect ledger revocation, got %+v", snapLease)
	}
	proofA2, _ := SignSinkProof(airPriv, leaseA.LeaseID, "airline.com", "nonce_A2", now.Add(time.Second))
	if _, err := lm.RedeemLease(leaseA.LeaseID, proofA2, now.Add(time.Second)); !errors.Is(err, ErrLeaseRevoked) {
		t.Fatalf("Direction A: RedeemLease after ledger-only RevokeBlastRadius: want ErrLeaseRevoked, got %v", err)
	}
	if _, err := lm.VerifyPresentation(presA1, issuer.PubKey, "airline.com", "nonce_A1", now.Add(time.Second)); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("Direction A: VerifyPresentation after ledger-only RevokeBlastRadius: want ErrTokenRevoked, got %v", err)
	}

	// Direction (B): LeaseManager.RevokeLease called directly must append REVOKED_BY to Ledger
	// so BlastRadius, IsRevoked, and signed snapshots reflect the revocation.
	leaseB, err := lm.IssueLease(cred, "hotel.com", "sess_B", []string{"country_us"}, 15*time.Minute, 3)
	if err != nil {
		t.Fatalf("IssueLease B: %v", err)
	}
	proofB1, _ := SignSinkProof(hotelPriv, leaseB.LeaseID, "hotel.com", "nonce_B1", now)
	presB1, err := lm.RedeemLease(leaseB.LeaseID, proofB1, now)
	if err != nil {
		t.Fatalf("RedeemLease B1: %v", err)
	}
	if err := lm.RevokeLease(leaseB.LeaseID, "direct LeaseManager revocation"); err != nil {
		t.Fatalf("RevokeLease B: %v", err)
	}
	entriesAfterRevoke := l.EntryCount()
	// Second RevokeLease call must be idempotent on the ledger.
	if err := lm.RevokeLease(leaseB.LeaseID, "duplicate"); err != nil || l.EntryCount() != entriesAfterRevoke {
		t.Fatalf("idempotent RevokeLease mutated ledger entries or erred: %v", err)
	}
	if !l.IsRevoked(leaseB.LedgerNodeID) {
		t.Fatalf("Direction B: expected l.IsRevoked(leaseB.LedgerNodeID) == true after lm.RevokeLease")
	}
	brHotel := l.BlastRadius("hotel.com")
	if len(brHotel.ActiveLeases) != 0 || len(brHotel.RevokedLeases) != 1 {
		t.Fatalf("Direction B: BlastRadius active=%d revoked=%d, want 0 and 1",
			len(brHotel.ActiveLeases), len(brHotel.RevokedLeases))
	}
	if _, err := lm.VerifyPresentation(presB1, issuer.PubKey, "hotel.com", "nonce_B1", now.Add(time.Second)); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("Direction B: VerifyPresentation want ErrTokenRevoked, got %v", err)
	}
	cp, err := l.SignCheckpoint(cpPriv)
	if err != nil {
		t.Fatalf("SignCheckpoint: %v", err)
	}
	raw, err := l.ExportJSON()
	if err != nil {
		t.Fatalf("ExportJSON: %v", err)
	}
	imported, err := ledger.ImportVerifiedJSON(raw, cp, cpPub)
	if err != nil || !imported.IsRevoked(leaseB.LedgerNodeID) {
		t.Fatalf("Direction B: ImportVerifiedJSON did not preserve REVOKED_BY edge: err=%v", err)
	}
}

func TestLeaseEnforcesUnderlyingCredentialExpiry(t *testing.T) {
	l := ledger.New()
	issuer, _ := NewIssuer("enclave.local", l)
	lm := NewLeaseManager(l)
	sinkPub, sinkPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = lm.RegisterSink("airline.com", sinkPub)

	// Issue a short-lived credential (TTL 10s), then request a 1-hour lease.
	cred, err := issuer.Issue("alice", map[string]any{"age_over_21": true}, 10*time.Second, nil)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	credExpTime := time.Unix(cred.exp, 0).UTC()

	lease, err := lm.IssueLease(cred, "airline.com", "sess_exp", []string{"age_over_21"}, time.Hour, 3)
	if err != nil {
		t.Fatalf("IssueLease: %v", err)
	}
	if lease.ExpiresAt.After(credExpTime) {
		t.Fatalf("lease.ExpiresAt (%v) exceeded underlying credential expiry (%v)", lease.ExpiresAt, credExpTime)
	}

	// Attempt redemption at credExpTime + 1s: must fail with ErrTokenExpired BEFORE
	// incrementing Uses, consuming the sink nonce, or writing DISCLOSED_TO to the ledger.
	edgesBefore := l.EdgeCount()
	expiredNow := credExpTime.Add(time.Second)
	proof, err := SignSinkProof(sinkPriv, lease.LeaseID, "airline.com", "nonce_after_cred_exp", expiredNow)
	if err != nil {
		t.Fatalf("SignSinkProof: %v", err)
	}
	if _, err := lm.RedeemLease(lease.LeaseID, proof, expiredNow); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("RedeemLease after cred.exp: want ErrTokenExpired, got %v", err)
	}
	snap, _ := lm.GetLease(lease.LeaseID)
	if snap.Uses != 0 {
		t.Fatalf("expired credential redemption incremented lease.Uses to %d", snap.Uses)
	}
	if l.EdgeCount() != edgesBefore {
		t.Fatalf("expired credential redemption wrote ledger edge (%d -> %d)", edgesBefore, l.EdgeCount())
	}
	if len(lm.usedRedeemNonces) != 0 {
		t.Fatalf("expired credential redemption consumed sink nonce")
	}

	// Already-expired credential must be rejected by IssueLease directly.
	expiredCred, _ := issuer.Issue("bob", map[string]any{"age_over_21": true}, time.Second, nil)
	expiredCred.exp = time.Now().UTC().Add(-time.Second).Unix()
	if _, err := lm.IssueLease(expiredCred, "airline.com", "sess_exp2", []string{"age_over_21"}, time.Minute, 1); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("IssueLease on already-expired credential: want ErrTokenExpired, got %v", err)
	}
}

func TestLeaseManagerEvictsExpiredNonces(t *testing.T) {
	l := ledger.New()
	issuer, _ := NewIssuer("enclave.local", l)
	cred, _ := issuer.Issue("alice", map[string]any{"age_over_21": true}, 2*time.Hour, nil)
	lm := NewLeaseManager(l)
	sinkPub, sinkPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = lm.RegisterSink("airline.com", sinkPub)

	lease, err := lm.IssueLease(cred, "airline.com", "sess_evict", []string{"age_over_21"}, time.Hour, 20)
	if err != nil {
		t.Fatalf("IssueLease: %v", err)
	}

	t0 := time.Now().UTC()
	var firstProof SinkProof
	var firstPres string
	for i := 0; i < 8; i++ {
		nonce := fmt.Sprintf("evict_nonce_%d", i)
		p, _ := SignSinkProof(sinkPriv, lease.LeaseID, "airline.com", nonce, t0)
		pres, err := lm.RedeemLease(lease.LeaseID, p, t0)
		if err != nil {
			t.Fatalf("RedeemLease %d: %v", i, err)
		}
		if _, err := lm.VerifyPresentation(pres, issuer.PubKey, "airline.com", nonce, t0); err != nil {
			t.Fatalf("VerifyPresentation %d: %v", i, err)
		}
		if i == 0 {
			firstProof, firstPres = p, pres
		}
	}
	if len(lm.usedRedeemNonces) != 8 || len(lm.usedVerifyNonces) != 8 {
		t.Fatalf("expected 8 tracked nonces before expiry, got redeem=%d verify=%d",
			len(lm.usedRedeemNonces), len(lm.usedVerifyNonces))
	}

	// At t0 + DefaultMaxKBAge + maxClockSkew + 1s (331s), nonces MUST still be retained (retention = 360s).
	tMid := t0.Add(DefaultMaxKBAge + maxClockSkew + time.Second)
	midProof, _ := SignSinkProof(sinkPriv, lease.LeaseID, "airline.com", "mid_nonce", tMid)
	midPres, err := lm.RedeemLease(lease.LeaseID, midProof, tMid)
	if err != nil {
		t.Fatalf("RedeemLease mid: %v", err)
	}
	if _, err := lm.VerifyPresentation(midPres, issuer.PubKey, "airline.com", "mid_nonce", tMid); err != nil {
		t.Fatalf("VerifyPresentation mid: %v", err)
	}
	if len(lm.usedRedeemNonces) != 9 || len(lm.usedVerifyNonces) != 9 {
		t.Fatalf("nonces evicted prematurely at 331s (want 9 each), got redeem=%d verify=%d",
			len(lm.usedRedeemNonces), len(lm.usedVerifyNonces))
	}

	// Advance past DefaultMaxKBAge + 2*maxClockSkew + 2s (362s): next operation prunes the 8 t0 nonces
	// (retaining mid_nonce from 331s and fresh_nonce from 362s), while replays of firstProof / firstPres remain rejected.
	tLater := t0.Add(DefaultMaxKBAge + 2*maxClockSkew + 2*time.Second)
	freshProof, _ := SignSinkProof(sinkPriv, lease.LeaseID, "airline.com", "fresh_nonce", tLater)
	freshPres, err := lm.RedeemLease(lease.LeaseID, freshProof, tLater)
	if err != nil {
		t.Fatalf("RedeemLease fresh: %v", err)
	}
	if _, err := lm.VerifyPresentation(freshPres, issuer.PubKey, "airline.com", "fresh_nonce", tLater); err != nil {
		t.Fatalf("VerifyPresentation fresh: %v", err)
	}
	if len(lm.usedRedeemNonces) != 2 || len(lm.usedVerifyNonces) != 2 {
		t.Fatalf("expected 8 expired t0 nonces to be evicted (want 2 active), got redeem=%d verify=%d",
			len(lm.usedRedeemNonces), len(lm.usedVerifyNonces))
	}
	if _, err := lm.RedeemLease(lease.LeaseID, firstProof, tLater); !errors.Is(err, ErrSinkAuthFailed) {
		t.Fatalf("stale SinkProof after eviction must still fail iat check: %v", err)
	}
	if _, err := lm.VerifyPresentation(firstPres, issuer.PubKey, "airline.com", "evict_nonce_0", tLater); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("stale KB-JWT after eviction must still fail iat check: %v", err)
	}
}

func TestClockSkewTickPassiveWireReplayClosedUnderRace(t *testing.T) {
	const trials = 50
	baseT0 := time.Unix(1_750_000_000, 0).UTC()

	for trial := 0; trial < trials; trial++ {
		l := ledger.New()
		issuer, err := NewIssuer("enclave.local", l)
		if err != nil {
			t.Fatalf("NewIssuer: %v", err)
		}
		holderPub, holderPriv, _ := ed25519.GenerateKey(rand.Reader)
		cred, err := issuer.IssueBound("alice", holderPub, "airline.com", map[string]any{"age_over_21": true}, 2*time.Hour, nil)
		if err != nil {
			t.Fatalf("IssueBound: %v", err)
		}

		lm := NewLeaseManager(l)
		sinkPub, sinkPriv, _ := ed25519.GenerateKey(rand.Reader)
		_ = lm.RegisterSink("airline.com", sinkPub)

		t0 := baseT0.Add(time.Duration(trial) * time.Minute)
		skewedMintTime := t0.Add(maxClockSkew) // iat = t0 + 30s (valid within +30s maxClockSkew)

		// 1. Presentation minted with +30s clock skew and legitimately verified ONCE at t0.
		skewedPres, err := cred.PresentWithKB([]string{"age_over_21"}, holderPriv, "airline.com", "wire_nonce_1", skewedMintTime)
		if err != nil {
			t.Fatalf("PresentWithKB: %v", err)
		}
		if _, err := lm.VerifyPresentation(skewedPres, issuer.PubKey, "airline.com", "wire_nonce_1", t0); err != nil {
			t.Fatalf("initial VerifyPresentation at t0 failed: %v", err)
		}

		// Fresh benign presentation arriving across the 2ms clock tick at t0 + 331.001s.
		tBeforeTick := t0.Add(330*time.Second + 999*time.Millisecond) // Unix = t0 + 330
		tAfterTick := t0.Add(331*time.Second + 1*time.Millisecond)    // Unix = t0 + 331
		freshPres, err := cred.PresentWithKB([]string{"age_over_21"}, holderPriv, "airline.com", "benign_tick_nonce", tAfterTick)
		if err != nil {
			t.Fatalf("PresentWithKB fresh: %v", err)
		}

		var replayAccepts atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			if _, err := lm.VerifyPresentation(skewedPres, issuer.PubKey, "airline.com", "wire_nonce_1", tBeforeTick); err == nil {
				replayAccepts.Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _ = lm.VerifyPresentation(freshPres, issuer.PubKey, "airline.com", "benign_tick_nonce", tAfterTick)
		}()
		close(start)
		wg.Wait()

		if got := replayAccepts.Load(); got != 0 {
			t.Fatalf("trial %d: passive wire replay of +30s skewed SD-JWT+KB succeeded across 2ms tick (%d accepts)", trial, got)
		}
		// Sequential post-tick replay at t0 + 330.999s and t0 + 331.001s must also fail closed.
		if _, err := lm.VerifyPresentation(skewedPres, issuer.PubKey, "airline.com", "wire_nonce_1", tBeforeTick); err == nil {
			t.Fatalf("trial %d: post-tick replay at t0+330.999s succeeded", trial)
		}

		// 2. SinkProof minted with +30s clock skew and redeemed ONCE at t0; race across t0+330.999s vs t0+331.001s
		//    and sequential replay at t0+331s must NEVER double-redeem or increment lease.Uses beyond legitimate calls.
		lease, err := lm.IssueLeaseWithHolder(cred, holderPriv, "airline.com", "sess_race", []string{"age_over_21"}, time.Hour, 5)
		if err != nil {
			t.Fatalf("IssueLeaseWithHolder: %v", err)
		}
		lm2 := NewLeaseManager(l)
		_ = lm2.RegisterSink("airline.com", sinkPub)
		lease2, err := lm2.IssueLeaseWithHolder(cred, holderPriv, "airline.com", "sess_race2", []string{"age_over_21"}, time.Hour, 5)
		if err != nil {
			t.Fatalf("IssueLeaseWithHolder 2: %v", err)
		}
		_ = lease

		skewedProof, err := SignSinkProof(sinkPriv, lease2.LeaseID, "airline.com", "sink_wire_1", skewedMintTime)
		if err != nil {
			t.Fatalf("SignSinkProof skewed: %v", err)
		}
		if _, err := lm2.RedeemLease(lease2.LeaseID, skewedProof, t0); err != nil {
			t.Fatalf("initial RedeemLease at t0 failed: %v", err)
		}
		benignProof, err := SignSinkProof(sinkPriv, lease2.LeaseID, "airline.com", "sink_benign_tick", tAfterTick)
		if err != nil {
			t.Fatalf("SignSinkProof benign: %v", err)
		}

		var sinkReplayAccepts atomic.Int32
		start2 := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start2
			if _, err := lm2.RedeemLease(lease2.LeaseID, skewedProof, tBeforeTick); err == nil {
				sinkReplayAccepts.Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			<-start2
			if _, err := lm2.RedeemLease(lease2.LeaseID, benignProof, tAfterTick); err != nil {
				t.Errorf("benign RedeemLease at tAfterTick failed: %v", err)
			}
		}()
		close(start2)
		wg.Wait()

		if got := sinkReplayAccepts.Load(); got != 0 {
			t.Fatalf("trial %d: SinkProof passive replay succeeded across 2ms tick (%d accepts)", trial, got)
		}
		if _, err := lm2.RedeemLease(lease2.LeaseID, skewedProof, t0.Add(331*time.Second)); !errors.Is(err, ErrSinkAuthFailed) {
			t.Fatalf("trial %d: SinkProof replay at t0+331s want ErrSinkAuthFailed, got %v", trial, err)
		}
		snap, _ := lm2.GetLease(lease2.LeaseID)
		if snap.Uses != 2 { // 1 initial at t0 + 1 benignProof at tAfterTick; 0 replays!
			t.Fatalf("trial %d: lease.Uses = %d, want exactly 2", trial, snap.Uses)
		}

		// 3. Advance past actual eviction (t0 + 392s > (t0 + 30s) + 360s) so wire_nonce_1 & sink_wire_1 are evicted,
		//    then verify neither forward replay nor backward-clock-jump replay (t0 + 330s) can pass.
		tEvict := t0.Add(392 * time.Second)
		evictPres, _ := cred.PresentWithKB([]string{"age_over_21"}, holderPriv, "airline.com", "evict_trigger", tEvict)
		if _, err := lm.VerifyPresentation(evictPres, issuer.PubKey, "airline.com", "evict_trigger", tEvict); err != nil {
			t.Fatalf("trial %d: evictPres failed: %v", trial, err)
		}
		if _, err := lm.VerifyPresentation(skewedPres, issuer.PubKey, "airline.com", "wire_nonce_1", tBeforeTick); !errors.Is(err, ErrInvalidNonce) {
			t.Fatalf("trial %d: backward-clock replay after eviction want ErrInvalidNonce, got %v", trial, err)
		}
		evictProof, _ := SignSinkProof(sinkPriv, lease2.LeaseID, "airline.com", "sink_evict_trigger", tEvict)
		if _, err := lm2.RedeemLease(lease2.LeaseID, evictProof, tEvict); err != nil {
			t.Fatalf("trial %d: evictProof failed: %v", trial, err)
		}
		if _, err := lm2.RedeemLease(lease2.LeaseID, skewedProof, tBeforeTick); !errors.Is(err, ErrSinkAuthFailed) {
			t.Fatalf("trial %d: backward-clock SinkProof replay after eviction want ErrSinkAuthFailed, got %v", trial, err)
		}
	}
}

func TestDeferredRevokeFlushedWhenRevokeBlastRadiusCallbackFails(t *testing.T) {
	cpPub, cpPriv, _ := ed25519.GenerateKey(rand.Reader)

	// Case (a): revokeFn calls lm.RevokeLease(id, "direct") (succeeding in lm), then returns an error.
	t.Run("callback_revokes_in_lm_then_returns_error", func(t *testing.T) {
		l := ledger.New()
		issuer, _ := NewIssuer("enclave.local", l)
		cred, _ := issuer.Issue("alice", map[string]any{"age_over_21": true}, time.Hour, nil)
		lm := NewLeaseManager(l)
		sinkPub, _, _ := ed25519.GenerateKey(rand.Reader)
		_ = lm.RegisterSink("airline.com", sinkPub)

		lease, err := lm.IssueLease(cred, "airline.com", "sess_fail_cb", []string{"age_over_21"}, 15*time.Minute, 2)
		if err != nil {
			t.Fatalf("IssueLease: %v", err)
		}

		cbSentinel := errors.New("downstream webhook notify failed")
		_, revErr := l.RevokeBlastRadius("airline.com", "compromised", func(id string) error {
			if err := lm.RevokeLease(id, "direct revoke before error"); err != nil {
				return err
			}
			return cbSentinel
		})
		if !errors.Is(revErr, cbSentinel) {
			t.Fatalf("expected callback error %v, got %v", cbSentinel, revErr)
		}
		if !lm.IsRevoked(lease.LeaseID) || !l.IsRevoked(lease.LedgerNodeID) {
			t.Fatalf("split-brain after failing callback: lm.IsRevoked=%v l.IsRevoked=%v",
				lm.IsRevoked(lease.LeaseID), l.IsRevoked(lease.LedgerNodeID))
		}
		br := l.BlastRadius("airline.com")
		if len(br.ActiveLeases) != 0 || len(br.RevokedLeases) != 1 {
			t.Fatalf("BlastRadius active=%d revoked=%d, want 0 and 1", len(br.ActiveLeases), len(br.RevokedLeases))
		}
		if err := l.VerifyIntegrity(); err != nil {
			t.Fatalf("VerifyIntegrity: %v", err)
		}
		cp, err := l.SignCheckpoint(cpPriv)
		if err != nil {
			t.Fatalf("SignCheckpoint: %v", err)
		}
		raw, _ := l.ExportJSON()
		imported, err := ledger.ImportVerifiedJSON(raw, cp, cpPub)
		if err != nil || !imported.IsRevoked(lease.LedgerNodeID) {
			t.Fatalf("signed snapshot missing REVOKED_BY edge: err=%v", err)
		}
	})

	// Case (b): concurrent direct lm.RevokeLease while RevokeBlastRadius's revokeFn is in-flight and fails.
	t.Run("concurrent_direct_revoke_during_failing_callback", func(t *testing.T) {
		for iter := 0; iter < 20; iter++ {
			l := ledger.New()
			issuer, _ := NewIssuer("enclave.local", l)
			cred, _ := issuer.Issue("alice", map[string]any{"age_over_21": true}, time.Hour, nil)
			lm := NewLeaseManager(l)
			sinkPub, _, _ := ed25519.GenerateKey(rand.Reader)
			_ = lm.RegisterSink("hotel.com", sinkPub)

			lease, err := lm.IssueLease(cred, "hotel.com", "sess_race_cb", []string{"age_over_21"}, 15*time.Minute, 2)
			if err != nil {
				t.Fatalf("IssueLease: %v", err)
			}

			inCallback := make(chan struct{})
			allowCallbackFail := make(chan struct{})
			cbErrCh := make(chan error, 1)

			go func() {
				_, err := l.RevokeBlastRadius("hotel.com", "batch attempt", func(_ string) error {
					close(inCallback)
					<-allowCallbackFail
					return errors.New("rpc timeout")
				})
				cbErrCh <- err
			}()

			<-inCallback
			if err := lm.RevokeLease(lease.LeaseID, "concurrent operator revoke"); err != nil {
				t.Fatalf("concurrent RevokeLease: %v", err)
			}
			// Even before revokeFn finishes, both LeaseManager and Ledger report the lease revoked!
			if !lm.IsRevoked(lease.LeaseID) || !l.IsRevoked(lease.LedgerNodeID) {
				t.Fatalf("mid-callback split-brain: lm=%v ledger=%v",
					lm.IsRevoked(lease.LeaseID), l.IsRevoked(lease.LedgerNodeID))
			}
			close(allowCallbackFail)
			if err := <-cbErrCh; err == nil {
				t.Fatalf("expected RevokeBlastRadius error")
			}

			if !l.IsRevoked(lease.LedgerNodeID) {
				t.Fatalf("iter %d: l.IsRevoked false after failing RevokeBlastRadius", iter)
			}
			br := l.BlastRadius("hotel.com")
			if len(br.ActiveLeases) != 0 || len(br.RevokedLeases) != 1 {
				t.Fatalf("iter %d: BlastRadius active=%d revoked=%d, want 0 and 1",
					iter, len(br.ActiveLeases), len(br.RevokedLeases))
			}
			if err := l.VerifyIntegrity(); err != nil {
				t.Fatalf("iter %d: VerifyIntegrity failed: %v", iter, err)
			}
			cp, err := l.SignCheckpoint(cpPriv)
			if err != nil {
				t.Fatalf("iter %d: SignCheckpoint: %v", iter, err)
			}
			raw, _ := l.ExportJSON()
			imported, err := ledger.ImportVerifiedJSON(raw, cp, cpPub)
			if err != nil || !imported.IsRevoked(lease.LedgerNodeID) {
				t.Fatalf("iter %d: imported snapshot missing REVOKED_BY: err=%v", iter, err)
			}
		}
	})
}


