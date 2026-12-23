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
