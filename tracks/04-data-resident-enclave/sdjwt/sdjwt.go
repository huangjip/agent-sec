package sdjwt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/huangjip/agent-sec/tracks/04-data-resident-enclave/ledger"
)

var (
	ErrInvalidToken      = errors.New("sdjwt: invalid token format")
	ErrInvalidSignature  = errors.New("sdjwt: Ed25519 signature verification failed")
	ErrTokenExpired      = errors.New("sdjwt: credential expired")
	ErrForgedDisclosure  = errors.New("sdjwt: disclosure digest not present in signed _sd set")
	ErrDuplicateClaim    = errors.New("sdjwt: duplicate disclosure or claim")
	ErrClaimNotFound     = errors.New("sdjwt: requested claim not in credential")
	ErrLeaseNotFound     = errors.New("sdjwt: lease not found")
	ErrLeaseRevoked      = errors.New("sdjwt: lease has been revoked")
	ErrLeaseExpired      = errors.New("sdjwt: lease has expired")
	ErrLeaseExhausted    = errors.New("sdjwt: lease max uses exceeded")
	ErrLeaseSinkMismatch = errors.New("sdjwt: requesting sink does not match lease target")
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type jwtPayload struct {
	Iss   string   `json:"iss"`
	Sub   string   `json:"sub"`
	Iat   int64    `json:"iat"`
	Exp   int64    `json:"exp"`
	SDAlg string   `json:"_sd_alg"`
	SD    []string `json:"_sd"`
}

// Issuer mints Ed25519-signed Selective Disclosure JWTs (RFC 9901).
type Issuer struct {
	Name    string
	PubKey  ed25519.PublicKey
	privKey ed25519.PrivateKey
	ledger  *ledger.Ledger
}

// NewIssuer generates a fresh Ed25519 keypair for issuing SD-JWT credentials.
func NewIssuer(name string, l *ledger.Ledger) (*Issuer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Issuer{Name: name, PubKey: pub, privKey: priv, ledger: l}, nil
}

// Credential holds a signed SD-JWT and its private salted disclosures.
// Only the enclave/holder holds the full disclosures; verifiers receive a Present() subset.
type Credential struct {
	JWT          string            // header.payload.signature
	Disclosures  map[string]string // claimName -> base64url([salt, name, value])
	LedgerNodeID string
}

// VerifiedPresentation contains only the cryptographically verified disclosed claims.
type VerifiedPresentation struct {
	Issuer    string         `json:"iss"`
	Subject   string         `json:"sub"`
	IssuedAt  int64          `json:"iat"`
	ExpiresAt int64          `json:"exp"`
	Claims    map[string]any `json:"claims"`
}

func randomSalt() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func disclosureDigest(encodedDisclosure string) string {
	// Per RFC 9901 §4.2.1, digest is SHA-256 over the US-ASCII bytes of the base64url disclosure.
	sum := sha256.Sum256([]byte(encodedDisclosure))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Issue creates an Ed25519-signed SD-JWT where every claim is hidden behind a salted SHA-256 digest.
// parentQueryNodeIDs links this credential to the enclave queries that derived its claims.
func (is *Issuer) Issue(subject string, claims map[string]any, ttl time.Duration, parentQueryNodeIDs []string) (*Credential, error) {
	if len(claims) == 0 {
		return nil, errors.New("sdjwt: claims must be non-empty")
	}
	if ttl <= 0 {
		return nil, errors.New("sdjwt: ttl must be positive")
	}

	disclosures := make(map[string]string, len(claims))
	digests := make([]string, 0, len(claims))

	for name, val := range claims {
		if isReservedClaim(name) {
			return nil, fmt.Errorf("sdjwt: reserved claim name %q", name)
		}
		salt, err := randomSalt()
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal([]any{salt, name, val})
		if err != nil {
			return nil, err
		}
		enc := base64.RawURLEncoding.EncodeToString(raw)
		disclosures[name] = enc
		digests = append(digests, disclosureDigest(enc))
	}
	slices.Sort(digests)

	now := time.Now().UTC()
	hdrBytes, err := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "sd+jwt"})
	if err != nil {
		return nil, err
	}
	payBytes, err := json.Marshal(jwtPayload{
		Iss:   is.Name,
		Sub:   subject,
		Iat:   now.Unix(),
		Exp:   now.Add(ttl).Unix(),
		SDAlg: "sha-256",
		SD:    digests,
	})
	if err != nil {
		return nil, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	sig := ed25519.Sign(is.privKey, []byte(signingInput))
	jwtStr := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	cred := &Credential{
		JWT:         jwtStr,
		Disclosures: disclosures,
	}

	if is.ledger != nil {
		credNode, err := is.ledger.AddNode(ledger.NodeCredential, "sd-jwt:"+subject, parentQueryNodeIDs, map[string]string{
			"issuer":      is.Name,
			"subject":     subject,
			"claim_count": strconv.Itoa(len(claims)),
		})
		if err != nil {
			return nil, err
		}
		cred.LedgerNodeID = credNode.ID
		for _, qID := range parentQueryNodeIDs {
			if _, err := is.ledger.AddEdge(qID, credNode.ID, ledger.EdgeComputedBy, nil); err != nil {
				return nil, err
			}
		}
	}
	return cred, nil
}

// Present builds an SD-JWT presentation revealing ONLY selectedClaims.
func (c *Credential) Present(selectedClaims []string) (string, error) {
	if len(selectedClaims) == 0 {
		return "", errors.New("sdjwt: must select at least one claim")
	}
	seen := make(map[string]bool, len(selectedClaims))
	parts := make([]string, 0, len(selectedClaims)+2)
	parts = append(parts, c.JWT)
	for _, name := range selectedClaims {
		if seen[name] {
			continue
		}
		seen[name] = true
		enc, ok := c.Disclosures[name]
		if !ok {
			return "", fmt.Errorf("%w: %s", ErrClaimNotFound, name)
		}
		parts = append(parts, enc)
	}
	// Trailing empty segment represents absence of Key Binding JWT per RFC 9901 §4.
	parts = append(parts, "")
	return strings.Join(parts, "~"), nil
}

// VerifyPresentation verifies the Ed25519 signature, expiry, and salted SHA-256 digests
// of every disclosed claim, rejecting any forged or tampered presentation.
func VerifyPresentation(presentation string, pubKey ed25519.PublicKey, now time.Time) (VerifiedPresentation, error) {
	segments := strings.Split(presentation, "~")
	if len(segments) < 2 {
		return VerifiedPresentation{}, ErrInvalidToken
	}

	jwsParts := strings.Split(segments[0], ".")
	if len(jwsParts) != 3 {
		return VerifiedPresentation{}, ErrInvalidToken
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(jwsParts[2])
	if err != nil {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	signingInput := jwsParts[0] + "." + jwsParts[1]
	if !ed25519.Verify(pubKey, []byte(signingInput), sigBytes) {
		return VerifiedPresentation{}, ErrInvalidSignature
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(jwsParts[0])
	if err != nil {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "EdDSA" || hdr.Typ != "sd+jwt" {
		return VerifiedPresentation{}, ErrInvalidToken
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(jwsParts[1])
	if err != nil {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	var pay jwtPayload
	if err := json.Unmarshal(payBytes, &pay); err != nil || pay.SDAlg != "sha-256" {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	if now.UTC().Unix() >= pay.Exp {
		return VerifiedPresentation{}, ErrTokenExpired
	}

	validDigests := make(map[string]bool, len(pay.SD))
	for _, d := range pay.SD {
		validDigests[d] = true
	}

	usedDigests := make(map[string]bool)
	disclosed := make(map[string]any)

	// Last segment after trailing '~' is empty (no KB-JWT); reject unexpected trailing data.
	for i := 1; i < len(segments); i++ {
		seg := segments[i]
		if seg == "" {
			if i == len(segments)-1 {
				continue
			}
			return VerifiedPresentation{}, ErrInvalidToken
		}
		dig := disclosureDigest(seg)
		if !validDigests[dig] {
			return VerifiedPresentation{}, ErrForgedDisclosure
		}
		if usedDigests[dig] {
			return VerifiedPresentation{}, ErrDuplicateClaim
		}
		usedDigests[dig] = true

		raw, err := base64.RawURLEncoding.DecodeString(seg)
		if err != nil {
			return VerifiedPresentation{}, ErrInvalidToken
		}
		var arr []any
		if err := json.Unmarshal(raw, &arr); err != nil || len(arr) != 3 {
			return VerifiedPresentation{}, ErrInvalidToken
		}
		salt, okSalt := arr[0].(string)
		name, okName := arr[1].(string)
		if !okSalt || salt == "" || !okName || name == "" || isReservedClaim(name) {
			return VerifiedPresentation{}, ErrInvalidToken
		}
		if _, exists := disclosed[name]; exists {
			return VerifiedPresentation{}, ErrDuplicateClaim
		}
		disclosed[name] = arr[2]
	}

	return VerifiedPresentation{
		Issuer:    pay.Iss,
		Subject:   pay.Sub,
		IssuedAt:  pay.Iat,
		ExpiresAt: pay.Exp,
		Claims:    disclosed,
	}, nil
}

func isReservedClaim(name string) bool {
	switch name {
	case "_sd", "_sd_alg", "iss", "sub", "iat", "exp":
		return true
	default:
		return false
	}
}

// Lease is a short-lived, purpose-bound, revocable capability for selective disclosure.
type Lease struct {
	LeaseID          string    `json:"lease_id"`
	TargetSink       string    `json:"target_sink"`
	SessionID        string    `json:"session_id,omitempty"`
	AllowedClaims    []string  `json:"allowed_claims"`
	ExpiresAt        time.Time `json:"expires_at"`
	MaxUses          int       `json:"max_uses"`
	Uses             int       `json:"uses"`
	Revoked          bool      `json:"revoked"`
	RevokedReason    string    `json:"revoked_reason,omitempty"`
	LedgerNodeID     string    `json:"ledger_node_id"`
	CredentialNodeID string    `json:"credential_node_id"`

	cred *Credential
}

// LeaseManager issues, redeems, and revokes capability leases while logging to the ledger.
type LeaseManager struct {
	mu     sync.Mutex
	ledger *ledger.Ledger
	leases map[string]*Lease
}

// NewLeaseManager creates a LeaseManager backed by the provenance ledger.
func NewLeaseManager(l *ledger.Ledger) *LeaseManager {
	return &LeaseManager{
		ledger: l,
		leases: make(map[string]*Lease),
	}
}

func randomLeaseID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "lease_" + hex.EncodeToString(b), nil
}

// IssueLease binds a credential to a specific target sink, claim subset, TTL, and max use count.
func (lm *LeaseManager) IssueLease(
	cred *Credential,
	targetSink string,
	sessionID string,
	allowedClaims []string,
	ttl time.Duration,
	maxUses int,
) (*Lease, error) {
	if cred == nil {
		return nil, errors.New("sdjwt: credential is nil")
	}
	if targetSink == "" {
		return nil, errors.New("sdjwt: targetSink must be non-empty")
	}
	if len(allowedClaims) == 0 {
		return nil, errors.New("sdjwt: allowedClaims must be non-empty")
	}
	if ttl <= 0 {
		return nil, errors.New("sdjwt: ttl must be positive")
	}
	if maxUses <= 0 {
		return nil, errors.New("sdjwt: maxUses must be positive")
	}
	for _, c := range allowedClaims {
		if _, ok := cred.Disclosures[c]; !ok {
			return nil, fmt.Errorf("%w: %s", ErrClaimNotFound, c)
		}
	}

	leaseID, err := randomLeaseID()
	if err != nil {
		return nil, err
	}

	lm.mu.Lock()
	defer lm.mu.Unlock()

	var parents []string
	if cred.LedgerNodeID != "" {
		parents = []string{cred.LedgerNodeID}
	}

	lease := &Lease{
		LeaseID:          leaseID,
		TargetSink:       targetSink,
		SessionID:        sessionID,
		AllowedClaims:    slices.Clone(allowedClaims),
		ExpiresAt:        time.Now().UTC().Add(ttl),
		MaxUses:          maxUses,
		CredentialNodeID: cred.LedgerNodeID,
		cred:             cred,
	}

	if lm.ledger != nil {
		meta := map[string]string{
			"lease_id":       leaseID,
			"target_sink":    targetSink,
			"allowed_claims": strings.Join(allowedClaims, ","),
			"max_uses":       strconv.Itoa(maxUses),
		}
		if sessionID != "" {
			meta["session_id"] = sessionID
		}
		node, err := lm.ledger.AddNode(ledger.NodeLease, leaseID, parents, meta)
		if err != nil {
			return nil, err
		}
		lease.LedgerNodeID = node.ID
		if cred.LedgerNodeID != "" {
			if _, err := lm.ledger.AddEdge(cred.LedgerNodeID, node.ID, ledger.EdgeComputedBy, nil); err != nil {
				return nil, err
			}
		}
	}

	lm.leases[leaseID] = lease
	return lm.cloneLeaseLocked(lease), nil
}

// RedeemLease enforces revocation, expiry, use count, and sink binding, then returns
// a selective-disclosure presentation containing ONLY AllowedClaims and logs DISCLOSED_TO.
func (lm *LeaseManager) RedeemLease(leaseID, requestingSink string, now time.Time) (string, error) {
	lm.mu.Lock()
	defer lm.mu.Unlock()

	lease, ok := lm.leases[leaseID]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrLeaseNotFound, leaseID)
	}
	if lease.Revoked {
		return "", fmt.Errorf("%w: %s (%s)", ErrLeaseRevoked, leaseID, lease.RevokedReason)
	}
	if !now.UTC().Before(lease.ExpiresAt) {
		return "", fmt.Errorf("%w: %s", ErrLeaseExpired, leaseID)
	}
	if lease.Uses >= lease.MaxUses {
		return "", fmt.Errorf("%w: %s (%d/%d)", ErrLeaseExhausted, leaseID, lease.Uses, lease.MaxUses)
	}
	if lease.TargetSink != requestingSink {
		return "", fmt.Errorf("%w: expected %q, got %q", ErrLeaseSinkMismatch, lease.TargetSink, requestingSink)
	}

	presentation, err := lease.cred.Present(lease.AllowedClaims)
	if err != nil {
		return "", err
	}
	lease.Uses++

	if lm.ledger != nil && lease.LedgerNodeID != "" {
		sinkNode, err := lm.ledger.GetOrCreateSink(requestingSink, map[string]string{
			"sink": requestingSink,
		})
		if err != nil {
			return "", err
		}
		if _, err := lm.ledger.AddEdge(lease.LedgerNodeID, sinkNode.ID, ledger.EdgeDisclosedTo, map[string]string{
			"use_number": strconv.Itoa(lease.Uses),
			"claims":     strings.Join(lease.AllowedClaims, ","),
		}); err != nil {
			return "", err
		}
	}
	return presentation, nil
}

// RevokeLease immediately invalidates a lease so future redemptions fail.
func (lm *LeaseManager) RevokeLease(leaseID, reason string) error {
	lm.mu.Lock()
	defer lm.mu.Unlock()

	lease, ok := lm.leases[leaseID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrLeaseNotFound, leaseID)
	}
	lease.Revoked = true
	lease.RevokedReason = reason
	return nil
}

// GetLease returns a snapshot of the lease state.
func (lm *LeaseManager) GetLease(leaseID string) (*Lease, bool) {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	l, ok := lm.leases[leaseID]
	if !ok {
		return nil, false
	}
	return lm.cloneLeaseLocked(l), true
}

func (lm *LeaseManager) cloneLeaseLocked(l *Lease) *Lease {
	c := *l
	c.AllowedClaims = slices.Clone(l.AllowedClaims)
	c.cred = nil
	return &c
}
