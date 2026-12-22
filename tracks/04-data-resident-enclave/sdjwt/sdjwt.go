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
	ErrTokenRevoked      = errors.New("sdjwt: token revoked")
	ErrForgedDisclosure  = errors.New("sdjwt: disclosure digest not present in signed _sd set")
	ErrDuplicateClaim    = errors.New("sdjwt: duplicate disclosure or claim")
	ErrClaimNotFound     = errors.New("sdjwt: requested claim not in credential")
	ErrLeaseNotFound     = errors.New("sdjwt: lease not found")
	ErrLeaseRevoked      = errors.New("sdjwt: lease has been revoked")
	ErrLeaseExpired      = errors.New("sdjwt: lease has expired")
	ErrLeaseExhausted    = errors.New("sdjwt: lease max uses exceeded")
	ErrLeaseSinkMismatch = errors.New("sdjwt: requesting sink does not match lease target")
)

// RevocationChecker reports whether a token ID (jti) or lease ID has been revoked.
type RevocationChecker func(jtiOrLeaseID string) bool

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type jwtPayload struct {
	Iss     string   `json:"iss"`
	Sub     string   `json:"sub"`
	JTI     string   `json:"jti,omitempty"`
	LeaseID string   `json:"lease_id,omitempty"`
	Iat     int64    `json:"iat"`
	Exp     int64    `json:"exp"`
	SDAlg   string   `json:"_sd_alg"`
	SD      []string `json:"_sd"`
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
	JTI          string            // unique token ID embedded in JWT
	Disclosures  map[string]string // claimName -> base64url([salt, name, value])
	LedgerNodeID string

	issuer  *Issuer
	subject string
	exp     int64
}

// VerifiedPresentation contains only the cryptographically verified disclosed claims.
type VerifiedPresentation struct {
	Issuer    string         `json:"iss"`
	Subject   string         `json:"sub"`
	JTI       string         `json:"jti,omitempty"`
	LeaseID   string         `json:"lease_id,omitempty"`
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

func randomJTI() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "jti_" + hex.EncodeToString(b), nil
}

func disclosureDigest(encodedDisclosure string) string {
	// Per RFC 9901 §4.2.1, digest is SHA-256 over the US-ASCII bytes of the base64url disclosure.
	sum := sha256.Sum256([]byte(encodedDisclosure))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (is *Issuer) signSDJWT(subject string, digests []string, now time.Time, exp int64, jti, leaseID string) (string, error) {
	hdrBytes, err := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "sd+jwt"})
	if err != nil {
		return "", err
	}
	payBytes, err := json.Marshal(jwtPayload{
		Iss:     is.Name,
		Sub:     subject,
		JTI:     jti,
		LeaseID: leaseID,
		Iat:     now.Unix(),
		Exp:     exp,
		SDAlg:   "sha-256",
		SD:      digests,
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	sig := ed25519.Sign(is.privKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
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
	exp := now.Add(ttl).Unix()
	jti, err := randomJTI()
	if err != nil {
		return nil, err
	}
	jwtStr, err := is.signSDJWT(subject, digests, now, exp, jti, "")
	if err != nil {
		return nil, err
	}

	cred := &Credential{
		JWT:         jwtStr,
		JTI:         jti,
		Disclosures: disclosures,
		issuer:      is,
		subject:     subject,
		exp:         exp,
	}

	if is.ledger != nil {
		credNode, err := is.ledger.AddNode(ledger.NodeCredential, "sd-jwt:"+subject, parentQueryNodeIDs, map[string]string{
			"issuer":      is.Name,
			"subject":     subject,
			"jti":         jti,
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

// PresentForLease mints a lease-bound SD-JWT presentation with a fresh unique jti
// and embedded lease_id so revoking the lease immediately invalidates already-issued tokens.
func (c *Credential) PresentForLease(leaseID string, selectedClaims []string, leaseExpiresAt time.Time) (string, string, error) {
	if c.issuer == nil {
		return "", "", errors.New("sdjwt: credential has no issuer")
	}
	if leaseID == "" {
		return "", "", errors.New("sdjwt: leaseID must be non-empty")
	}
	if len(selectedClaims) == 0 {
		return "", "", errors.New("sdjwt: must select at least one claim")
	}
	seen := make(map[string]bool, len(selectedClaims))
	encs := make([]string, 0, len(selectedClaims))
	digests := make([]string, 0, len(selectedClaims))
	for _, name := range selectedClaims {
		if seen[name] {
			continue
		}
		seen[name] = true
		enc, ok := c.Disclosures[name]
		if !ok {
			return "", "", fmt.Errorf("%w: %s", ErrClaimNotFound, name)
		}
		encs = append(encs, enc)
		digests = append(digests, disclosureDigest(enc))
	}
	slices.Sort(digests)

	jti, err := randomJTI()
	if err != nil {
		return "", "", err
	}
	exp := c.exp
	if leaseExp := leaseExpiresAt.UTC().Unix(); leaseExp > 0 && leaseExp < exp {
		exp = leaseExp
	}
	jwtStr, err := c.issuer.signSDJWT(c.subject, digests, time.Now().UTC(), exp, jti, leaseID)
	if err != nil {
		return "", "", err
	}

	parts := make([]string, 0, len(encs)+2)
	parts = append(parts, jwtStr)
	parts = append(parts, encs...)
	parts = append(parts, "")
	return strings.Join(parts, "~"), jti, nil
}

// VerifyPresentation verifies the Ed25519 signature, expiry, and salted SHA-256 digests
// of every disclosed claim, rejecting any forged or tampered presentation.
//
// WARNING: VerifyPresentation does NOT check revocation status; callers enforcing lease
// or token revocation must use LeaseManager.VerifyPresentation or VerifyPresentationWithRevocation.
func VerifyPresentation(presentation string, pubKey ed25519.PublicKey, now time.Time) (VerifiedPresentation, error) {
	return VerifyPresentationWithRevocation(presentation, pubKey, now, nil)
}

// VerifyPresentationWithRevocation verifies signature, expiry, revocation status (via isRevoked
// checked against both jti and lease_id), and salted SHA-256 disclosure digests.
func VerifyPresentationWithRevocation(
	presentation string,
	pubKey ed25519.PublicKey,
	now time.Time,
	isRevoked RevocationChecker,
) (VerifiedPresentation, error) {
	segments := strings.Split(presentation, "~")
	if len(segments) < 2 || segments[len(segments)-1] != "" {
		return VerifiedPresentation{}, ErrInvalidToken
	}

	jwsParts := strings.Split(segments[0], ".")
	if len(jwsParts) != 3 {
		return VerifiedPresentation{}, ErrInvalidToken
	}

	if len(pubKey) != ed25519.PublicKeySize {
		return VerifiedPresentation{}, ErrInvalidSignature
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
	if isRevoked != nil {
		if (pay.JTI != "" && isRevoked(pay.JTI)) || (pay.LeaseID != "" && isRevoked(pay.LeaseID)) {
			return VerifiedPresentation{}, ErrTokenRevoked
		}
	}

	validDigests := make(map[string]bool, len(pay.SD))
	for _, d := range pay.SD {
		validDigests[d] = true
	}

	usedDigests := make(map[string]bool)
	disclosed := make(map[string]any)

	for _, seg := range segments[1 : len(segments)-1] {
		if seg == "" {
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
		JTI:       pay.JTI,
		LeaseID:   pay.LeaseID,
		IssuedAt:  pay.Iat,
		ExpiresAt: pay.Exp,
		Claims:    disclosed,
	}, nil
}

func isReservedClaim(name string) bool {
	switch name {
	case "_sd", "_sd_alg", "iss", "sub", "jti", "lease_id", "iat", "exp":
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
	mu         sync.Mutex
	ledger     *ledger.Ledger
	leases     map[string]*Lease
	jtiToLease map[string]string
}

// NewLeaseManager creates a LeaseManager backed by the provenance ledger.
func NewLeaseManager(l *ledger.Ledger) *LeaseManager {
	return &LeaseManager{
		ledger:     l,
		leases:     make(map[string]*Lease),
		jtiToLease: make(map[string]string),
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
// a lease-bound selective-disclosure presentation containing ONLY AllowedClaims and logs DISCLOSED_TO.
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

	presentation, jti, err := lease.cred.PresentForLease(lease.LeaseID, lease.AllowedClaims, lease.ExpiresAt)
	if err != nil {
		return "", err
	}
	lease.Uses++
	lm.jtiToLease[jti] = lease.LeaseID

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
			"jti":        jti,
		}); err != nil {
			return "", err
		}
	}
	return presentation, nil
}

// RevokeLease immediately invalidates a lease so future redemptions and already-issued
// lease presentations fail revocation checks.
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

// IsRevoked reports whether the given lease ID or presentation JTI belongs to a revoked lease.
func (lm *LeaseManager) IsRevoked(jtiOrLeaseID string) bool {
	lm.mu.Lock()
	defer lm.mu.Unlock()

	if lease, ok := lm.leases[jtiOrLeaseID]; ok {
		return lease.Revoked
	}
	if leaseID, ok := lm.jtiToLease[jtiOrLeaseID]; ok {
		if lease, exists := lm.leases[leaseID]; exists {
			return lease.Revoked
		}
	}
	return false
}

// VerifyPresentation verifies an SD-JWT presentation and rejects it with ErrTokenRevoked
// if its lease or jti has been revoked, even before exp.
func (lm *LeaseManager) VerifyPresentation(presentation string, pubKey ed25519.PublicKey, now time.Time) (VerifiedPresentation, error) {
	return VerifyPresentationWithRevocation(presentation, pubKey, now, lm.IsRevoked)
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
