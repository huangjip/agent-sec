package sdjwt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	ErrMissingKeyBinding = errors.New("sdjwt: holder key-binding JWT (kb+jwt) required")
	ErrAudienceMismatch  = errors.New("sdjwt: presentation audience does not match verifier")
	ErrInvalidNonce      = errors.New("sdjwt: invalid, stale, or replayed verifier nonce")
	ErrSDHashMismatch    = errors.New("sdjwt: kb+jwt sd_hash does not match presented SD-JWT")
	ErrLeaseNotFound     = errors.New("sdjwt: lease not found")
	ErrLeaseRevoked      = errors.New("sdjwt: lease has been revoked")
	ErrLeaseExpired      = errors.New("sdjwt: lease has expired")
	ErrLeaseExhausted    = errors.New("sdjwt: lease max uses exceeded")
	ErrLeaseSinkMismatch = errors.New("sdjwt: requesting sink does not match lease target")
	ErrSinkAuthFailed    = errors.New("sdjwt: cryptographic sink authentication failed")
)

const (
	// DefaultMaxKBAge bounds the freshness window of kb+jwt and SinkProof iat timestamps.
	DefaultMaxKBAge = 5 * time.Minute
	maxClockSkew    = 30 * time.Second
)

// RevocationChecker reports whether a token ID (jti) or lease ID has been revoked.
type RevocationChecker func(jtiOrLeaseID string) bool

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// HolderJWK encodes an Ed25519 public key per RFC 8037 ("OKP" / "Ed25519") inside RFC 7800 cnf.
type HolderJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

type cnfClaim struct {
	JWK *HolderJWK `json:"jwk,omitempty"`
}

type jwtPayload struct {
	Iss     string    `json:"iss"`
	Sub     string    `json:"sub"`
	Aud     string    `json:"aud,omitempty"`
	JTI     string    `json:"jti,omitempty"`
	LeaseID string    `json:"lease_id,omitempty"`
	Iat     int64     `json:"iat"`
	Exp     int64     `json:"exp"`
	CNF     *cnfClaim `json:"cnf,omitempty"`
	SDAlg   string    `json:"_sd_alg"`
	SD      []string  `json:"_sd"`
}

type kbPayload struct {
	Aud    string `json:"aud"`
	Nonce  string `json:"nonce"`
	Iat    int64  `json:"iat"`
	SDHash string `json:"sd_hash"`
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

// Credential holds a signed SD-JWT, its holder public key binding (cnf.jwk), and its private
// salted disclosures. Only the enclave/holder holds the full disclosures.
type Credential struct {
	JWT          string            // header.payload.signature
	JTI          string            // unique token ID embedded in JWT
	HolderPub    ed25519.PublicKey // holder Ed25519 public key committed in cnf.jwk
	Audience     string            // optional issuer-bound audience
	Disclosures  map[string]string // claimName -> base64url([salt, name, value])
	LedgerNodeID string

	issuer     *Issuer
	holderPriv ed25519.PrivateKey // present only when enclave manages holder key via Issue()
	subject    string
	exp        int64
}

// VerifiedPresentation contains only the cryptographically verified disclosed claims and KB metadata.
type VerifiedPresentation struct {
	Issuer    string            `json:"iss"`
	Subject   string            `json:"sub"`
	Audience  string            `json:"aud"`
	Nonce     string            `json:"nonce"`
	HolderPub ed25519.PublicKey `json:"-"`
	JTI       string            `json:"jti,omitempty"`
	LeaseID   string            `json:"lease_id,omitempty"`
	IssuedAt  int64             `json:"iat"`
	ExpiresAt int64             `json:"exp"`
	Claims    map[string]any    `json:"claims"`

	kbIat int64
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

// DisclosureDigest computes the RFC 9901 §4.2.1 base64url SHA-256 digest over the US-ASCII
// bytes of a base64url-encoded Disclosure string.
func DisclosureDigest(encodedDisclosure string) string {
	sum := sha256.Sum256([]byte(encodedDisclosure))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// SDHash computes the RFC 9901 §4.3.1 base64url SHA-256 digest over the US-ASCII bytes of
// `<Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure N>~` (without the Key Binding JWT).
func SDHash(compactSDJWTWithoutKB string) string {
	sum := sha256.Sum256([]byte(compactSDJWTWithoutKB))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func encodeHolderCNF(holderPub ed25519.PublicKey) (*cnfClaim, error) {
	if len(holderPub) != ed25519.PublicKeySize {
		return nil, errors.New("sdjwt: invalid holder Ed25519 public key length")
	}
	return &cnfClaim{
		JWK: &HolderJWK{
			Kty: "OKP",
			Crv: "Ed25519",
			X:   base64.RawURLEncoding.EncodeToString(holderPub),
		},
	}, nil
}

func decodeHolderCNF(cnf *cnfClaim) (ed25519.PublicKey, error) {
	if cnf == nil || cnf.JWK == nil {
		return nil, ErrMissingKeyBinding
	}
	if cnf.JWK.Kty != "OKP" || cnf.JWK.Crv != "Ed25519" || cnf.JWK.X == "" {
		return nil, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(cnf.JWK.X)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrInvalidToken
	}
	return ed25519.PublicKey(raw), nil
}

func (is *Issuer) signSDJWT(
	subject string,
	holderPub ed25519.PublicKey,
	aud string,
	digests []string,
	now time.Time,
	exp int64,
	jti, leaseID string,
) (string, error) {
	cnf, err := encodeHolderCNF(holderPub)
	if err != nil {
		return "", err
	}
	hdrBytes, err := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "sd+jwt"})
	if err != nil {
		return "", err
	}
	payBytes, err := json.Marshal(jwtPayload{
		Iss:     is.Name,
		Sub:     subject,
		Aud:     aud,
		JTI:     jti,
		LeaseID: leaseID,
		Iat:     now.Unix(),
		Exp:     exp,
		CNF:     cnf,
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

// SignKeyBinding mints an RFC 9901 §4.3 Key Binding JWT (`typ: "kb+jwt"`, `alg: "EdDSA"`)
// over `compactSDJWTWithoutKB` (which must end with `~`) and returns the full SD-JWT+KB string.
func SignKeyBinding(
	compactSDJWTWithoutKB string,
	holderPriv ed25519.PrivateKey,
	aud, nonce string,
	now time.Time,
) (string, error) {
	if !strings.HasSuffix(compactSDJWTWithoutKB, "~") {
		return "", ErrInvalidToken
	}
	if len(holderPriv) != ed25519.PrivateKeySize {
		return "", ErrInvalidSignature
	}
	if aud == "" {
		return "", ErrAudienceMismatch
	}
	if nonce == "" {
		return "", ErrInvalidNonce
	}
	hdrBytes, err := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "kb+jwt"})
	if err != nil {
		return "", err
	}
	payBytes, err := json.Marshal(kbPayload{
		Aud:    aud,
		Nonce:  nonce,
		Iat:    now.UTC().Unix(),
		SDHash: SDHash(compactSDJWTWithoutKB),
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	sig := ed25519.Sign(holderPriv, []byte(signingInput))
	kbJWT := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return compactSDJWTWithoutKB + kbJWT, nil
}

// Issue creates an Ed25519-signed SD-JWT bound to a fresh enclave-managed holder keypair (cnf.jwk).
func (is *Issuer) Issue(subject string, claims map[string]any, ttl time.Duration, parentQueryNodeIDs []string) (*Credential, error) {
	holderPub, holderPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cred, err := is.IssueBound(subject, holderPub, "", claims, ttl, parentQueryNodeIDs)
	if err != nil {
		return nil, err
	}
	cred.holderPriv = holderPriv
	return cred, nil
}

// IssueBound creates an Ed25519-signed SD-JWT bound to an explicit holder Ed25519 public key
// (cnf.jwk) and optional fixed audience `aud`, where every claim is hidden behind a salted SHA-256 digest.
func (is *Issuer) IssueBound(
	subject string,
	holderPub ed25519.PublicKey,
	aud string,
	claims map[string]any,
	ttl time.Duration,
	parentQueryNodeIDs []string,
) (*Credential, error) {
	if len(holderPub) != ed25519.PublicKeySize {
		return nil, errors.New("sdjwt: holderPub must be a 32-byte Ed25519 public key")
	}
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
		digests = append(digests, DisclosureDigest(enc))
	}
	slices.Sort(digests)

	now := time.Now().UTC()
	exp := now.Add(ttl).Unix()
	jti, err := randomJTI()
	if err != nil {
		return nil, err
	}
	jwtStr, err := is.signSDJWT(subject, holderPub, aud, digests, now, exp, jti, "")
	if err != nil {
		return nil, err
	}

	cred := &Credential{
		JWT:         jwtStr,
		JTI:         jti,
		HolderPub:   slices.Clone(holderPub),
		Audience:    aud,
		Disclosures: disclosures,
		issuer:      is,
		subject:     subject,
		exp:         exp,
	}

	if is.ledger != nil {
		meta := map[string]string{
			"issuer":      is.Name,
			"subject":     subject,
			"jti":         jti,
			"claim_count": strconv.Itoa(len(claims)),
			"holder_jwk":  base64.RawURLEncoding.EncodeToString(holderPub),
		}
		if aud != "" {
			meta["aud"] = aud
		}
		credNode, err := is.ledger.AddNode(ledger.NodeCredential, "sd-jwt:"+subject, parentQueryNodeIDs, meta)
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

// PresentWithoutKB builds the `<Issuer-JWT>~<D1>~...~` base string (trailing `~`, no KB-JWT)
// for external holders who sign their own Key Binding JWT via SignKeyBinding.
// Verifiers reject bare PresentWithoutKB outputs with ErrMissingKeyBinding per RFC 9901 §7.3.
func (c *Credential) PresentWithoutKB(selectedClaims []string) (string, error) {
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
	parts = append(parts, "")
	return strings.Join(parts, "~"), nil
}

// PresentWithKB builds an RFC 9901 SD-JWT+KB presentation revealing ONLY selectedClaims
// and signed by `holderPriv` over `(aud, nonce, now, sd_hash)`.
func (c *Credential) PresentWithKB(
	selectedClaims []string,
	holderPriv ed25519.PrivateKey,
	aud, nonce string,
	now time.Time,
) (string, error) {
	base, err := c.PresentWithoutKB(selectedClaims)
	if err != nil {
		return "", err
	}
	return SignKeyBinding(base, holderPriv, aud, nonce, now)
}

// Present builds an RFC 9901 SD-JWT+KB presentation using the enclave-managed holder key.
func (c *Credential) Present(selectedClaims []string, aud, nonce string, now time.Time) (string, error) {
	if len(c.holderPriv) != ed25519.PrivateKeySize {
		return "", errors.New("sdjwt: credential uses external holder key; call PresentWithKB")
	}
	return c.PresentWithKB(selectedClaims, c.holderPriv, aud, nonce, now)
}

// PresentForLease mints a lease-bound SD-JWT+KB presentation with a fresh unique jti,
// issuer-signed `aud: targetSink` and `lease_id`, plus a holder-signed `kb+jwt` bound to `(targetSink, nonce, now)`.
func (c *Credential) PresentForLease(
	leaseID, targetSink, nonce string,
	selectedClaims []string,
	holderPriv ed25519.PrivateKey,
	now, leaseExpiresAt time.Time,
) (string, string, error) {
	if c.issuer == nil {
		return "", "", errors.New("sdjwt: credential has no issuer")
	}
	if leaseID == "" || targetSink == "" {
		return "", "", errors.New("sdjwt: leaseID and targetSink must be non-empty")
	}
	if nonce == "" {
		return "", "", ErrInvalidNonce
	}
	if len(selectedClaims) == 0 {
		return "", "", errors.New("sdjwt: must select at least one claim")
	}
	priv := holderPriv
	if len(priv) == 0 {
		priv = c.holderPriv
	}
	if len(priv) != ed25519.PrivateKeySize {
		return "", "", errors.New("sdjwt: missing holder private key for lease KB-JWT")
	}
	if c.Audience != "" && c.Audience != targetSink {
		return "", "", ErrAudienceMismatch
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
		digests = append(digests, DisclosureDigest(enc))
	}
	slices.Sort(digests)

	jti, err := randomJTI()
	if err != nil {
		return "", "", err
	}
	nowUTC := now.UTC()
	if c.exp <= 0 || nowUTC.Unix() >= c.exp {
		return "", "", ErrTokenExpired
	}
	exp := c.exp
	if leaseExp := leaseExpiresAt.UTC().Unix(); leaseExp > 0 && leaseExp < exp {
		exp = leaseExp
	}
	if nowUTC.Unix() >= exp {
		return "", "", ErrLeaseExpired
	}
	jwtStr, err := c.issuer.signSDJWT(c.subject, c.HolderPub, targetSink, digests, nowUTC, exp, jti, leaseID)
	if err != nil {
		return "", "", err
	}

	parts := make([]string, 0, len(encs)+2)
	parts = append(parts, jwtStr)
	parts = append(parts, encs...)
	parts = append(parts, "")
	baseSDJWT := strings.Join(parts, "~")
	fullPres, err := SignKeyBinding(baseSDJWT, priv, targetSink, nonce, now)
	if err != nil {
		return "", "", err
	}
	return fullPres, jti, nil
}

// VerifyPresentation verifies an RFC 9901 SD-JWT+KB presentation:
//   - Issuer Ed25519 signature, typ=="sd+jwt", _sd_alg=="sha-256", and expiry
//   - Holder key confirmation (cnf.jwk) and required Key Binding JWT (typ=="kb+jwt", alg=="EdDSA")
//   - Audience binding (both KB-JWT aud and issuer JWT aud, if set, must match expectedAud)
//   - Transaction freshness (KB-JWT nonce == expectedNonce and KB-JWT iat within DefaultMaxKBAge)
//   - Constant-time sd_hash binding over `<Issuer-JWT>~<Disclosures>~`
//   - Salted SHA-256 digest membership for every disclosed claim
func VerifyPresentation(
	presentation string,
	issuerPubKey ed25519.PublicKey,
	expectedAud, expectedNonce string,
	now time.Time,
) (VerifiedPresentation, error) {
	return VerifyPresentationWithRevocation(presentation, issuerPubKey, expectedAud, expectedNonce, now, nil)
}

// VerifyPresentationWithRevocation performs full RFC 9901 SD-JWT+KB verification plus revocation
// checks against both jti and lease_id.
func VerifyPresentationWithRevocation(
	presentation string,
	issuerPubKey ed25519.PublicKey,
	expectedAud, expectedNonce string,
	now time.Time,
	isRevoked RevocationChecker,
) (VerifiedPresentation, error) {
	if expectedAud == "" {
		return VerifiedPresentation{}, ErrAudienceMismatch
	}
	if expectedNonce == "" {
		return VerifiedPresentation{}, ErrInvalidNonce
	}
	segments := strings.Split(presentation, "~")
	if len(segments) < 2 {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	kbSegment := segments[len(segments)-1]
	if kbSegment == "" {
		// RFC 9901 §7.3 Step 2: when Key Binding is required, bearer SD-JWT without KB-JWT MUST be rejected.
		return VerifiedPresentation{}, ErrMissingKeyBinding
	}

	jwsParts := strings.Split(segments[0], ".")
	if len(jwsParts) != 3 {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	if len(issuerPubKey) != ed25519.PublicKeySize {
		return VerifiedPresentation{}, ErrInvalidSignature
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(jwsParts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	signingInput := jwsParts[0] + "." + jwsParts[1]
	if !ed25519.Verify(issuerPubKey, []byte(signingInput), sigBytes) {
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
	nowUnix := now.UTC().Unix()
	if nowUnix >= pay.Exp {
		return VerifiedPresentation{}, ErrTokenExpired
	}
	if pay.Aud != "" && pay.Aud != expectedAud {
		return VerifiedPresentation{}, ErrAudienceMismatch
	}
	if isRevoked != nil {
		if (pay.JTI != "" && isRevoked(pay.JTI)) || (pay.LeaseID != "" && isRevoked(pay.LeaseID)) {
			return VerifiedPresentation{}, ErrTokenRevoked
		}
	}

	holderPub, err := decodeHolderCNF(pay.CNF)
	if err != nil {
		return VerifiedPresentation{}, err
	}

	// Validate Disclosures (RFC 9901 §7.1).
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
		dig := DisclosureDigest(seg)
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

	// Validate Holder Key Binding JWT (RFC 9901 §4.3 & §7.3).
	kbParts := strings.Split(kbSegment, ".")
	if len(kbParts) != 3 {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	kbHdrBytes, err := base64.RawURLEncoding.DecodeString(kbParts[0])
	if err != nil {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	var kbHdr jwtHeader
	if err := json.Unmarshal(kbHdrBytes, &kbHdr); err != nil || kbHdr.Alg != "EdDSA" || kbHdr.Typ != "kb+jwt" {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	kbSigBytes, err := base64.RawURLEncoding.DecodeString(kbParts[2])
	if err != nil || len(kbSigBytes) != ed25519.SignatureSize {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	kbSigningInput := kbParts[0] + "." + kbParts[1]
	if !ed25519.Verify(holderPub, []byte(kbSigningInput), kbSigBytes) {
		return VerifiedPresentation{}, ErrInvalidSignature
	}

	kbPayBytes, err := base64.RawURLEncoding.DecodeString(kbParts[1])
	if err != nil {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	var kbPay kbPayload
	if err := json.Unmarshal(kbPayBytes, &kbPay); err != nil {
		return VerifiedPresentation{}, ErrInvalidToken
	}
	if kbPay.Aud != expectedAud {
		return VerifiedPresentation{}, ErrAudienceMismatch
	}
	if kbPay.Nonce != expectedNonce {
		return VerifiedPresentation{}, ErrInvalidNonce
	}
	if kbPay.Iat <= 0 || kbPay.Iat > nowUnix+int64(maxClockSkew.Seconds()) || nowUnix-kbPay.Iat > int64(DefaultMaxKBAge.Seconds()) {
		return VerifiedPresentation{}, ErrInvalidNonce
	}
	compactWithoutKB := strings.Join(segments[:len(segments)-1], "~") + "~"
	wantSDHash := SDHash(compactWithoutKB)
	if subtle.ConstantTimeCompare([]byte(kbPay.SDHash), []byte(wantSDHash)) != 1 {
		return VerifiedPresentation{}, ErrSDHashMismatch
	}

	return VerifiedPresentation{
		Issuer:    pay.Iss,
		Subject:   pay.Sub,
		Audience:  kbPay.Aud,
		Nonce:     kbPay.Nonce,
		HolderPub: holderPub,
		JTI:       pay.JTI,
		LeaseID:   pay.LeaseID,
		IssuedAt:  pay.Iat,
		ExpiresAt: pay.Exp,
		Claims:    disclosed,
		kbIat:     kbPay.Iat,
	}, nil
}

func isReservedClaim(name string) bool {
	switch name {
	case "_sd", "_sd_alg", "iss", "sub", "aud", "cnf", "jti", "lease_id", "iat", "exp":
		return true
	default:
		return false
	}
}

// SinkProof cryptographically authenticates a sink requesting lease redemption and supplies
// the fresh verifier challenge nonce to bind into the resulting SD-JWT+KB presentation.
type SinkProof struct {
	LeaseID       string `json:"lease_id"`
	SinkID        string `json:"sink_id"`
	VerifierNonce string `json:"verifier_nonce"`
	Iat           int64  `json:"iat"`
	Sig           string `json:"sig"`
}

func hasNullByte(ss ...string) bool {
	for _, s := range ss {
		if strings.IndexByte(s, 0) >= 0 {
			return true
		}
	}
	return false
}

func sinkProofMessage(leaseID, sinkID, verifierNonce string, iat int64) []byte {
	return []byte(fmt.Sprintf(
		"agent-sec.sdjwt.sink-redeem.v1\x00%d:%s\x00%d:%s\x00%d:%s\x00%d",
		len(leaseID), leaseID,
		len(sinkID), sinkID,
		len(verifierNonce), verifierNonce,
		iat,
	))
}

// SignSinkProof signs a lease-redemption request with the sink's Ed25519 private key.
func SignSinkProof(sinkPriv ed25519.PrivateKey, leaseID, sinkID, verifierNonce string, now time.Time) (SinkProof, error) {
	if len(sinkPriv) != ed25519.PrivateKeySize {
		return SinkProof{}, ErrSinkAuthFailed
	}
	if leaseID == "" || sinkID == "" || verifierNonce == "" || hasNullByte(leaseID, sinkID, verifierNonce) {
		return SinkProof{}, ErrSinkAuthFailed
	}
	iat := now.UTC().Unix()
	sig := ed25519.Sign(sinkPriv, sinkProofMessage(leaseID, sinkID, verifierNonce, iat))
	return SinkProof{
		LeaseID:       leaseID,
		SinkID:        sinkID,
		VerifierNonce: verifierNonce,
		Iat:           iat,
		Sig:           base64.RawURLEncoding.EncodeToString(sig),
	}, nil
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

	cred       *Credential
	holderPriv ed25519.PrivateKey
}

type nonceKey struct{ aud, nonce string }

const (
	maxKBAgeSecs       = int64(DefaultMaxKBAge / time.Second)
	maxClockSkewSecs   = int64(maxClockSkew / time.Second)
	nonceRetentionSecs = int64((DefaultMaxKBAge + 2*maxClockSkew) / time.Second)
)

// LeaseManager issues, authenticates, redeems, verifies, and revokes capability leases.
type LeaseManager struct {
	mu                 sync.Mutex
	ledger             *ledger.Ledger
	leases             map[string]*Lease
	jtiToLease         map[string]string
	sinkKeys           map[string]ed25519.PublicKey
	usedRedeemNonces   map[nonceKey]int64
	usedVerifyNonces   map[nonceKey]int64
	maxObservedUnix    int64
	lastNoncePruneUnix int64
}

// NewLeaseManager creates a LeaseManager backed by the provenance ledger.
func NewLeaseManager(l *ledger.Ledger) *LeaseManager {
	return &LeaseManager{
		ledger:           l,
		leases:           make(map[string]*Lease),
		jtiToLease:       make(map[string]string),
		sinkKeys:         make(map[string]ed25519.PublicKey),
		usedRedeemNonces: make(map[nonceKey]int64),
		usedVerifyNonces: make(map[nonceKey]int64),
	}
}

// effectiveClockLocked validates caller clock monotonicity (rejecting backward jumps beyond
// maxClockSkew) and verifies iat freshness against both nowUnix and the monotonic watermark.
func (lm *LeaseManager) effectiveClockLocked(nowUnix, iat int64) (int64, bool) {
	if nowUnix <= 0 || iat <= 0 {
		return 0, false
	}
	if lm.maxObservedUnix > 0 && nowUnix+maxClockSkewSecs < lm.maxObservedUnix {
		return 0, false
	}
	effectiveNow := max(nowUnix, lm.maxObservedUnix)
	if iat > nowUnix+maxClockSkewSecs || effectiveNow-iat > maxKBAgeSecs {
		return 0, false
	}
	return effectiveNow, true
}

func (lm *LeaseManager) advanceClockAndPruneLocked(nowUnix int64) int64 {
	if nowUnix > lm.maxObservedUnix {
		lm.maxObservedUnix = nowUnix
	}
	if lm.maxObservedUnix <= lm.lastNoncePruneUnix {
		return lm.maxObservedUnix
	}
	lm.lastNoncePruneUnix = lm.maxObservedUnix
	for k, ts := range lm.usedRedeemNonces {
		if lm.maxObservedUnix-ts > nonceRetentionSecs {
			delete(lm.usedRedeemNonces, k)
		}
	}
	for k, ts := range lm.usedVerifyNonces {
		if lm.maxObservedUnix-ts > nonceRetentionSecs {
			delete(lm.usedVerifyNonces, k)
		}
	}
	return lm.maxObservedUnix
}

func nonceActiveAtLocked(m map[nonceKey]int64, nk nonceKey, refUnix int64) bool {
	ts, exists := m[nk]
	return exists && refUnix-ts <= nonceRetentionSecs
}

// RegisterSink pins an external sink's Ed25519 public key for authenticated lease redemption.
func (lm *LeaseManager) RegisterSink(sinkID string, sinkPub ed25519.PublicKey) error {
	if sinkID == "" || hasNullByte(sinkID) {
		return errors.New("sdjwt: sinkID must be non-empty without NUL bytes")
	}
	if len(sinkPub) != ed25519.PublicKeySize {
		return errors.New("sdjwt: invalid sink Ed25519 public key length")
	}
	lm.mu.Lock()
	defer lm.mu.Unlock()
	lm.sinkKeys[sinkID] = slices.Clone(sinkPub)
	return nil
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
	return lm.IssueLeaseWithHolder(cred, nil, targetSink, sessionID, allowedClaims, ttl, maxUses)
}

// IssueLeaseWithHolder binds a credential (with explicit external holderPriv if cred was minted
// via IssueBound) to a specific target sink, claim subset, TTL, and max use count.
func (lm *LeaseManager) IssueLeaseWithHolder(
	cred *Credential,
	holderPriv ed25519.PrivateKey,
	targetSink string,
	sessionID string,
	allowedClaims []string,
	ttl time.Duration,
	maxUses int,
) (*Lease, error) {
	if cred == nil {
		return nil, errors.New("sdjwt: credential is nil")
	}
	if targetSink == "" || hasNullByte(targetSink) {
		return nil, errors.New("sdjwt: targetSink must be non-empty without NUL bytes")
	}
	if cred.Audience != "" && cred.Audience != targetSink {
		return nil, ErrAudienceMismatch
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
	now := time.Now().UTC()
	if cred.exp <= 0 || now.Unix() >= cred.exp {
		return nil, ErrTokenExpired
	}
	credExpTime := time.Unix(cred.exp, 0).UTC()
	expiresAt := now.Add(ttl)
	if expiresAt.After(credExpTime) {
		expiresAt = credExpTime
	}

	priv := holderPriv
	if len(priv) == 0 {
		priv = cred.holderPriv
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("sdjwt: holder private key required to mint KB-JWT on lease redemption")
	}
	if !bytesEqual(priv.Public().(ed25519.PublicKey), cred.HolderPub) {
		return nil, errors.New("sdjwt: holder private key does not match credential cnf.jwk")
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
		ExpiresAt:        expiresAt,
		MaxUses:          maxUses,
		CredentialNodeID: cred.LedgerNodeID,
		cred:             cred,
		holderPriv:       slices.Clone(priv),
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

func bytesEqual(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

func (lm *LeaseManager) isLeaseRevokedLocked(l *Lease) bool {
	if l.Revoked {
		return true
	}
	return lm.ledger != nil && l.LedgerNodeID != "" && lm.ledger.IsRevoked(l.LedgerNodeID)
}

func (lm *LeaseManager) verifySinkProofLocked(leaseID string, proof SinkProof, now time.Time) (int64, error) {
	if leaseID == "" || proof.LeaseID != leaseID || proof.SinkID == "" || proof.VerifierNonce == "" ||
		hasNullByte(proof.LeaseID, proof.SinkID, proof.VerifierNonce) {
		return 0, ErrSinkAuthFailed
	}
	sinkPub, ok := lm.sinkKeys[proof.SinkID]
	if !ok || len(sinkPub) != ed25519.PublicKeySize {
		return 0, ErrSinkAuthFailed
	}
	nowUnix := now.UTC().Unix()
	effectiveNow, ok := lm.effectiveClockLocked(nowUnix, proof.Iat)
	if !ok {
		return 0, ErrSinkAuthFailed
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(proof.Sig)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return 0, ErrSinkAuthFailed
	}
	if !ed25519.Verify(sinkPub, sinkProofMessage(proof.LeaseID, proof.SinkID, proof.VerifierNonce, proof.Iat), sigBytes) {
		return 0, ErrSinkAuthFailed
	}
	if nonceActiveAtLocked(lm.usedRedeemNonces, nonceKey{proof.SinkID, proof.VerifierNonce}, effectiveNow) {
		return 0, ErrSinkAuthFailed
	}
	return effectiveNow, nil
}

// RedeemLease verifies cryptographic sink authentication (SinkProof), sink binding, revocation,
// expiry, and max-use limits, then mints an audience- and nonce-bound SD-JWT+KB presentation
// containing ONLY AllowedClaims and logs DISCLOSED_TO.
func (lm *LeaseManager) RedeemLease(leaseID string, proof SinkProof, now time.Time) (string, error) {
	lm.mu.Lock()
	defer lm.mu.Unlock()

	effectiveNow, err := lm.verifySinkProofLocked(leaseID, proof, now)
	if err != nil {
		return "", err
	}
	lease, ok := lm.leases[leaseID]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrLeaseNotFound, leaseID)
	}
	if lease.TargetSink != proof.SinkID {
		return "", fmt.Errorf("%w: expected %q, got %q", ErrLeaseSinkMismatch, lease.TargetSink, proof.SinkID)
	}
	if lm.isLeaseRevokedLocked(lease) {
		reason := lease.RevokedReason
		if reason == "" {
			reason = "ledger blast-radius revocation"
		}
		return "", fmt.Errorf("%w: %s (%s)", ErrLeaseRevoked, leaseID, reason)
	}
	nowUTC := now.UTC()
	if lease.cred == nil || lease.cred.exp <= 0 || effectiveNow >= lease.cred.exp {
		return "", ErrTokenExpired
	}
	if !nowUTC.Before(lease.ExpiresAt) || effectiveNow >= lease.ExpiresAt.UTC().Unix() {
		if !nowUTC.Before(lease.ExpiresAt) || !time.Unix(effectiveNow, 0).UTC().Before(lease.ExpiresAt) {
			return "", fmt.Errorf("%w: %s", ErrLeaseExpired, leaseID)
		}
	}
	if lease.Uses >= lease.MaxUses {
		return "", fmt.Errorf("%w: %s (%d/%d)", ErrLeaseExhausted, leaseID, lease.Uses, lease.MaxUses)
	}

	presentation, jti, err := lease.cred.PresentForLease(
		lease.LeaseID,
		lease.TargetSink,
		proof.VerifierNonce,
		lease.AllowedClaims,
		lease.holderPriv,
		nowUTC,
		lease.ExpiresAt,
	)
	if err != nil {
		return "", err
	}
	committedNow := lm.advanceClockAndPruneLocked(nowUTC.Unix())
	lm.usedRedeemNonces[nonceKey{proof.SinkID, proof.VerifierNonce}] = max(committedNow, proof.Iat)
	lease.Uses++
	lm.jtiToLease[jti] = lease.LeaseID

	if lm.ledger != nil && lease.LedgerNodeID != "" {
		sinkNode, err := lm.ledger.GetOrCreateSink(proof.SinkID, map[string]string{
			"sink": proof.SinkID,
		})
		if err != nil {
			return "", err
		}
		if _, err := lm.ledger.AddEdge(lease.LedgerNodeID, sinkNode.ID, ledger.EdgeDisclosedTo, map[string]string{
			"use_number": strconv.Itoa(lease.Uses),
			"claims":     strings.Join(lease.AllowedClaims, ","),
			"jti":        jti,
			"nonce":      proof.VerifierNonce,
		}); err != nil {
			return "", err
		}
	}
	return presentation, nil
}

// RevokeLease immediately invalidates a lease so future redemptions and already-issued
// lease presentations fail revocation checks, and records REVOKED_BY in the backing ledger.
func (lm *LeaseManager) RevokeLease(leaseID, reason string) error {
	lm.mu.Lock()
	defer lm.mu.Unlock()

	lease, ok := lm.leases[leaseID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrLeaseNotFound, leaseID)
	}
	lease.Revoked = true
	lease.RevokedReason = reason
	if lm.ledger != nil && lease.LedgerNodeID != "" {
		if err := lm.ledger.RecordLeaseRevocation(lease.LedgerNodeID, lease.LeaseID, reason); err != nil {
			return err
		}
	}
	return nil
}

func (lm *LeaseManager) isRevokedIDLocked(jtiOrLeaseID string) bool {
	if lease, ok := lm.leases[jtiOrLeaseID]; ok {
		return lm.isLeaseRevokedLocked(lease)
	}
	if leaseID, ok := lm.jtiToLease[jtiOrLeaseID]; ok {
		if lease, exists := lm.leases[leaseID]; exists {
			return lm.isLeaseRevokedLocked(lease)
		}
	}
	return lm.ledger != nil && lm.ledger.IsRevoked(jtiOrLeaseID)
}

// IsRevoked reports whether the given lease ID or presentation JTI belongs to a revoked lease.
func (lm *LeaseManager) IsRevoked(jtiOrLeaseID string) bool {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	return lm.isRevokedIDLocked(jtiOrLeaseID)
}

// VerifyPresentation verifies an SD-JWT+KB presentation against issuerPubKey, expectedAud,
// expectedNonce, revocation status, AND single-use nonce replay tracking.
func (lm *LeaseManager) VerifyPresentation(
	presentation string,
	issuerPubKey ed25519.PublicKey,
	expectedAud, expectedNonce string,
	now time.Time,
) (VerifiedPresentation, error) {
	vp, err := VerifyPresentationWithRevocation(presentation, issuerPubKey, expectedAud, expectedNonce, now, lm.IsRevoked)
	if err != nil {
		return VerifiedPresentation{}, err
	}
	lm.mu.Lock()
	defer lm.mu.Unlock()
	if (vp.JTI != "" && lm.isRevokedIDLocked(vp.JTI)) || (vp.LeaseID != "" && lm.isRevokedIDLocked(vp.LeaseID)) {
		return VerifiedPresentation{}, ErrTokenRevoked
	}
	nowUnix := now.UTC().Unix()
	effectiveNow, ok := lm.effectiveClockLocked(nowUnix, vp.kbIat)
	if !ok {
		return VerifiedPresentation{}, ErrInvalidNonce
	}
	if effectiveNow >= vp.ExpiresAt {
		return VerifiedPresentation{}, ErrTokenExpired
	}
	nk := nonceKey{expectedAud, expectedNonce}
	if nonceActiveAtLocked(lm.usedVerifyNonces, nk, effectiveNow) {
		return VerifiedPresentation{}, ErrInvalidNonce
	}
	committedNow := lm.advanceClockAndPruneLocked(nowUnix)
	lm.usedVerifyNonces[nk] = max(committedNow, vp.kbIat)
	return vp, nil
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
	if lm.isLeaseRevokedLocked(l) {
		c.Revoked = true
	}
	c.AllowedClaims = slices.Clone(l.AllowedClaims)
	c.cred = nil
	c.holderPriv = nil
	return &c
}
