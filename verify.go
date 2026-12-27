// Reading a token: the same library the issuer signs with.
//
// IAM signs in internal/oidc with golang-jwt/v5. The three readers that grew in
// its absence all used a different library, and a reader in a different library
// from the signer is free to disagree with it about what was signed. This one
// verifies exactly what IAM produces.

package authz

import (
	"crypto"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Keys resolves the public keys a token's `kid` may be verified against.
//
// Key material is an INPUT. Fetching a JWKS is I/O and must not live in a
// stateless leaf, or "stateless" quietly acquires a network dependency on the one
// path every request takes: the edge owns the fetch and the cache, and hands the
// result here. A nil Keys, or one that resolves nothing, verifies nothing.
type Keys func(kid string) []crypto.PublicKey

// pqAlgs are the JOSE `alg` values every Verify admits: ML-DSA-65 in its registered
// form. The first spelling IAM issued ("MLDSA65") is admitted separately, for
// verification only (retired.go), until the stage that removes it.
//
// Classical RS/ES algorithms are refused fail-closed unless a caller names them with
// WithLegacyClassicalCrypto. Only a service that must still read a person's token
// signed before IAM's issuance moved to ML-DSA-65 does, and it does so until the
// stage that deletes the option.
var pqAlgs = []string{AlgMLDSA65}

// legacyClassicalAlgs are admitted ONLY when a caller passes WithLegacyClassicalCrypto.
var legacyClassicalAlgs = []string{"RS256", "RS512", "ES256", "ES384", "ES512"}

var (
	pqAndLegacyAlgs = slices.Concat(pqAlgs, legacyClassicalAlgs)
	pqParser        = jwt.NewParser(
		jwt.WithValidMethods(pqAlgs),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(leeway),
	)
	legacyParser = jwt.NewParser(
		jwt.WithValidMethods(pqAndLegacyAlgs),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(leeway),
	)
)

// VerifyOption configures optional verification behavior on Verify and edge.NewVerifier.
type VerifyOption func(*verifyConfig)

type verifyConfig struct {
	allowLegacyClassical bool
}

// WithLegacyClassicalCrypto explicitly opts into verifying legacy classical JWT
// algorithms (RS256, RS512, ES256, ES384, ES512) alongside ML-DSA-65.
//
// WARNING: classical signatures are quantum-vulnerable, and an RSA key that has ever
// left its custodian forges any identity. Enable this option ONLY for an explicit,
// time-bounded migration window; never enable it silently.
func WithLegacyClassicalCrypto() VerifyOption {
	return func(c *verifyConfig) { c.allowLegacyClassical = true }
}

// leeway is the clock skew tolerated on exp and nbf, matching what the edge has
// been running with. Two spans of it is the widest a token's life can be stretched
// by disagreeing clocks.
const leeway = 2 * time.Minute

// Verify parses token, verifies its signature against the keys its `kid` names,
// and validates issuer and expiry. It returns the claims IAM signed.
//
// By default Verify admits ML-DSA-65 only (and the first spelling of it, verify-only,
// for as long as retired.go exists) and refuses RS256, RS512, ES256, ES384 and ES512
// fail-closed. A caller that must still read classical tokens passes
// [WithLegacyClassicalCrypto].
//
// issuers is an ALLOWLIST, because one deployment fronts several brands and each
// signs under its own issuer (hanzo.id, lux.id, zoo.id, plus whatever a white-label
// deployment adds). A single expected issuer cannot express that, and the service
// that needed it wrote its own reader rather than go without.
//
// Verified: the algorithm (against the configured allowlist, before any signature
// check), the `kid` (required — a token with no key id is refused rather than
// tried against every key in the set, which is how a reader ends up accepting a
// signature from a key the token never named), the signature, the issuer, and
// expiry with leeway.
//
// FAIL-SECURE IN BOTH DIRECTIONS on the issuer. An EMPTY allowlist matches nothing
// and refuses every token — a misconfiguration that empties it must reject rather
// than silently disable the check, which is what happens when a comparison is made
// conditional on having something to compare against. A non-empty allowlist refuses
// any issuer outside it, and the comparison is VERBATIM.
//
// The AUDIENCE is deliberately NOT verified. IAM sets aud per RFC 8707 to the
// requesting CLIENT (audienceFor: the client id, or "<clientId>-org-<org>" for a
// shared application, or an explicit resource indicator). It therefore names which
// client asked for the token, not which resource server may accept it — so a
// resource server checking it must enumerate every client id in the estate, and
// each new console 401s every user until someone adds it to a list. That list is
// exactly the drift this package exists to remove. The claim is returned in
// RegisteredClaims.Audience, so a service that IS a named audience (a per-org KMS
// identity checking "<owner>-platform-kms", which Machine already does) checks the
// one value it owns rather than maintaining a registry of everyone else's.
func Verify(token string, keys Keys, issuers []string, opts ...VerifyOption) (*Claims, error) {
	if token == "" {
		return nil, errors.New("authz: no token")
	}
	if keys == nil {
		return nil, errors.New("authz: no key material")
	}
	if len(issuers) == 0 {
		return nil, errors.New("authz: no trusted issuer")
	}
	if kid, ok := retiredHeader(token); ok {
		return verifyRetired(token, kid, keys, issuers)
	}
	var cfg verifyConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	parser := pqParser
	if cfg.allowLegacyClassical {
		parser = legacyParser
	}
	var c Claims
	_, err := parser.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("authz: token names no key id")
		}
		found := keys(kid)
		if len(found) == 0 {
			return nil, fmt.Errorf("authz: no key for id %q", kid)
		}
		if len(found) == 1 {
			return found[0], nil
		}
		set := jwt.VerificationKeySet{Keys: make([]jwt.VerificationKey, len(found))}
		for i, k := range found {
			set.Keys[i] = k
		}
		return set, nil
	})
	if err != nil {
		return nil, fmt.Errorf("authz: %w", err)
	}
	// The issuer is checked HERE rather than through jwt.WithIssuer because that
	// option takes ONE value. Checking it after the signature holds is the same order
	// the library uses; an unverified `iss` is not evidence of anything either way.
	if slices.Contains(issuers, c.Issuer) {
		return &c, nil
	}
	return nil, fmt.Errorf("authz: issuer %q is not trusted", c.Issuer)
}

// IsAPIKey reports whether a credential is an opaque key rather than a JWT. It
// carries no claims and no signature to check, so it is resolved by IAM (which
// holds the key) and never parsed here.
func IsAPIKey(token string) bool {
	if len(token) < 3 {
		return false
	}
	switch token[:3] {
	case "hk-", "sk-", "pk-", "fw_", "hz_":
		return true
	}
	return false
}
