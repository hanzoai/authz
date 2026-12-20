package authz_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz"
)

// A signature that is not ML-DSA-65 is refused unless the caller names the classical
// option: RS256 under an RSA key that left its custodian forges any identity, so the
// default has to stay closed for every service that is not still reading persons.
func TestClassicalIsRefusedUnlessNamed(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	claims := &authz.Claims{Owner: "admin", PreferredUsername: "root", RegisteredClaims: jwt.RegisteredClaims{
		Issuer: "https://hanzo.id", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "cert-built-in"
	raw, err := tok.SignedString(rk)
	if err != nil {
		t.Fatal(err)
	}
	keys := func(string) []crypto.PublicKey { return []crypto.PublicKey{&rk.PublicKey} }
	issuers := []string{"https://hanzo.id"}

	if _, err := authz.Verify(raw, keys, issuers); err == nil {
		t.Fatal("RS256 verified with no opt-in")
	}
	c, err := authz.Verify(raw, keys, issuers, authz.WithLegacyClassicalCrypto())
	if err != nil || c.Owner != "admin" {
		t.Fatalf("RS256 with the opt-in: %v", err)
	}
}

// The retired spelling is recognised only by the exact JWS header key "alg". The JSON
// decoder folds case, so a header that carries "alg":"none" beside "ALG":"MLDSA65"
// would otherwise route to the retired path while golang-jwt reads "none".
func TestRetiredHeaderIsReadExactly(t *testing.T) {
	sk, _ := authz.GenerateKey()
	keys := func(string) []crypto.PublicKey { return []crypto.PublicKey{sk.PublicKey()} }
	issuers := []string{"https://hanzo.ai"}
	claims := retiredClaims(time.Now().Add(time.Hour))

	for name, hdr := range map[string]map[string]any{
		"alg none beside ALG": {"alg": "none", "kid": "k", "ALG": "MLDSA65"},
		"only ALG":            {"ALG": "MLDSA65", "kid": "k"},
		"KID only":            {"alg": "MLDSA65", "KID": "k"},
	} {
		if _, err := authz.Verify(mintRetired(t, sk, hdr, claims), keys, issuers); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	if _, err := authz.Verify(mintRetired(t, sk, map[string]any{"alg": "MLDSA65", "kid": "k"}, claims), keys, issuers); err != nil {
		t.Fatalf("the exact header no longer verifies: %v", err)
	}
}
