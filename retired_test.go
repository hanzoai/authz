package authz_test

import (
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"hanzo.ai/authz"
)

// mintRetired signs a token the way IAM did before the registered JOSE form: header
// alg MLDSA65, the same ML-DSA-65 signature over the same JWS signing input.
func mintRetired(t *testing.T, sk *mldsa.PrivateKey, header map[string]any, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := enc(h) + "." + enc(c)
	sig, err := sk.Sign(nil, []byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + enc(sig)
}

func retiredClaims(exp time.Time) map[string]any {
	return map[string]any{
		"iss": "https://hanzo.ai", "sub": "admin/hanzo-ci", "owner": "hanzo",
		"type": "application", "tokenType": "access-token", "exp": exp.Unix(),
	}
}

func TestRetiredSpellingVerifiesWhileItIsRead(t *testing.T) {
	sk, _ := authz.GenerateKey()
	other, _ := authz.GenerateKey()
	keys := func(kid string) []crypto.PublicKey {
		if kid == "cert-hanzo-mldsa65" {
			return []crypto.PublicKey{sk.PublicKey()}
		}
		return nil
	}
	issuers := []string{"https://hanzo.ai"}
	hdr := map[string]any{"alg": "MLDSA65", "kid": "cert-hanzo-mldsa65", "typ": "JWT"}

	tok := mintRetired(t, sk, hdr, retiredClaims(time.Now().Add(time.Hour)))
	c, err := authz.Verify(tok, keys, issuers)
	if err != nil {
		t.Fatalf("a token under the retired alg did not verify: %v", err)
	}
	if !c.Program() || c.Owner != "hanzo" || c.Subject != "admin/hanzo-ci" {
		t.Fatalf("claims = %+v", c)
	}

	for name, bad := range map[string]string{
		"expired":       mintRetired(t, sk, hdr, retiredClaims(time.Now().Add(-time.Hour))),
		"no expiry":     mintRetired(t, sk, hdr, map[string]any{"iss": "https://hanzo.ai"}),
		"other issuer":  mintRetired(t, sk, hdr, map[string]any{"iss": "https://evil.example", "exp": time.Now().Add(time.Hour).Unix()}),
		"other key":     mintRetired(t, other, hdr, retiredClaims(time.Now().Add(time.Hour))),
		"unknown kid":   mintRetired(t, sk, map[string]any{"alg": "MLDSA65", "kid": "nope"}, retiredClaims(time.Now().Add(time.Hour))),
		"no kid":        mintRetired(t, sk, map[string]any{"alg": "MLDSA65"}, retiredClaims(time.Now().Add(time.Hour))),
		"tampered body": tok[:strings.IndexByte(tok, '.')+1] + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://hanzo.ai","owner":"admin","exp":4102444800}`)) + tok[strings.LastIndexByte(tok, '.'):],
		"short sig":     tok[:strings.LastIndexByte(tok, '.')+1] + "AAAA",
		"two parts":     tok[:strings.LastIndexByte(tok, '.')],
	} {
		if _, err := authz.Verify(bad, keys, issuers); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// The registry stays clean: the retired name is read here and registered nowhere.
	if _, err := authz.Verify(tok, nil, issuers); err == nil {
		t.Error("verified with no key material")
	}
	if _, err := authz.Verify(tok, keys, nil); err == nil {
		t.Error("verified with no trusted issuer")
	}
}

func TestRetiredPublicKey(t *testing.T) {
	sk, _ := authz.GenerateKey()
	x := base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
	for _, alg := range []string{"", "MLDSA65"} {
		pk, err := authz.RetiredPublicKey(alg, x)
		if err != nil || !pk.Equal(sk.PublicKey()) {
			t.Errorf("alg %q: %v", alg, err)
		}
	}
	for name, c := range map[string][2]string{
		"registered alg":  {"ML-DSA-65", x},
		"truncated":       {"MLDSA65", "AAAA"},
		"standard base64": {"MLDSA65", base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes()) + "="},
		"empty":           {"MLDSA65", ""},
	} {
		if _, err := authz.RetiredPublicKey(c[0], c[1]); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
