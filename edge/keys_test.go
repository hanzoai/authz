package edge_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz"
	"hanzo.ai/authz/edge"
)

// serveJWKS publishes a key set and reports how many times it was fetched.
func serveJWKS(t *testing.T, doc any) (url string, hits *int) {
	t.Helper()
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &n
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustMLDSAKey(t *testing.T) (*mldsa.PublicKey, *mldsa.PrivateKey) {
	t.Helper()
	sk, err := authz.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return sk.PublicKey(), sk
}

func mldsaJWK(kid string, pk *mldsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": authz.KtyAKP,
		"alg": authz.AlgMLDSA65,
		"kid": kid,
		"use": "sig",
		"pub": b64u(pk.Bytes()),
	}
}

// A token verifies against the published ML-DSA-65 key its own kid names, end
// to end through the decision — pure post-quantum is the default path.
func TestVerifyThroughPublishedMLDSA65Key(t *testing.T) {
	pk, sk := mustMLDSAKey(t)
	url, hits := serveJWKS(t, map[string]any{"keys": []map[string]any{
		mldsaJWK("cert-hanzo-mldsa65", pk),
	}})

	claims := &authz.Claims{Owner: "acme", PreferredUsername: "alice",
		Orgs: []authz.Membership{{Org: "acme", Role: authz.Member}}}
	claims.Issuer = "https://hanzo.id"
	claims.Subject = "uuid-alice"
	claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
	tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, claims)
	tok.Header["kid"] = "cert-hanzo-mldsa65"
	signed, err := tok.SignedString(sk)
	if err != nil {
		t.Fatal(err)
	}

	keys := edge.NewKeys(url, time.Minute)
	got, err := authz.Verify(signed, keys.Resolve, []string{"https://hanzo.id"})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Owner != "acme" {
		t.Errorf("owner = %q, want acme", got.Owner)
	}

	// The second verification is served from cache — the fetch is per TTL, not per
	// request, or the edge adds a network round-trip to every call it fronts.
	if _, err := authz.Verify(signed, keys.Resolve, []string{"https://hanzo.id"}); err != nil {
		t.Fatalf("second Verify: %v", err)
	}
	if *hits != 1 {
		t.Errorf("fetched the JWKS %d times, want 1", *hits)
	}
}

// While tokens signed before IAM's issuance moved to ML-DSA-65 are still live, the
// verifier reads both: ML-DSA-65 and the classical RS256 / ES256 they carry.
func TestVerifierReadsMLDSA65AndTheClassicalTokensStillLive(t *testing.T) {
	pqPub, pqPriv := mustMLDSAKey(t)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	url, _ := serveJWKS(t, map[string]any{"keys": []map[string]any{
		mldsaJWK("cert-hanzo-mldsa65", pqPub),
		{
			"kty": "RSA", "alg": "RS256", "kid": "cert-hanzo-rsa", "use": "sig",
			"n": b64u(rsaPriv.N.Bytes()), "e": b64u(big.NewInt(int64(rsaPriv.E)).Bytes()),
		},
		{
			"kty": "EC", "alg": "ES256", "kid": "cert-hanzo-ec", "use": "sig", "crv": "P-256",
			"x": b64u(ecPriv.X.Bytes()), "y": b64u(ecPriv.Y.Bytes()),
		},
	}})

	sign := func(method jwt.SigningMethod, key any, kid string) string {
		t.Helper()
		c := &authz.Claims{Owner: "acme", PreferredUsername: "alice",
			Orgs: []authz.Membership{{Org: "acme", Role: authz.Member}}}
		c.Issuer = "https://hanzo.id"
		c.Subject = "uuid-alice"
		c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
		tok := jwt.NewWithClaims(method, c)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// A verifier reads ML-DSA-65 by default and the classical algorithms only when it
	// names them: the keys are published either way, the algorithm is what is gated.
	pq := edge.NewVerifier(url, []string{"https://hanzo.id"}, nil, time.Minute)
	legacy := edge.NewVerifier(url, []string{"https://hanzo.id"}, nil, time.Minute, authz.WithLegacyClassicalCrypto())
	for name, tok := range map[string]string{
		"ML-DSA-65": sign(authz.SigningMethodMLDSA65, pqPriv, "cert-hanzo-mldsa65"),
		"RS256":     sign(jwt.SigningMethodRS256, rsaPriv, "cert-hanzo-rsa"),
		"ES256":     sign(jwt.SigningMethodES256, ecPriv, "cert-hanzo-ec"),
	} {
		if _, err := legacy.VerifyRaw(tok); err != nil {
			t.Errorf("%s token refused by a verifier that reads classical: %v", name, err)
		}
		_, err := pq.VerifyRaw(tok)
		if (name == "ML-DSA-65") != (err == nil) {
			t.Errorf("%s token under the default verifier: err = %v", name, err)
		}
	}
}

// A token signed by a key the publisher never published does not verify, however
// well-formed it is. This is the forged-issuer case.
func TestForeignKeyDoesNotVerify(t *testing.T) {
	publishedPub, _ := mustMLDSAKey(t)
	_, attackerPriv := mustMLDSAKey(t)
	url, _ := serveJWKS(t, map[string]any{"keys": []map[string]any{
		mldsaJWK("cert-hanzo-mldsa65", publishedPub),
	}})

	claims := &authz.Claims{Owner: authz.AdminOrg, PreferredUsername: "root",
		Orgs: []authz.Membership{{Org: authz.AdminOrg, Role: authz.Admin}}}
	claims.Issuer = "https://hanzo.id"
	claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
	tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, claims)
	tok.Header["kid"] = "cert-hanzo-mldsa65" // names the real key, signed with another
	signed, _ := tok.SignedString(attackerPriv)

	keys := edge.NewKeys(url, time.Minute)
	if _, err := authz.Verify(signed, keys.Resolve, []string{"https://hanzo.id"}); err == nil {
		t.Fatal("a token signed by an unpublished key verified")
	}
}

// An EC point that is not on the named curve is not a key. Materializing one is
// the invalid-curve attack, so it must resolve to nothing.
func TestPointOffTheCurveIsNotAKey(t *testing.T) {
	good, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	url, _ := serveJWKS(t, map[string]any{"keys": []map[string]any{
		{"kty": "EC", "kid": "off-curve", "crv": "P-256",
			"x": b64u(good.X.Bytes()), "y": b64u(new(big.Int).Add(good.Y, big.NewInt(1)).Bytes())},
		{"kty": "EC", "kid": "on-curve", "crv": "P-256",
			"x": b64u(good.X.Bytes()), "y": b64u(good.Y.Bytes())},
	}})

	keys := edge.NewKeys(url, time.Minute)
	if got := keys.Resolve("off-curve"); len(got) != 0 {
		t.Errorf("a point off the curve resolved to %d keys", len(got))
	}
	if got := keys.Resolve("on-curve"); len(got) != 1 {
		t.Errorf("a valid EC key resolved to %d keys, want 1", len(got))
	}
}

// Degenerate RSA exponents, truncated/unsupported MLDSA entries, and unknown
// key types resolve to nothing without denying valid sibling keys in the set.
func TestUnusableKeysAreSkippedWithoutDenyingTheSet(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pqPub, _ := mustMLDSAKey(t)
	url, _ := serveJWKS(t, map[string]any{"keys": []map[string]any{
		{"kty": "RSA", "kid": "even-exponent", "n": b64u(priv.N.Bytes()), "e": b64u([]byte{4})},
		{"kty": "RSA", "kid": "unit-exponent", "n": b64u(priv.N.Bytes()), "e": b64u([]byte{1})},
		{"kty": "AKP", "alg": "ML-DSA-65", "kid": "truncated-mldsa", "pub": b64u([]byte("raw"))},
		{"kty": "AKP", "alg": "ML-DSA-44", "kid": "wrong-mldsa-alg", "pub": b64u(pqPub.Bytes())},
		{"kty": "AKP", "kid": "no-alg", "pub": b64u(pqPub.Bytes())},
		{"kty": "MLDSA", "alg": "ML-DSA-65", "kid": "retired-kty-wrong-alg", "x": b64u(pqPub.Bytes())},
		{"kty": "MLDSA", "alg": "MLDSA65", "kid": "retired-truncated", "x": b64u([]byte("raw"))},
		mldsaJWK("valid-mldsa", pqPub),
	}})

	keys := edge.NewKeys(url, time.Minute)
	for _, kid := range []string{"even-exponent", "unit-exponent", "truncated-mldsa", "wrong-mldsa-alg", "no-alg", "retired-kty-wrong-alg", "retired-truncated"} {
		if got := keys.Resolve(kid); len(got) != 0 {
			t.Errorf("%s resolved to %d keys, want none", kid, len(got))
		}
	}
	if got := keys.Resolve("valid-mldsa"); len(got) != 1 {
		t.Errorf("the usable MLDSA65 key resolved to %d keys, want 1 — one bad entry denied the set", len(got))
	}
	// An unnamed key can never be reached by a token, so it is not indexed at all.
	if got := keys.Resolve(""); got != nil {
		t.Error("an empty kid resolved to a key")
	}
}

// An unreachable publisher must not 401 the estate: a failed refresh keeps serving
// what is already held. Failing closed on every token would turn one publisher
// blip into an outage.
func TestStaleKeysSurviveAFailedRefresh(t *testing.T) {
	pqPub, _ := mustMLDSAKey(t)
	up := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
			mldsaJWK("cert-hanzo-mldsa65", pqPub),
		}})
	}))
	defer srv.Close()

	keys := edge.NewKeys(srv.URL, time.Nanosecond) // every lookup refreshes
	if len(keys.Resolve("cert-hanzo-mldsa65")) != 1 {
		t.Fatal("the first fetch resolved no key")
	}
	up = false
	if len(keys.Resolve("cert-hanzo-mldsa65")) != 1 {
		t.Error("a failed refresh dropped keys that were already held")
	}
}

// With no keys ever held, a failed fetch resolves nothing — the honest answer, and
// the one that denies rather than admits.
func TestNoKeysMeansNoVerification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	keys := edge.NewKeys(srv.URL, time.Minute)
	if got := keys.Resolve("cert-hanzo-mldsa65"); got != nil {
		t.Error("an unreachable publisher resolved a key")
	}
	if _, err := authz.Verify("not.a.token", keys.Resolve, []string{"https://hanzo.id"}); err == nil {
		t.Error("verification succeeded with no key material")
	}
}

// The Verifier is the whole check in one place: keys, issuer, audience. These are
// the two mistakes each hand-written copy made — one tried every key in the set
// instead of the one the token named, another skipped the issuer comparison when its
// configured issuer was empty.
func TestVerifierRefusesWhatTheCopiesAccepted(t *testing.T) {
	pub, priv := mustMLDSAKey(t)
	otherPub, otherPriv := mustMLDSAKey(t)
	url, _ := serveJWKS(t, map[string]any{"keys": []map[string]any{
		mldsaJWK("cert-hanzo-mldsa65", pub),
		mldsaJWK("cert-other-mldsa65", otherPub),
	}})

	mint := func(key *mldsa.PrivateKey, kid, issuer, aud string) string {
		c := &authz.Claims{Owner: "acme", PreferredUsername: "alice",
			Orgs: []authz.Membership{{Org: "acme", Role: authz.Member}}}
		c.Issuer = issuer
		c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
		if aud != "" {
			c.Audience = []string{aud}
		}
		tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, c)
		if kid != "" {
			tok.Header["kid"] = kid
		}
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	v := edge.NewVerifier(url, []string{"https://hanzo.id"}, []string{"hanzo-console"}, time.Minute)

	if _, err := v.VerifyRaw(mint(priv, "cert-hanzo-mldsa65", "https://hanzo.id", "hanzo-console")); err != nil {
		t.Fatalf("a good token was refused: %v", err)
	}

	// Signed by a key that IS published, but under a kid the token does not name.
	// A reader that loops over every key in the set accepts this; naming a key is
	// the whole point of `kid`.
	if _, err := v.VerifyRaw(mint(otherPriv, "cert-hanzo-mldsa65", "https://hanzo.id", "hanzo-console")); err == nil {
		t.Error("a token verified against a key it did not name")
	}
	// No kid at all — refused rather than tried against the set.
	if _, err := v.VerifyRaw(mint(priv, "", "https://hanzo.id", "hanzo-console")); err == nil {
		t.Error("a token naming no key verified")
	}
	// A foreign issuer.
	if _, err := v.VerifyRaw(mint(priv, "cert-hanzo-mldsa65", "https://evil.test", "hanzo-console")); err == nil {
		t.Error("a foreign issuer verified")
	}
	// An audience outside the allowlist.
	if _, err := v.VerifyRaw(mint(priv, "cert-hanzo-mldsa65", "https://hanzo.id", "someone-elses-app")); err == nil {
		t.Error("an unaccepted audience verified")
	}
	// Absent is distinct from invalid, so a caller can fall through instead of refusing.
	if _, err := v.VerifyRaw(""); !errors.Is(err, edge.ErrNoToken) {
		t.Errorf("an absent credential gave %v, want ErrNoToken", err)
	}

	// An EMPTY issuer allowlist must refuse everything. The copies made this a
	// skipped comparison, which accepts a token from any issuer.
	blind := edge.NewVerifier(url, nil, nil, time.Minute)
	if _, err := blind.VerifyRaw(mint(priv, "cert-hanzo-mldsa65", "https://evil.test", "")); err == nil {
		t.Error("a verifier with no configured issuer accepted a foreign one")
	}

	// The credential is read off the request too, not only passed in raw.
	h := http.Header{}
	h.Set("Authorization", "Bearer "+mint(priv, "cert-hanzo-mldsa65", "https://hanzo.id", "hanzo-console"))
	if _, err := v.Verify(h); err != nil {
		t.Errorf("Verify(Headers): %v", err)
	}
}

// A deployment fronts several brands and each signs under its own issuer. A single
// expected issuer cannot express that, and the service that needed it wrote its own
// reader rather than go without — so the allowlist is why that reader can now go.
func TestIssuerAllowlistAdmitsEveryBrandAndNothingElse(t *testing.T) {
	pub, priv := mustMLDSAKey(t)
	url, _ := serveJWKS(t, map[string]any{"keys": []map[string]any{
		mldsaJWK("k", pub),
	}})

	mint := func(issuer string) string {
		c := &authz.Claims{Owner: "acme", PreferredUsername: "a",
			Orgs: []authz.Membership{{Org: "acme", Role: authz.Member}}}
		c.Issuer = issuer
		c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
		tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, c)
		tok.Header["kid"] = "k"
		s, _ := tok.SignedString(priv)
		return s
	}

	brands := []string{"https://hanzo.id", "https://lux.id", "https://zoo.id"}
	v := edge.NewVerifier(url, brands, nil, time.Minute)
	for _, iss := range brands {
		if _, err := v.VerifyRaw(mint(iss)); err != nil {
			t.Errorf("brand issuer %s was refused: %v", iss, err)
		}
	}
	for _, iss := range []string{"https://evil.test", "https://hanzo.id.evil.test", "https://hanzo.id/", ""} {
		if _, err := v.VerifyRaw(mint(iss)); err == nil {
			t.Errorf("issuer %q was trusted", iss)
		}
	}
}

// VerifyHeld answers from the keys already held and never reaches the publisher:
// nothing held is no verification, a held key verifies even past its TTL, and the
// rule is the same one VerifyRaw applies.
func TestVerifyHeldNeverFetches(t *testing.T) {
	pub, priv := mustMLDSAKey(t)
	url, hits := serveJWKS(t, map[string]any{"keys": []map[string]any{
		mldsaJWK("cert-hanzo-mldsa65", pub),
	}})
	sign := func(iss string) string {
		t.Helper()
		claims := &authz.Claims{Owner: "acme"}
		claims.Issuer = iss
		claims.Subject = "uuid-alice"
		claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
		tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, claims)
		tok.Header["kid"] = "cert-hanzo-mldsa65"
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	good := sign("https://hanzo.id")
	v := edge.NewVerifier(url, []string{"https://hanzo.id"}, nil, time.Nanosecond)

	if _, err := v.VerifyHeld(good); err == nil {
		t.Fatal("verified with no key held")
	}
	if *hits != 0 {
		t.Fatalf("VerifyHeld fetched the JWKS %d times, want 0", *hits)
	}
	if _, err := v.VerifyRaw(good); err != nil {
		t.Fatalf("VerifyRaw: %v", err)
	}
	fetched := *hits
	for range 3 {
		got, err := v.VerifyHeld(good) // the held set is past its 1ns TTL
		if err != nil || got.Subject != "uuid-alice" {
			t.Fatalf("VerifyHeld with the key held: %v, %v", got, err)
		}
	}
	if *hits != fetched {
		t.Fatalf("VerifyHeld fetched: %d fetches after, %d before", *hits, fetched)
	}
	if _, err := v.VerifyHeld(sign("https://evil.example")); err == nil {
		t.Fatal("VerifyHeld admitted an issuer outside the allowlist")
	}
}

// The first spelling of the ML-DSA-65 JWK ("kty": "MLDSA", raw key in "x") resolves
// to the same verification key as the registered AKP form, beside it in one set.
func TestRetiredKeyTypeResolvesBesideTheRegisteredForm(t *testing.T) {
	pqPub, _ := mustMLDSAKey(t)
	url, _ := serveJWKS(t, map[string]any{"keys": []map[string]any{
		{"kty": "MLDSA", "alg": "MLDSA65", "kid": "retired", "use": "sig", "x": b64u(pqPub.Bytes())},
		mldsaJWK("registered", pqPub),
	}})
	keys := edge.NewKeys(url, time.Minute)
	for _, kid := range []string{"retired", "registered"} {
		got := keys.Resolve(kid)
		if len(got) != 1 {
			t.Fatalf("%s resolved to %d keys, want 1", kid, len(got))
		}
	}
}
