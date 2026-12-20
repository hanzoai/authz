package authz_test

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz"
)

func mintMLDSA(t *testing.T, sk *mldsa.PrivateKey, kid, iss string) string {
	t.Helper()
	c := &authz.Claims{Owner: "acme"}
	c.Issuer = iss
	c.Subject = "uuid"
	c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
	tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, c)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(sk)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSigningMethodIsRegisteredUnderTheJOSEName(t *testing.T) {
	if authz.AlgMLDSA65 != "ML-DSA-65" || authz.KtyAKP != "AKP" {
		t.Fatalf("alg=%q kty=%q", authz.AlgMLDSA65, authz.KtyAKP)
	}
	if jwt.GetSigningMethod("ML-DSA-65") == nil {
		t.Fatal("ML-DSA-65 is not registered with golang-jwt")
	}
	if jwt.GetSigningMethod("MLDSA65") != nil {
		t.Fatal("the retired MLDSA65 name is still registered")
	}
}

func TestSignVerifyRoundTripAndHeader(t *testing.T) {
	sk, err := authz.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signed := mintMLDSA(t, sk, "k1", "https://hanzo.id")
	hdr := strings.SplitN(signed, ".", 2)[0]
	raw, err := jwt.NewParser().DecodeSegment(hdr)
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	if h["alg"] != "ML-DSA-65" || h["kid"] != "k1" || h["typ"] != "JWT" {
		t.Fatalf("header = %v", h)
	}
	sig, err := jwt.NewParser().DecodeSegment(signed[strings.LastIndex(signed, ".")+1:])
	if err != nil || len(sig) != mldsa.MLDSA65SignatureSize {
		t.Fatalf("signature is %d bytes (err %v), want %d", len(sig), err, mldsa.MLDSA65SignatureSize)
	}
	got, err := authz.Verify(signed, func(string) []crypto.PublicKey { return []crypto.PublicKey{sk.PublicKey()} }, []string{"https://hanzo.id"})
	if err != nil || got.Owner != "acme" {
		t.Fatalf("Verify: %v %v", got, err)
	}
}

func TestSigningMethodRefusesTheWrongKeysAndShapes(t *testing.T) {
	sk, _ := authz.GenerateKey()
	other, _ := authz.GenerateKey()
	m := authz.SigningMethodMLDSA65
	in := "a.b"
	if _, err := m.Sign(in, "not-a-key"); err != jwt.ErrInvalidKeyType {
		t.Errorf("Sign(string) = %v", err)
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := m.Sign(in, rk); err != jwt.ErrInvalidKeyType {
		t.Errorf("Sign(rsa) = %v", err)
	}
	sk44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	if _, err := m.Sign(in, sk44); err != jwt.ErrInvalidKeyType {
		t.Errorf("Sign(ML-DSA-44 key) = %v", err)
	}
	if err := m.Verify(in, nil, sk44.PublicKey()); err != jwt.ErrInvalidKeyType {
		t.Errorf("Verify(ML-DSA-44 key) = %v", err)
	}
	sig, _ := m.Sign(in, sk)
	if err := m.Verify(in, sig, sk.PublicKey()); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := m.Verify(in, sig, other.PublicKey()); err != jwt.ErrSignatureInvalid {
		t.Errorf("Verify(other key) = %v", err)
	}
	if err := m.Verify(in+"x", sig, sk.PublicKey()); err != jwt.ErrSignatureInvalid {
		t.Errorf("Verify(tampered input) = %v", err)
	}
	if err := m.Verify(in, sig[:len(sig)-1], sk.PublicKey()); err != jwt.ErrSignatureInvalid {
		t.Errorf("Verify(short) = %v", err)
	}
	if err := m.Verify(in, append(append([]byte{}, sig...), 0), sk.PublicKey()); err != jwt.ErrSignatureInvalid {
		t.Errorf("Verify(long) = %v", err)
	}
	// The signature is over the EMPTY context: one made under a context never verifies.
	ctxSig, err := sk.Sign(nil, []byte(in), &mldsa.Options{Context: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(in, ctxSig, sk.PublicKey()); err != jwt.ErrSignatureInvalid {
		t.Errorf("Verify(context-bound signature) = %v", err)
	}
}

func TestJWKRoundTripAndValidation(t *testing.T) {
	sk, _ := authz.GenerateKey()
	priv := authz.PrivateJWK("k1", sk)
	raw, _ := json.Marshal(priv)
	var wire map[string]any
	_ = json.Unmarshal(raw, &wire)
	if wire["kty"] != "AKP" || wire["alg"] != "ML-DSA-65" || wire["kid"] != "k1" || wire["use"] != "sig" {
		t.Fatalf("private jwk = %v", wire)
	}
	back, err := authz.ParseJWK(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := back.PrivateKey()
	if err != nil || !got.Equal(sk) {
		t.Fatalf("private round trip: %v", err)
	}
	pub := authz.PublicJWK("k1", sk.PublicKey())
	if pub.Priv != "" {
		t.Fatal("a public JWK carries priv")
	}
	pk, err := pub.PublicKey()
	if err != nil || !pk.Equal(sk.PublicKey()) {
		t.Fatalf("public round trip: %v", err)
	}
	if _, err := pub.PrivateKey(); err == nil {
		t.Error("a public JWK produced a private key")
	}

	bad := map[string]func(j *authz.JWK){
		"kty":         func(j *authz.JWK) { j.Kty = "OKP" },
		"alg missing": func(j *authz.JWK) { j.Alg = "" },
		"alg 44":      func(j *authz.JWK) { j.Alg = "ML-DSA-44" },
		"old alg":     func(j *authz.JWK) { j.Alg = "MLDSA65" },
		"use enc":     func(j *authz.JWK) { j.Use = "enc" },
		"pub short":   func(j *authz.JWK) { j.Pub = j.Pub[:len(j.Pub)-4] },
		"pub padded":  func(j *authz.JWK) { j.Pub += "=" },
		"pub empty":   func(j *authz.JWK) { j.Pub = "" },
	}
	for name, mut := range bad {
		j := pub
		mut(&j)
		if _, err := j.PublicKey(); err == nil {
			t.Errorf("%s: PublicKey accepted a malformed JWK", name)
		}
	}
	other, _ := authz.GenerateKey()
	mixed := priv
	mixed.Pub = authz.PublicJWK("k1", other.PublicKey()).Pub
	if _, err := mixed.PrivateKey(); err == nil {
		t.Error("PrivateKey accepted a pub that is not the seed's key")
	}
	short := priv
	short.Priv = short.Priv[:len(short.Priv)-4]
	if _, err := short.PrivateKey(); err == nil {
		t.Error("PrivateKey accepted a short seed")
	}
}

// The seed is the private key: the same 32 bytes always derive the same public key.
func TestSeedDerivesTheKey(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, mldsa.PrivateKeySize)
	a, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if !a.PublicKey().Equal(b.PublicKey()) {
		t.Fatal("same seed, different key")
	}
	if len(a.PublicKey().Bytes()) != mldsa.MLDSA65PublicKeySize {
		t.Fatal("public key is not 1952 bytes")
	}
}

func TestVerifyRefusesAlgorithmConfusion(t *testing.T) {
	sk, _ := authz.GenerateKey()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	issuers := []string{"https://hanzo.id"}
	pqKeys := func(string) []crypto.PublicKey { return []crypto.PublicKey{sk.PublicKey()} }
	rsaKeys := func(string) []crypto.PublicKey { return []crypto.PublicKey{&rk.PublicKey} }

	claims := func() *authz.Claims {
		c := &authz.Claims{Owner: "acme"}
		c.Issuer = "https://hanzo.id"
		c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
		return c
	}
	// An RS256 token whose kid names the ML-DSA key (and the reverse) never verifies.
	rs := jwt.NewWithClaims(jwt.SigningMethodRS256, claims())
	rs.Header["kid"] = "k"
	rsTok, _ := rs.SignedString(rk)
	if _, err := authz.Verify(rsTok, pqKeys, issuers); err == nil {
		t.Error("an RS256 token verified against an ML-DSA-65 key")
	}
	if _, err := authz.Verify(mintMLDSA(t, sk, "k", "https://hanzo.id"), rsaKeys, issuers); err == nil {
		t.Error("an ML-DSA-65 token verified against an RSA key")
	}
	// alg none, HMAC, and the retired MLDSA65 name are refused before any key is read.
	for _, hdr := range []string{`{"alg":"none","kid":"k"}`, `{"alg":"HS256","kid":"k"}`, `{"alg":"MLDSA65","kid":"k"}`} {
		tok := base64.RawURLEncoding.EncodeToString([]byte(hdr)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://hanzo.id","exp":4102444800}`)) + ".AAAA"
		if _, err := authz.Verify(tok, pqKeys, issuers); err == nil {
			t.Errorf("header %s verified", hdr)
		}
	}
	// A token with no kid is not tried against every key.
	nokid := jwt.NewWithClaims(authz.SigningMethodMLDSA65, claims())
	s, _ := nokid.SignedString(sk)
	if _, err := authz.Verify(s, pqKeys, issuers); err == nil {
		t.Error("a token with no kid verified")
	}
}
