package authz_test

import (
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz"
)

func TestSigningMethodMLDSA65(t *testing.T) {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if authz.SigningMethodMLDSA65.Alg() != authz.AlgMLDSA65 {
		t.Fatalf("Alg() = %q, want %q", authz.SigningMethodMLDSA65.Alg(), authz.AlgMLDSA65)
	}
	if jwt.GetSigningMethod(authz.AlgMLDSA65) == nil {
		t.Fatal("MLDSA65 signing method was not registered with golang-jwt")
	}

	input := "eyJhbGciOiJNTERTQTY1In0.eyJzdWIiOiJ1dWlkLWFsaWNlIn0"
	sig, err := authz.SigningMethodMLDSA65.Sign(input, sk)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) != mldsa65.SignatureSize {
		t.Fatalf("len(sig) = %d, want %d", len(sig), mldsa65.SignatureSize)
	}
	if err := authz.SigningMethodMLDSA65.Verify(input, sig, pk); err != nil {
		t.Fatalf("Verify valid signature: %v", err)
	}
	if _, err := authz.SigningMethodMLDSA65.Sign(input, "not-a-key"); err != jwt.ErrInvalidKeyType {
		t.Errorf("Sign bad key = %v, want ErrInvalidKeyType", err)
	}
	if err := authz.SigningMethodMLDSA65.Verify(input, sig, "not-a-key"); err != jwt.ErrInvalidKeyType {
		t.Errorf("Verify bad key = %v, want ErrInvalidKeyType", err)
	}
	if err := authz.SigningMethodMLDSA65.Verify(input, sig[:16], pk); err != jwt.ErrSignatureInvalid {
		t.Errorf("Verify short sig = %v, want ErrSignatureInvalid", err)
	}
	tampered := append([]byte(nil), sig...)
	tampered[0] ^= 0xff
	if err := authz.SigningMethodMLDSA65.Verify(input, tampered, pk); err != jwt.ErrSignatureInvalid {
		t.Errorf("Verify tampered sig = %v, want ErrSignatureInvalid", err)
	}
	if err := authz.SigningMethodMLDSA65.Verify(input+"x", sig, pk); err != jwt.ErrSignatureInvalid {
		t.Errorf("Verify tampered input = %v, want ErrSignatureInvalid", err)
	}
}
