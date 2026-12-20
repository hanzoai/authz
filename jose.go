// ML-DSA-65 as the JOSE signature of every token IAM issues.
//
// This is the ONE implementation of the registered JOSE form of ML-DSA
// (draft-ietf-cose-dilithium, "ML-DSA for JOSE and COSE"): the issuer signs with
// it, every verifier reads with it. Nothing here is invented — the JWS `alg` is
// "ML-DSA-65", the JWK key type is "AKP" with `alg`, `pub` and (private only)
// `priv`, `priv` is the 32-byte FIPS 204 seed, and the signing context is empty.

package authz

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// AlgMLDSA65 is the JOSE `alg` of FIPS 204 ML-DSA-65: the JWS algorithm and the
// `alg` of the AKP JWK that verifies it.
const AlgMLDSA65 = "ML-DSA-65"

// KtyAKP is the JWK key type of an algorithm key pair.
const KtyAKP = "AKP"

type signingMethodMLDSA65 struct{}

// SigningMethodMLDSA65 is pure ML-DSA-65 over the JWS signing input with the
// empty context. Sign takes a *mldsa.PrivateKey, Verify a *mldsa.PublicKey; any
// other key type, or a key of another parameter set, is refused.
var SigningMethodMLDSA65 jwt.SigningMethod = signingMethodMLDSA65{}

func init() {
	jwt.RegisterSigningMethod(AlgMLDSA65, func() jwt.SigningMethod { return SigningMethodMLDSA65 })
}

func (signingMethodMLDSA65) Alg() string { return AlgMLDSA65 }

func (signingMethodMLDSA65) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok || sk == nil || sk.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, jwt.ErrInvalidKeyType
	}
	return sk.Sign(nil, []byte(signingString), nil)
}

func (signingMethodMLDSA65) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa.PublicKey)
	if !ok || pk == nil || pk.Parameters() != mldsa.MLDSA65() {
		return jwt.ErrInvalidKeyType
	}
	if len(sig) != mldsa.MLDSA65SignatureSize {
		return jwt.ErrSignatureInvalid
	}
	if mldsa.Verify(pk, []byte(signingString), sig, nil) != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

// GenerateKey makes a fresh ML-DSA-65 signing key.
func GenerateKey() (*mldsa.PrivateKey, error) { return mldsa.GenerateKey(mldsa.MLDSA65()) }

// JWK is an ML-DSA-65 AKP key in its JSON form. A public key carries Pub; a
// private key carries Pub and Priv. Both are base64url without padding.
type JWK struct {
	Kty  string `json:"kty"`
	Alg  string `json:"alg"`
	Use  string `json:"use,omitempty"`
	Kid  string `json:"kid,omitempty"`
	Pub  string `json:"pub"`
	Priv string `json:"priv,omitempty"`
}

var b64 = base64.RawURLEncoding

// PublicJWK is the published form of a verification key.
func PublicJWK(kid string, pk *mldsa.PublicKey) JWK {
	return JWK{Kty: KtyAKP, Alg: AlgMLDSA65, Use: "sig", Kid: kid, Pub: b64.EncodeToString(pk.Bytes())}
}

// PrivateJWK is the stored form of a signing key: the public half and the seed.
func PrivateJWK(kid string, sk *mldsa.PrivateKey) JWK {
	j := PublicJWK(kid, sk.PublicKey())
	j.Priv = b64.EncodeToString(sk.Bytes())
	return j
}

// ParseJWK reads one AKP JWK. It does not decide which half the caller needs.
func ParseJWK(raw []byte) (JWK, error) {
	var j JWK
	if err := json.Unmarshal(raw, &j); err != nil {
		return JWK{}, fmt.Errorf("authz: jwk: %w", err)
	}
	return j, nil
}

// PublicKey returns the verification key. The JWK must be an AKP key whose `alg`
// is exactly ML-DSA-65 (the parameter is REQUIRED for AKP) and whose `pub` is a
// well-formed ML-DSA-65 public key; a `use` other than "sig" is refused.
func (j JWK) PublicKey() (*mldsa.PublicKey, error) {
	if j.Kty != KtyAKP || j.Alg != AlgMLDSA65 {
		return nil, errors.New("authz: jwk is not an ML-DSA-65 AKP key")
	}
	if j.Use != "" && j.Use != "sig" {
		return nil, errors.New("authz: jwk is not a signing key")
	}
	raw, err := b64.DecodeString(j.Pub)
	if err != nil || len(raw) != mldsa.MLDSA65PublicKeySize {
		return nil, errors.New("authz: jwk pub is not an ML-DSA-65 public key")
	}
	return mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
}

// PrivateKey returns the signing key from `priv`, the 32-byte seed. When `pub`
// is present it must be the key the seed derives: a mismatch means the halves
// were tampered with or mixed, and a signer must not sign under either.
func (j JWK) PrivateKey() (*mldsa.PrivateKey, error) {
	if j.Kty != KtyAKP || j.Alg != AlgMLDSA65 {
		return nil, errors.New("authz: jwk is not an ML-DSA-65 AKP key")
	}
	seed, err := b64.DecodeString(j.Priv)
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, errors.New("authz: jwk priv is not a 32-byte seed")
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	if j.Pub != "" {
		pub, err := j.PublicKey()
		if err != nil {
			return nil, err
		}
		if !pub.Equal(sk.PublicKey()) {
			return nil, errors.New("authz: jwk pub and priv disagree")
		}
	}
	return sk, nil
}
