package authz

import (
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"
)

// AlgMLDSA65 is the JOSE `alg` value for FIPS 204 ML-DSA-65 (NIST security
// level 3), the default post-quantum JWT signing algorithm across the estate.
const AlgMLDSA65 = "MLDSA65"

type signingMethodMLDSA65 struct{}

// SigningMethodMLDSA65 implements jwt.SigningMethod for pure FIPS 204 ML-DSA-65
// over the JWS signing input (empty context, deterministic signing). It uses the
// same CIRCL ML-DSA-65 public/private key types as IAM's OIDC signer so tokens
// minted by IAM verify directly without key conversion.
var SigningMethodMLDSA65 jwt.SigningMethod = signingMethodMLDSA65{}

func init() {
	jwt.RegisterSigningMethod(AlgMLDSA65, func() jwt.SigningMethod { return SigningMethodMLDSA65 })
}

func (signingMethodMLDSA65) Alg() string { return AlgMLDSA65 }

func (signingMethodMLDSA65) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa65.PrivateKey)
	if !ok || sk == nil {
		return nil, jwt.ErrInvalidKeyType
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, []byte(signingString), nil, false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (signingMethodMLDSA65) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa65.PublicKey)
	if !ok || pk == nil {
		return jwt.ErrInvalidKeyType
	}
	if len(sig) != mldsa65.SignatureSize {
		return jwt.ErrSignatureInvalid
	}
	if !mldsa65.Verify(pk, []byte(signingString), nil, sig) {
		return jwt.ErrSignatureInvalid
	}
	return nil
}
