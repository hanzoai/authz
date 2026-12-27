// The first spelling of ML-DSA-65 that IAM issued, read for one release.
//
// Before the registered JOSE form (jose.go), IAM signed tokens with header `alg`
// "MLDSA65" and published their keys as {"kty":"MLDSA","alg":"MLDSA65","x":<raw
// public key>}. The signature is the same ML-DSA-65 over the same JWS signing input
// with the empty context; only the labels differ. Tokens carrying that label are
// live for up to their lifetime after IAM switches to the registered form, so a
// verifier admits them until then.
//
// This file is the whole of that admission and it is verification only: nothing here
// signs, nothing publishes, and the label is never registered with golang-jwt (a
// second registrant of the same name in one binary would decide which key type
// Verify is handed). The stage that retires it deletes this file, the "MLDSA" key
// type in edge/keys.go, and the one call in Verify.

package authz

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

var (
	algRetiredBytes  = []byte(algRetired)
	retiredValidator = jwt.NewValidator(jwt.WithExpirationRequired(), jwt.WithLeeway(leeway))
)

// algRetired is the JWS `alg` of the first spelling.
const algRetired = "MLDSA65"

// KtyRetired is the JWK `kty` of the first spelling, whose public key is in `x`.
const KtyRetired = "MLDSA"

// retiredHeader returns the decoded JWS header when it names the retired alg.
func retiredHeader(token string) (kid string, ok bool) {
	i := strings.IndexByte(token, '.')
	if i <= 0 {
		return "", false
	}
	var stack [256]byte
	var raw []byte
	if n := b64.DecodedLen(i); n <= len(stack) {
		written, err := b64.Decode(stack[:n], []byte(token[:i]))
		if err != nil {
			return "", false
		}
		raw = stack[:written]
	} else {
		var err error
		raw, err = b64.DecodeString(token[:i])
		if err != nil {
			return "", false
		}
	}
	// Fast skip for all registered ML-DSA-65 / classical tokens: if neither the
	// literal retired alg nor a JSON escape appears in the header bytes, h["alg"]
	// cannot equal "MLDSA65".
	if !bytes.Contains(raw, algRetiredBytes) && bytes.IndexByte(raw, '\\') < 0 {
		return "", false
	}
	// A map, not a struct: encoding/json matches struct fields to keys without regard
	// to case, so a header {"alg":"none","ALG":"MLDSA65"} would read as this alg here
	// while golang-jwt, which decodes to a map, reads "none".
	var h map[string]any
	if json.Unmarshal(raw, &h) != nil {
		return "", false
	}
	if alg, _ := h["alg"].(string); alg != algRetired {
		return "", false
	}
	kid, _ = h["kid"].(string)
	return kid, true
}

// verifyRetired is Verify for a token whose header names the retired alg. The order
// is Verify's: key id required, signature against exactly the keys that id names,
// expiry with leeway, then the issuer allowlist — and no claim is read before the
// signature holds.
func verifyRetired(token, kid string, keys Keys, issuers []string) (*Claims, error) {
	if kid == "" {
		return nil, errors.New("authz: token names no key id")
	}
	dot1 := strings.IndexByte(token, '.')
	if dot1 < 0 {
		return nil, errors.New("authz: token is not a compact JWS")
	}
	rest := token[dot1+1:]
	dot2Rel := strings.IndexByte(rest, '.')
	if dot2Rel < 0 {
		return nil, errors.New("authz: token is not a compact JWS")
	}
	sigPart := rest[dot2Rel+1:]
	if strings.IndexByte(sigPart, '.') >= 0 {
		return nil, errors.New("authz: token is not a compact JWS")
	}
	sig, err := b64.DecodeString(sigPart)
	if err != nil {
		return nil, errors.New("authz: token signature is not base64url")
	}
	found := keys(kid)
	if len(found) == 0 {
		return nil, fmt.Errorf("authz: no key for id %q", kid)
	}
	input := token[:dot1+1+dot2Rel]
	if !slices.ContainsFunc(found, func(k crypto.PublicKey) bool {
		pk, ok := k.(*mldsa.PublicKey)
		return ok && SigningMethodMLDSA65.Verify(input, sig, pk) == nil
	}) {
		return nil, errors.New("authz: token signature is invalid")
	}
	payload, err := b64.DecodeString(rest[:dot2Rel])
	if err != nil {
		return nil, errors.New("authz: token claims are not base64url")
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, errors.New("authz: token claims are not JSON")
	}
	if err := retiredValidator.Validate(&c); err != nil {
		return nil, fmt.Errorf("authz: %w", err)
	}
	if !slices.Contains(issuers, c.Issuer) {
		return nil, fmt.Errorf("authz: issuer %q is not trusted", c.Issuer)
	}
	return &c, nil
}

// RetiredPublicKey reads the first spelling's JWK: kty "MLDSA", alg "MLDSA65" (or
// none), the raw 1952-byte public key base64url in x.
func RetiredPublicKey(alg, x string) (*mldsa.PublicKey, error) {
	if alg != "" && alg != algRetired {
		return nil, errors.New("authz: jwk is not an ML-DSA-65 key")
	}
	raw, err := b64.DecodeString(x)
	if err != nil || len(raw) != mldsa.MLDSA65PublicKeySize {
		return nil, errors.New("authz: jwk x is not an ML-DSA-65 public key")
	}
	return mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
}
