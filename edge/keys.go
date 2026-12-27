// Key custody: the edge fetches, the decision consumes.
//
// authz.Verify takes keys as an INPUT because a stateless leaf must not perform
// I/O on the path every request takes. Something has to do the fetching, and it is
// whoever holds the edge role — so it lives here, once, rather than as a JWKS
// reader per consumer.

package edge

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"hanzo.ai/authz"
)

// jwks is the published key set, and key one key in it. Only the fields a
// verification key is built from are read; anything else in the document is
// ignored rather than refused, so a publisher adding a field does not break
// verification.
type jwks struct {
	Keys []key `json:"keys"`
}

type key struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Pub string `json:"pub"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// public materializes a JWK as a verification key.
//
// ML-DSA-65 ("kty": "AKP", "alg": "ML-DSA-65", base64url "pub") is the key IAM
// signs with; RSA and EC entries are read only while tokens signed before the
// move to ML-DSA-65 are still live. An unknown kty or a malformed entry yields no
// key rather than an error, so one unreadable entry in a published set does not
// deny every token: the token's own kid either resolves to a usable key or it
// does not verify.
func (k key) public() crypto.PublicKey {
	switch k.Kty {
	case authz.KtyAKP:
		pk, err := authz.JWK{Kty: k.Kty, Alg: k.Alg, Use: k.Use, Kid: k.Kid, Pub: k.Pub}.PublicKey()
		if err != nil {
			return nil
		}
		return pk
	case authz.KtyRetired:
		pk, err := authz.RetiredPublicKey(k.Alg, k.X)
		if err != nil {
			return nil
		}
		return pk
	case "RSA":
		n, ok := unsigned(k.N)
		if !ok {
			return nil
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(raw) == 0 || len(raw) > 8 {
			return nil
		}
		e := 0
		for _, b := range raw {
			e = e<<8 | int(b)
		}
		// An even or unit exponent is not a usable RSA exponent, and a zero one makes
		// the key degenerate. Refuse rather than hand crypto/rsa something to divide by.
		if e < 3 || e%2 == 0 {
			return nil
		}
		return &rsa.PublicKey{N: n, E: e}
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil
		}
		x, okx := unsigned(k.X)
		y, oky := unsigned(k.Y)
		if !okx || !oky {
			return nil
		}
		// A point off the curve is not a key. Accepting one is the invalid-curve
		// attack, so the check is not optional.
		if !curve.IsOnCurve(x, y) {
			return nil
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	}
	return nil
}

// unsigned reads a base64url big-endian unsigned integer, the encoding every
// numeric JWK field uses.
func unsigned(s string) (*big.Int, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return new(big.Int).SetBytes(raw), true
}

// Keys is the edge's JWKS cache: it fetches the published set, caches it for a
// TTL, and resolves a token's `kid` to the keys it may be verified against. It
// satisfies authz.Keys through Resolve.
//
// STALE ON ERROR. A publisher that is briefly unreachable must not 401 the estate,
// so a failed refresh keeps serving the keys already held. Signing keys are long
// lived and a rotation is additive, so serving a slightly old set costs at most one
// retry for a token signed under a brand-new key — where failing closed on every
// token would be an outage.
type keySnapshot struct {
	byKid   map[string][]crypto.PublicKey
	fetched time.Time // the last fetch that succeeded
	tried   time.Time // the last fetch attempted, whether or not it succeeded
}

type Keys struct {
	url    string
	ttl    time.Duration
	client *http.Client

	snap     atomic.Pointer[keySnapshot]
	fetching sync.Mutex // one fetch at a time; held for the length of the request
}

// refetchFloor is the least time between two fetches of one JWKS, success or failure.
// A failing publisher is asked once per floor rather than once per request, and a
// token naming a key the set does not hold can make the cache ask at most that often.
var refetchFloor = 10 * time.Second

// staleFactor bounds how long a set is served after the publisher stops answering:
// factor times the TTL, and never less than minStale. Past it the cache holds
// nothing, so a key the publisher removed does not verify for as long as the
// publisher stays down. A token lives an hour, so a set older than that has outlived
// everything it could still verify.
const staleFactor = 4

var minStale = time.Hour

// maxStale is the oldest a held set may be and still be served.
func (k *Keys) maxStale() time.Duration { return max(staleFactor*k.ttl, minStale) }

// NewKeys returns a cache for a JWKS URL. A non-positive ttl takes the default.
func NewKeys(url string, ttl time.Duration) *Keys {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &Keys{url: url, ttl: ttl, client: &http.Client{Timeout: 10 * time.Second}}
}

// Resolve returns the keys published under kid. It is the authz.Keys the decision
// consumes:
//
//	authz.Verify(token, keys.Resolve, issuer)
//
// The set is refreshed past the TTL, and also when it does not hold kid (a key IAM
// published after the last fetch), each at most once per refetchFloor. Only one fetch
// runs at a time: a caller that finds one running and holds a set serves that set
// rather than waiting on the network, and a caller with no set waits for the fetch. A
// set older than staleFactor times the TTL is not served.
//
// An empty kid resolves nothing. Verify already refuses a token that names no key
// — trying every key in a set is how a reader ends up accepting a signature from a
// key the token never claimed — and this agrees with it rather than offering a
// second, looser path to the same question.
func (k *Keys) Resolve(kid string) []crypto.PublicKey {
	if k == nil || kid == "" {
		return nil
	}
	snap := k.snap.Load()
	now := time.Now()
	if snap != nil && snap.byKid != nil {
		if keys := snap.byKid[kid]; keys != nil && now.Sub(snap.fetched) < k.ttl {
			return keys
		}
	}
	if snap == nil || now.Sub(snap.tried) >= refetchFloor {
		if k.fetching.TryLock() {
			k.refresh()
			k.fetching.Unlock()
		} else if snap == nil || snap.byKid == nil {
			k.fetching.Lock() // nothing to serve: wait for the fetch in flight
			k.fetching.Unlock()
		}
		snap = k.snap.Load()
		now = time.Now()
	}
	if snap == nil || snap.byKid == nil || now.Sub(snap.fetched) >= k.maxStale() {
		return nil
	}
	return snap.byKid[kid]
}

// refresh fetches the set unless another caller did within the floor. A failure
// keeps the set already held and still starts the floor.
func (k *Keys) refresh() {
	prev := k.snap.Load()
	if prev != nil && time.Since(prev.tried) < refetchFloor {
		return
	}
	set, err := k.fetch()
	now := time.Now()
	next := &keySnapshot{tried: now}
	if err == nil {
		next.byKid = set
		next.fetched = now
	} else if prev != nil {
		next.byKid = prev.byKid
		next.fetched = prev.fetched
	}
	k.snap.Store(next)
}

// Held returns the keys published under kid from the set already fetched, stale
// or not, and never fetches. It is the reader for a path that must not wait on the
// publisher — a rate limit deciding who a caller is before anything else runs. A
// key it does not hold yet is simply not there: the caller verifies nothing and
// falls back, and the next Resolve fetches.
func (k *Keys) Held(kid string) []crypto.PublicKey {
	if k == nil || kid == "" {
		return nil
	}
	snap := k.snap.Load()
	if snap == nil || snap.byKid == nil || time.Since(snap.fetched) >= k.maxStale() {
		return nil
	}
	return snap.byKid[kid]
}

// ParseJWKS parses a JWKS JSON document and indexes usable signing keys by kid.
// Keys without a kid or with a non-"sig" use are skipped; malformed or unknown
// entries are ignored without denying valid sibling keys.
func ParseJWKS(body []byte) (map[string][]crypto.PublicKey, error) {
	var set jwks
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("edge: parse jwks: %w", err)
	}
	out := make(map[string][]crypto.PublicKey, len(set.Keys))
	for _, entry := range set.Keys {
		if entry.Kid == "" || (entry.Use != "" && entry.Use != "sig") {
			continue
		}
		if pub := entry.public(); pub != nil {
			out[entry.Kid] = append(out[entry.Kid], pub)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("edge: jwks published no usable signing key")
	}
	return out, nil
}

// fetch reads the published set and indexes it by kid. A key with no kid is
// skipped: it can never be named by a token, so keeping it would only widen what
// an untargeted lookup could reach.
func (k *Keys) fetch() (map[string][]crypto.PublicKey, error) {
	resp, err := k.client.Get(k.url)
	if err != nil {
		return nil, fmt.Errorf("edge: fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("edge: jwks: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("edge: read jwks: %w", err)
	}
	return ParseJWKS(body)
}
