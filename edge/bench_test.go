package edge_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz"
	"hanzo.ai/authz/edge"
)

func BenchmarkKeysCacheParallel(b *testing.B) {
	sk, err := authz.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	pk := sk.PublicKey()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
			mldsaJWK("cert-hanzo-mldsa65", pk),
		}})
	}))
	defer srv.Close()

	keys := edge.NewKeys(srv.URL, time.Hour)
	if len(keys.Resolve("cert-hanzo-mldsa65")) != 1 {
		b.Fatal("warmup failed")
	}

	b.Run("Resolve_Parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if len(keys.Resolve("cert-hanzo-mldsa65")) != 1 {
					b.Fatal("missing key")
				}
			}
		})
	})

	b.Run("Held_Parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if len(keys.Held("cert-hanzo-mldsa65")) != 1 {
					b.Fatal("missing key")
				}
			}
		})
	})
}

func BenchmarkEdgeHeaders(b *testing.B) {
	cl := &authz.Claims{
		Owner:             "hanzo",
		PreferredUsername: "alice",
		Email:             "alice@acme.example",
		EmailVerified:     true,
		IsAdmin:           true,
		Workspace:         "prod",
		Project:           "web",
		BillingAccount:    "org:acme",
		Orgs: []authz.Membership{
			{Org: "hanzo-id", Role: authz.Member},
			{Org: "alice", Role: authz.Owner},
			{Org: "acme", Role: authz.Admin},
		},
	}
	cl.Subject = "uuid-alice"
	at := &authz.Grant{Subject: "uuid-alice", Scope: authz.Path{"acme", "prod", "web"}, Role: authz.Admin}

	b.Run("Render", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			hs := edge.Render(cl, "acme", at)
			if len(hs) == 0 {
				b.Fatal("empty")
			}
		}
	})

	b.Run("Apply", func(b *testing.B) {
		h := http.Header{}
		b.ReportAllocs()
		for b.Loop() {
			edge.Apply(h, cl, "acme", at)
		}
	})

	b.Run("Strip", func(b *testing.B) {
		b.ReportAllocs()
		h := http.Header{}
		for b.Loop() {
			h.Set(authz.HeaderOrg, "acme")
			h.Set(authz.HeaderUserAdmin, "true")
			if got := edge.Strip(h); got != "acme" {
				b.Fatalf("got %q", got)
			}
		}
	})
}

func BenchmarkEdgeCookieAndToken(b *testing.B) {
	piece0 := strings.Repeat("A", 3600)
	piece1 := strings.Repeat("B", 1800)
	jarTwoPiece := http.Header{"Cookie": {
		"theme=dark; _ga=GA1.2.12345; locale=en-US; __Host-hanzo_iam_token=" + piece0 +
			"; sidebar=open; __Host-hanzo_iam_token.1=" + piece1 + "; consent=1",
	}}
	jarFallback := http.Header{"Cookie": {
		"theme=dark; _ga=GA1.2.12345; locale=en-US; sidebar=open; hanzo_token=tok123456; consent=1",
	}}
	jarNone := http.Header{"Cookie": {
		"theme=dark; _ga=GA1.2.12345; locale=en-US; sidebar=open; consent=1; tz=UTC",
	}}
	hdrBearer := http.Header{"Authorization": {"Bearer eyJhbGciOiJNTC1EU0EtNjUifQ.payload.sig"}}
	hdrBasic := http.Header{"Authorization": {"Basic YWxpY2VAYWNtZS5leGFtcGxlOmhrX3NlY3JldF90b2tlbl8xMjM0NQ=="}}

	b.Run("Cookie_TwoPiece5KB", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if len(edge.Cookie(jarTwoPiece)) != 5400 {
				b.Fatal("unexpected len")
			}
		}
	})
	b.Run("Cookie_FallbackUnprefixed", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if edge.Cookie(jarFallback) != "tok123456" {
				b.Fatal("unexpected")
			}
		}
	})
	b.Run("Cookie_NoAuthCookie", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if edge.Cookie(jarNone) != "" {
				b.Fatal("unexpected")
			}
		}
	})
	b.Run("Token_Bearer", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if edge.Token(hdrBearer) == "" {
				b.Fatal("empty")
			}
		}
	})
	b.Run("Token_Basic", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if edge.Token(hdrBasic) == "" {
				b.Fatal("empty")
			}
		}
	})
	b.Run("Token_Cookie5KB", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if len(edge.Token(jarTwoPiece)) != 5400 {
				b.Fatal("unexpected len")
			}
		}
	})
}

func BenchmarkVerifierParallel(b *testing.B) {
	sk, err := authz.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	pk := sk.PublicKey()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
			mldsaJWK("cert-hanzo-mldsa65", pk),
		}})
	}))
	defer srv.Close()

	cl := &authz.Claims{
		Owner:             "acme",
		PreferredUsername: "alice",
		Orgs:              []authz.Membership{{Org: "acme", Role: authz.Admin}},
	}
	cl.Issuer = "https://hanzo.id"
	cl.Subject = "uuid-alice"
	cl.Audience = []string{"hanzo-console"}
	cl.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
	tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, cl)
	tok.Header["kid"] = "cert-hanzo-mldsa65"
	signed, err := tok.SignedString(sk)
	if err != nil {
		b.Fatal(err)
	}

	v := edge.NewVerifier(srv.URL, []string{"https://hanzo.id", "https://lux.id"}, []string{"hanzo-console"}, time.Hour)
	if _, err := v.VerifyRaw(signed); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := v.VerifyRaw(signed); err != nil {
				b.Fatal(err)
			}
		}
	})
}
