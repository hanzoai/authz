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

func benchClaims() *authz.Claims {
	c := &authz.Claims{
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
			{Org: "hanzo", Role: authz.Member},
			{Org: "acme", Role: authz.Admin},
			{Org: "beta", Role: authz.Member},
		},
	}
	c.Subject = "uuid-alice-12345"
	return c
}

func BenchmarkClaimsCan(b *testing.B) {
	c := benchClaims()
	target := authz.Path{"acme", "prod", "web"}
	otherTarget := authz.Path{"gamma", "prod", "web"}
	grants := make([]authz.Grant, 20)
	for i := range grants {
		grants[i] = authz.Grant{
			Subject: "uuid-alice-12345",
			Scope:   authz.Path{"org" + string(rune('a'+i)), "prod"},
			Role:    authz.Member,
		}
	}
	grants[15] = authz.Grant{
		Subject: "uuid-alice-12345",
		Scope:   authz.Path{"gamma", "prod"},
		Role:    authz.Admin,
	}

	b.Run("MembershipHit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !c.Can(authz.Write, target, nil) {
				b.Fatal("expected allow")
			}
		}
	})
	b.Run("ExtraGrantHit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !c.Can(authz.Write, otherTarget, grants) {
				b.Fatal("expected allow")
			}
		}
	})
}

func BenchmarkCan(b *testing.B) {
	target := authz.Path{"gamma", "prod", "web"}
	noExpiry := make([]authz.Grant, 20)
	withExpiry := make([]authz.Grant, 20)
	exp := time.Now().Add(time.Hour)
	for i := range 20 {
		g := authz.Grant{
			Subject: "uuid-alice",
			Scope:   authz.Path{"org" + string(rune('a'+i)), "prod"},
			Role:    authz.Member,
		}
		noExpiry[i] = g
		g.Expiry = exp
		withExpiry[i] = g
	}
	noExpiry[15] = authz.Grant{Subject: "uuid-alice", Scope: authz.Path{"gamma", "prod"}, Role: authz.Admin}
	withExpiry[15] = authz.Grant{Subject: "uuid-alice", Scope: authz.Path{"gamma", "prod"}, Role: authz.Admin, Expiry: exp}

	b.Run("NoExpiry_20Grants", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !authz.Can("uuid-alice", authz.Write, target, noExpiry) {
				b.Fatal("expected allow")
			}
		}
	})
	b.Run("WithExpiry_20Grants", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !authz.Can("uuid-alice", authz.Write, target, withExpiry) {
				b.Fatal("expected allow")
			}
		}
	})
}

func BenchmarkClaimsDefaultAndEffectiveOrg(b *testing.B) {
	c := benchClaims()
	b.Run("Default", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if c.Default() != "alice" {
				b.Fatal("unexpected default")
			}
		}
	})
	b.Run("EffectiveOrg_Switch", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			org, sw := c.EffectiveOrg("acme")
			if org != "acme" || !sw {
				b.Fatal("unexpected org")
			}
		}
	})
	b.Run("Location_3Seg", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			p := c.Location("acme")
			if len(p) != 3 {
				b.Fatal("unexpected location")
			}
		}
	})
	b.Run("Grants", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			g := c.Grants()
			if len(g) != 3 {
				b.Fatal("unexpected grants")
			}
		}
	})
}

func BenchmarkClaimsEntity(b *testing.B) {
	c := benchClaims()
	ent := authz.Entity{Kind: "keys", Owner: "acme", Name: "k1"}
	env := func(name string) string {
		if name == authz.CapOrgAdmin.Env {
			return "hanzo-console,lux-console,zoo-console,hanzo-cloud"
		}
		return ""
	}
	appClaims := &authz.Claims{
		Owner: "hanzo",
		App:   &authz.App{Name: "hanzo-cloud", Owner: authz.AdminOrg, Cert: "cert-hanzo"},
	}

	b.Run("Claims_CanEntity_OrgAdmin", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !c.CanEntity(authz.Write, ent, nil) {
				b.Fatal("expected allow")
			}
		}
	})
	b.Run("Claims_Holds_App", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !appClaims.Holds(authz.CapOrgAdmin, env) {
				b.Fatal("expected holds")
			}
		}
	})
	b.Run("Claims_BoundTo_App", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !appClaims.BoundTo("hanzo") {
				b.Fatal("expected bound")
			}
		}
	})
	p := c.Principal()
	b.Run("Principal_CanEntity_OrgAdmin", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !p.CanEntity(authz.Write, ent, nil) {
				b.Fatal("expected allow")
			}
		}
	})
}

func BenchmarkPrimitives(b *testing.B) {
	b.Run("ParsePath_3Seg", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			p, err := authz.ParsePath("acme/prod/web")
			if err != nil || len(p) != 3 {
				b.Fatal(err)
			}
		}
	})
	b.Run("HasUnsafeRune_Clean", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if authz.HasUnsafeRune("acme-production-cluster-01") {
				b.Fatal("unexpected unsafe")
			}
		}
	})
	b.Run("RoleAdmits_Canonical", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !authz.Admin.Admits(authz.Write) {
				b.Fatal("expected admit")
			}
		}
	})
	b.Run("RoleAdmits_MixedCase", func(b *testing.B) {
		b.ReportAllocs()
		r := authz.Role(" OWNER ")
		for b.Loop() {
			if !r.Admits(authz.Write) {
				b.Fatal("expected admit")
			}
		}
	})
	b.Run("IsPlatformOrg_Customer", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if authz.IsPlatformOrg("acme-corp") {
				b.Fatal("unexpected")
			}
		}
	})
	b.Run("IsDirectory_Customer", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if authz.IsDirectory("acme-corp") {
				b.Fatal("unexpected")
			}
		}
	})
}

func BenchmarkVerify(b *testing.B) {
	sk, err := authz.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	c := benchClaims()
	c.Issuer = "https://hanzo.id"
	c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
	tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, c)
	tok.Header["kid"] = "cert-hanzo-mldsa65"
	signed, err := tok.SignedString(sk)
	if err != nil {
		b.Fatal(err)
	}
	pub := []crypto.PublicKey{sk.PublicKey()}
	keys := func(kid string) []crypto.PublicKey {
		if kid == "cert-hanzo-mldsa65" {
			return pub
		}
		return nil
	}
	issuers := []string{"https://hanzo.id", "https://lux.id", "https://zoo.id"}

	b.Run("MLDSA65", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := authz.Verify(signed, keys, issuers); err != nil {
				b.Fatal(err)
			}
		}
	})

	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	rtok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	rtok.Header["kid"] = "cert-hanzo-rsa"
	rsigned, err := rtok.SignedString(rk)
	if err != nil {
		b.Fatal(err)
	}
	rpub := []crypto.PublicKey{&rk.PublicKey}
	rkeys := func(kid string) []crypto.PublicKey {
		if kid == "cert-hanzo-rsa" {
			return rpub
		}
		return nil
	}

	b.Run("LegacyRS256", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := authz.Verify(rsigned, rkeys, issuers, authz.WithLegacyClassicalCrypto()); err != nil {
				b.Fatal(err)
			}
		}
	})
}
