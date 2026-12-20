package edge_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hanzo.ai/authz/edge"
)

func jar(cs ...*http.Cookie) http.Header {
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range cs {
		r.AddCookie(c)
	}
	return r.Header
}

func token(n int) string { return strings.Repeat("a", n) }

func TestAFiveKilobyteTokenRoundTripsThroughCookies(t *testing.T) {
	base := http.Cookie{Name: "__Host-hanzo_iam_token", Path: "/", Secure: true, HttpOnly: true, MaxAge: 3600}
	for _, n := range []int{10, 3600, 3601, 5400, 7200, 7201, 8 * 3600, 8*3600 + 1} {
		tok := token(n)
		got := edge.Cookies(base, tok, nil)
		if n > 8*3600 {
			if got != nil {
				t.Fatalf("a token of %d bytes needs more pieces than are read and must not be stored", n)
			}
			continue
		}
		for _, c := range got {
			if len(c.Name)+len(c.Value) > 4096 {
				t.Fatalf("piece %s is %d bytes, a browser drops it", c.Name, len(c.Name)+len(c.Value))
			}
			if !c.Secure || !c.HttpOnly || c.Path != "/" || c.MaxAge != 3600 {
				t.Fatalf("piece %s lost the attributes: %+v", c.Name, c)
			}
		}
		if edge.Cookie(jar(got...)) != tok {
			t.Fatalf("a token of %d bytes did not survive the jar", n)
		}
	}
}

func TestPiecesJoinInOrderAndOnlyUnderTheMintedName(t *testing.T) {
	h := http.Header{}
	h.Set("Cookie", "__Host-hanzo_iam_token=AAA; __Host-hanzo_iam_token.1=BBB; __Host-hanzo_iam_token.3=EEE; hanzo_iam_token=XXX; hanzo_iam_token.1=YYY")
	if got := edge.Cookie(h); got != "AAABBB" {
		t.Fatalf("joined %q, want AAABBB: a gap ends the token and a lower-ranked name is not mixed in", got)
	}
}

func TestADuplicatePieceTakesTheFirst(t *testing.T) {
	h := http.Header{}
	h.Set("Cookie", "__Host-hanzo_iam_token=AAA; __Host-hanzo_iam_token.1=BBB; __Host-hanzo_iam_token.1=ZZZ")
	if got := edge.Cookie(h); got != "AAABBB" {
		t.Fatalf("got %q, want the first piece to win", got)
	}
}

// A sibling host can set a Domain-scoped cookie of an unprefixed name, so a piece it adds
// must never join a session it does not own.
func TestOnlyTheHostPrefixedNameIsJoined(t *testing.T) {
	h := http.Header{}
	h.Set("Cookie", "hanzo_iam_token=AAA; hanzo_iam_token.1=BBB")
	if got := edge.Cookie(h); got != "AAA" {
		t.Fatalf("got %q: an unprefixed name must not take a second piece", got)
	}
}

// A name without the prefix is read as one piece, so a token that needs two must not be
// written under it: the writer learns that now, not when the session is lost.
func TestAnUnprefixedNameTakesOnePieceOrNone(t *testing.T) {
	base := http.Cookie{Name: "hanzo_iam_token", Path: "/", Secure: true, MaxAge: 3600}
	one := edge.Cookies(base, token(3600), nil)
	if len(one) != 1 || edge.Cookie(jar(one...)) != token(3600) {
		t.Fatalf("a token of one piece must be stored and read back: %+v", one)
	}
	if got := edge.Cookies(base, token(3601), nil); got != nil {
		t.Fatalf("a token of two pieces under an unprefixed name must not be stored: %+v", got)
	}
}

// A session that spans the subdomains of a site is a __Secure- cookie with a Domain.
func TestASecurePrefixedNameWithADomainTakesPieces(t *testing.T) {
	base := http.Cookie{Name: "__Secure-hanzo_iam_token", Path: "/", Domain: ".hanzo.ai", Secure: true, HttpOnly: true, MaxAge: 3600}
	tok := token(5300)
	got := edge.Cookies(base, tok, nil)
	if len(got) != 2 {
		t.Fatalf("a 5300-byte token needs two pieces: %d", len(got))
	}
	for _, c := range got {
		if len(c.Name)+len(c.Value) > 4096 || c.Domain != ".hanzo.ai" {
			t.Fatalf("piece %s: %d bytes, domain %q", c.Name, len(c.Name)+len(c.Value), c.Domain)
		}
	}
	if edge.Cookie(jar(got...)) != tok {
		t.Fatal("the token did not survive the jar")
	}
}

// A cookie its prefix forbids is dropped by the browser without a word, so the writer
// is told here.
func TestACookieItsPrefixForbidsIsNotWritten(t *testing.T) {
	for name, c := range map[string]http.Cookie{
		"__Host- with a Domain":     {Name: "__Host-hanzo_iam_token", Path: "/", Domain: ".hanzo.ai", Secure: true},
		"__Host- not Secure":        {Name: "__Host-hanzo_iam_token", Path: "/"},
		"__Host- with another Path": {Name: "__Host-hanzo_iam_token", Path: "/app", Secure: true},
		"__Secure- not Secure":      {Name: "__Secure-hanzo_iam_token", Path: "/", Domain: ".hanzo.ai"},
	} {
		if got := edge.Cookies(c, token(10), nil); got != nil {
			t.Errorf("%s: written: %+v", name, got)
		}
	}
}

// A service that keeps the token under a name of its own reads it the same way.
func TestCookieNamedJoinsThePiecesOfItsName(t *testing.T) {
	base := http.Cookie{Name: "__Host-cd.token", Path: "/", Secure: true}
	tok := token(7000)
	h := jar(edge.Cookies(base, tok, nil)...)
	if got := edge.CookieNamed(h, "__Host-cd.token"); got != tok {
		t.Fatalf("read %d bytes, want %d", len(got), len(tok))
	}
	if got := edge.CookieNamed(h, "cd.token"); got != "" {
		t.Fatalf("another name read %d bytes", len(got))
	}
}

func TestAShorterTokenExpiresTheTailOfTheLastOne(t *testing.T) {
	base := http.Cookie{Name: "__Host-hanzo_iam_token", Path: "/", Secure: true, MaxAge: 3600}
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range edge.Cookies(base, token(8000), nil) {
		r.AddCookie(c)
	}
	out := edge.Cookies(base, token(3000), r)
	if len(out) != 3 || out[0].Value == "" || out[1].Name != "__Host-hanzo_iam_token.1" || out[1].MaxAge != -1 || out[2].Name != "__Host-hanzo_iam_token.2" || out[2].MaxAge != -1 {
		t.Fatalf("a shorter token must replace piece 0 and expire pieces 1 and 2: %+v", out)
	}
	for _, c := range edge.Expired(base, r) {
		if c.MaxAge != -1 || c.Value != "" {
			t.Fatalf("expired cookie still carries a value: %+v", c)
		}
	}
	if n := len(edge.Expired(base, r)); n != 3 {
		t.Fatalf("expired %d pieces, want the 3 the request carries", n)
	}
}

// A browser checks a cookie prefix on the name it is given, so a sibling origin may set
// "<space>__Host-hanzo_iam_token" and the browser sends it. It is another name.
func TestAUnicodeSpacedNameIsNotTheName(t *testing.T) {
	for _, sp := range []string{"\u0085", "\u00a0", "\u2000", "\u2009", "\u205f", "\u3000"} {
		real := "__Host-hanzo_iam_token=GOOD0; __Host-hanzo_iam_token.1=GOOD1"
		evil := sp + "__Host-hanzo_iam_token=EVIL0; " + sp + "__Host-hanzo_iam_token.1=EVIL1"
		for _, jarLine := range []string{evil + "; " + real, real + "; " + evil} {
			h := http.Header{"Cookie": {jarLine}}
			if got := edge.Cookie(h); got != "GOOD0GOOD1" {
				t.Fatalf("%q before or after the real cookie: Cookie = %q", sp, got)
			}
			if got := edge.CookieNamed(h, "__Host-hanzo_iam_token"); got != "GOOD0GOOD1" {
				t.Fatalf("%q: CookieNamed = %q", sp, got)
			}
		}
		if got := edge.Cookie(http.Header{"Cookie": {evil}}); got != "" {
			t.Fatalf("%q alone is no session, Cookie = %q", sp, got)
		}
		splice := sp + "__Host-hanzo_iam_token.1=EVIL1; __Host-hanzo_iam_token=GOOD0"
		if got := edge.Cookie(http.Header{"Cookie": {splice}}); got != "GOOD0" {
			t.Fatalf("%q spliced a piece onto the token: Cookie = %q", sp, got)
		}
	}
	// The space and tab a Cookie header puts around a pair are still trimmed.
	if got := edge.Cookie(http.Header{"Cookie": {"a=b;\t __Host-hanzo_iam_token=GOOD0 ;x=y"}}); got != "GOOD0" {
		t.Fatalf("ASCII space around a pair: Cookie = %q", got)
	}
}
