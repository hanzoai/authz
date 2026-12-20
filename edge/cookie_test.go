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

func TestAShorterTokenExpiresTheTailOfTheLastOne(t *testing.T) {
	base := http.Cookie{Name: "__Host-hanzo_iam_token", Path: "/", MaxAge: 3600}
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
