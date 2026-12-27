package edge

import (
	"net/http"
	"strings"
)

// An ML-DSA-65 access token is about 5 KB: the signature alone is 3309 bytes. A
// browser drops a cookie whose name and value together pass 4096 bytes, silently,
// so a session that stored the token in one cookie signs in and is signed out again
// on the next request. A token that does not fit is split across cookies named
// name, name.1, name.2 ... and [Cookie] joins them. Only a name that carries a browser-
// enforced prefix is split: __Host- (Secure, Path=/, no Domain, so a sibling host cannot
// shadow it or add a piece to a session it does not own) or __Secure- (Secure, any Domain,
// for a session that spans the subdomains of one site; a sibling host that can set a
// cookie there can already replace the session, and a piece it adds makes the signature
// fail).
const (
	// maxCookieValue is the most one cookie carries: under the 4096-byte limit with
	// room for the name and a long one at that.
	maxCookieValue = 3600
	// maxCookieChunks bounds how many pieces are read or expired, so a request
	// cannot make the edge walk an unbounded jar.
	maxCookieChunks = 8
	// hostPrefix and securePrefix are the cookie-name prefixes a browser enforces.
	hostPrefix   = "__Host-"
	securePrefix = "__Secure-"
)

// pieced reports whether a cookie of this name is written and read in pieces.
func pieced(name string) bool {
	return strings.HasPrefix(name, hostPrefix) || strings.HasPrefix(name, securePrefix)
}

// valid reports whether c carries what the browser requires of its name's prefix: a
// cookie that does not is silently dropped, so a writer is told here instead.
func valid(c http.Cookie) bool {
	switch {
	case strings.HasPrefix(c.Name, hostPrefix):
		return c.Secure && c.Path == "/" && c.Domain == ""
	case strings.HasPrefix(c.Name, securePrefix):
		return c.Secure
	}
	return true
}

var chunkSuffixes = [maxCookieChunks]string{"", ".1", ".2", ".3", ".4", ".5", ".6", ".7"}

// chunkName is the name of piece i of the cookie base. Piece 0 keeps the name, so a
// one-piece token is the cookie a client already sets and reads.
func chunkName(base string, i int) string {
	if i == 0 {
		return base
	}
	return base + chunkSuffixes[i]
}

// Cookies returns the cookies that store token under c.Name, each carrying c's
// attributes (Path, Domain, MaxAge, Secure, HttpOnly, SameSite). When r is the
// request being answered, a piece it carries beyond what this token needs is
// returned expired, so a shorter token never leaves the tail of the last one behind.
//
// A token too long for maxCookieChunks pieces returns nil: it is not stored, and the
// caller refuses the sign-in rather than keep half a credential. So does a token that
// needs more than one piece under a name with neither prefix: [Cookie] reads one piece
// of such a name and no more, so the pieces would be written and never joined. So does
// a cookie whose attributes its prefix forbids (__Host- with a Domain, either prefix
// without Secure), which a browser would drop without a word.
func Cookies(c http.Cookie, token string, r *http.Request) []*http.Cookie {
	if !valid(c) {
		return nil
	}
	capHint := (len(token) + maxCookieValue - 1) / maxCookieValue
	if capHint > maxCookieChunks {
		return nil
	}
	if capHint > 1 && !pieced(c.Name) {
		return nil
	}
	var out []*http.Cookie
	if capHint > 0 {
		out = make([]*http.Cookie, 0, capHint)
	}
	n := 0
	for rest := token; rest != ""; n++ {
		piece := rest
		if len(piece) > maxCookieValue {
			piece = piece[:maxCookieValue]
		}
		rest = rest[len(piece):]
		pc := c
		pc.Name = chunkName(c.Name, n)
		pc.Value = piece
		out = append(out, &pc)
	}
	return append(out, expired(c, r, n)...)
}

// Expired returns the cookies that clear every piece of c.Name the request carries.
func Expired(c http.Cookie, r *http.Request) []*http.Cookie {
	return expired(c, r, 0)
}

func expired(c http.Cookie, r *http.Request, from int) []*http.Cookie {
	if r == nil || len(r.Header["Cookie"]) == 0 {
		return nil
	}
	var out []*http.Cookie
	for i := from; i < maxCookieChunks; i++ {
		name := chunkName(c.Name, i)
		if _, err := r.Cookie(name); err != nil {
			continue
		}
		pc := c
		pc.Name, pc.Value, pc.MaxAge = name, "", -1
		out = append(out, &pc)
	}
	return out
}
