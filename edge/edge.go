// Package edge is the identity boundary: it strips what a client claimed, verifies
// the credential, and writes the headers everything behind it reads.
//
// It is SEPARATE from the decision (package authz) on purpose. A decision is a pure
// function of claims — Can(subject, verb, path) — and every plugin in the fleet asks
// it. An edge touches a request, so it links a transport. Folding the two together
// made the decision drag the whole HTTP stack into every caller that only wanted to
// ask a question, which is the same error as a dependency struct naming every client
// its callers might want.
//
// So: `authz` is the question, imported everywhere. `authz/edge` is the answer's
// custody, imported ONLY by whoever holds the edge role (HIP-0519).
//
// ONE EDGE, NOT ONE PER TRANSPORT. The estate serves on zip and also fronts an
// HTTP proxy edge, and when each held its own copy of this reasoning they drifted:
// the platform-authority header was corrected in one and went on being written from
// an org role in the other. So the rules here take a [Headers] — the three
// operations rewriting an identity needs — which net/http's own header type
// satisfies as written and a zip request reaches through [Of].
package edge

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/textproto"
	"strings"

	"hanzo.ai/authz"
)

var (
	canonHeaderOrg          = textproto.CanonicalMIMEHeaderKey(authz.HeaderOrg)
	canonHeaderUserAdmin    = textproto.CanonicalMIMEHeaderKey(authz.HeaderUserAdmin)
	canonHeaderUserOrgAdmin = textproto.CanonicalMIMEHeaderKey(authz.HeaderUserOrgAdmin)
	canonicalHeaders        = canonicalizeAll(authz.Headers)
	canonicalRetired        = canonicalizeAll(authz.Retired)
)

func canonicalizeAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = textproto.CanonicalMIMEHeaderKey(n)
	}
	return out
}

// Headers is the header set an edge rewrites. It is the smallest surface the rules
// below use, so a transport qualifies by having it rather than by being named here:
// net/http's http.Header satisfies it with no adapter at all.
type Headers interface {
	Get(name string) string
	Set(name, value string)
	Del(name string)
}

// Peeker is the OTHER shape a header set comes in: fasthttp's, where reading
// returns bytes. A zip request's headers are one — reach them with
//
//	edge.Of(&c.Fiber().Request().Header)
//
// It is stated as an interface rather than imported as a type on purpose. Naming
// the type would make this package depend on the whole zip/fasthttp stack, and then
// every consumer would link it for one adapter — which is the same mistake as a
// decision that drags an HTTP client into a caller that only wanted to ask a
// question. Neither transport is named here; both qualify by shape.
type Peeker interface {
	Peek(name string) []byte
	Set(name, value string)
	Del(name string)
}

// Of adapts a byte-returning header set to [Headers].
func Of(h Peeker) Headers {
	if h == nil {
		return nil
	}
	return peeker{h}
}

type peeker struct{ h Peeker }

func (p peeker) Get(name string) string { return string(p.h.Peek(name)) }
func (p peeker) Set(name, value string) { p.h.Set(name, value) }
func (p peeker) Del(name string)        { p.h.Del(name) }

// Strip deletes every identity header a client supplied and returns the org it had
// CLAIMED, which is an input to scope selection and never an authority.
//
// The claimed org is RETURNED rather than left on the request precisely so it cannot
// be mistaken for a verified one: the only way to act on it is to hand it to Render,
// which admits it only if the signed membership set does.
//
// The capture and the strip are ONE operation because the selection must be read
// BEFORE the header is deleted. A separate "read it first" function would be an
// ordering trap that fails silently — the org switcher would simply stop working —
// and a caller that ignores the return value keeps the safe behaviour: nothing
// claimed, nothing written.
func Strip(h Headers) (claimedOrg string) {
	if h == nil {
		return ""
	}
	if hh, ok := h.(http.Header); ok {
		if vals := hh[canonHeaderOrg]; len(vals) > 0 {
			claimedOrg = vals[0]
			if authz.HasUnsafeRune(claimedOrg) {
				claimedOrg = ""
			}
		}
		for _, name := range canonicalHeaders {
			delete(hh, name)
		}
		for _, name := range canonicalRetired {
			delete(hh, name)
		}
		return claimedOrg
	}
	claimedOrg = h.Get(authz.HeaderOrg)
	if authz.HasUnsafeRune(claimedOrg) {
		claimedOrg = "" // not an injective identifier: it grants nothing
	}
	for _, name := range authz.Headers {
		h.Del(name)
	}
	for _, name := range authz.Retired {
		h.Del(name)
	}
	return claimedOrg
}

// Apply writes [Render]'s output to the headers the next tier reads. It is [Strip]'s
// counterpart: one deletes what a client claimed, the other writes what a token
// proved.
func Apply(h Headers, cl *authz.Claims, selected string, at *authz.Grant) {
	if h == nil || cl == nil {
		return
	}
	buf, n := render(cl, selected, at)
	if hh, ok := h.(http.Header); ok {
		for i := range n {
			m := buf[i]
			name := m.Name
			if name == authz.HeaderUserAdmin {
				name = canonHeaderUserAdmin
			} else if name == authz.HeaderUserOrgAdmin {
				name = canonHeaderUserOrgAdmin
			}
			hh[name] = []string{m.Value}
		}
		return
	}
	for i := range n {
		h.Set(buf[i].Name, buf[i].Value)
	}
}

// Header is one header name and its value.
type Header struct{ Name, Value string }

// Render is the identity AS A VALUE: the headers a verified token entitles this
// request to carry, with the zero values already dropped.
//
// It RENDERS rather than mints. Minting is issuing authority, and only IAM does that
// — it signs the token. Nothing here creates any: the authority already exists,
// signed, and this restates it in the form a transport that cannot carry a token can
// read. Calling both operations "mint" put the issuer's job and the edge's under one
// word, and a word that covers two operations is a word that stops distinguishing
// them.
//
// selected is the org the client asked to act in, as returned by [Strip]; it is
// honoured only when the signed membership set admits it, or when the caller may
// masquerade. at is the grant the edge RESOLVED for this request, or nil when none
// was requested — and it is rendered only when it belongs to THIS subject, because an
// edge forwarding a grant resolved for anyone else is the whole class of bug this
// package exists to prevent, one tier deeper.
//
// TWO ADMIN SCOPES, TWO HEADERS, never interchangeable. HeaderUserAdmin is PLATFORM
// authority — a human whose HOME org is the reserved admin org. HeaderUserOrgAdmin is
// admin of one's OWN org, resolved against the EFFECTIVE org so an operator viewing
// another tenant carries sudo without that tenant's self-service authority.
//
// Writing the platform header from Claims.IsAdmin — the ORG-role bit — is the
// escalation this package makes unrepeatable: every org owner arrived as a platform
// admin, and the money gates read that header.
//
// Absent is distinct from empty throughout: a header whose value is the zero value is
// not in the slice, so applying it never writes a header the token did not earn and
// never blanks one.
func Render(cl *authz.Claims, selected string, at *authz.Grant) []Header {
	if cl == nil {
		return nil
	}
	buf, n := render(cl, selected, at)
	out := make([]Header, n)
	copy(out, buf[:n])
	return out
}

func render(cl *authz.Claims, selected string, at *authz.Grant) (buf [13]Header, n int) {
	effective, _ := cl.EffectiveOrg(selected)

	set := func(name, v string) {
		if v != "" {
			buf[n] = Header{name, v}
			n++
		}
	}
	set(authz.HeaderOrg, effective)
	set(authz.HeaderUserOwner, cl.Home())

	if cl.Workspace != "" && !authz.HasUnsafeRune(cl.Workspace) {
		set(authz.HeaderWorkspace, cl.Workspace)
	}
	if cl.Project != "" && !authz.HasUnsafeRune(cl.Project) {
		set(authz.HeaderProject, cl.Project)
	}
	userID := cl.UserID()
	set(authz.HeaderUser, userID)
	set(authz.HeaderUserName, cl.Username())
	set(authz.HeaderUserEmail, cl.Email)
	if cl.EmailVerified {
		set(authz.HeaderUserEmailVerified, "true")
	}
	set(authz.HeaderBillingAccount, cl.BillingAccount)

	if at != nil && at.Subject == userID && len(at.Scope) > 0 {
		set(authz.HeaderScope, at.Scope.String())
		set(authz.HeaderScopeRole, string(at.Role))
	}

	if cl.Sudo() {
		set(authz.HeaderUserAdmin, "true")
	}
	if cl.OrgAdmin(effective) {
		set(authz.HeaderUserOrgAdmin, "true")
	}
	return buf, n
}

// Token extracts the credential a request carries, from — in order — an
// Authorization or X-Authorization Bearer, HTTP Basic (the password, which is how a
// .netrc credential reaches a proxy), then a session cookie.
func Token(h Headers) string {
	if h == nil {
		return ""
	}
	if auth := h.Get("Authorization"); auth != "" {
		if t := parseBearer(auth); t != "" {
			return t
		}
		if t := parseBasic(auth); t != "" {
			return t
		}
	} else if xauth := h.Get("X-Authorization"); xauth != "" {
		if t := parseBearer(xauth); t != "" {
			return t
		}
	}
	return Cookie(h)
}

// Bearer extracts a Bearer token from Authorization or X-Authorization.
func Bearer(h Headers) string {
	if h == nil {
		return ""
	}
	auth := h.Get("Authorization")
	if auth == "" {
		auth = h.Get("X-Authorization")
	}
	return parseBearer(auth)
}

func parseBearer(auth string) string {
	scheme, rest, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(rest)
}

// Basic extracts the token from an HTTP Basic Authorization header: the password,
// falling back to the username when the password is empty. This is how a `go`
// client authenticates to a module proxy from ~/.netrc —
//
//	machine goproxy.hanzo.ai login <email> password <IAM token>
//
// — so the username is an address, not a secret, and the token may arrive in either
// field.
func Basic(h Headers) string {
	if h == nil {
		return ""
	}
	return parseBasic(h.Get("Authorization"))
}

func parseBasic(auth string) string {
	scheme, rest, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	rest = strings.TrimSpace(rest)
	var stack [256]byte
	var raw []byte
	if n := base64.StdEncoding.DecodedLen(len(rest)); n <= len(stack) {
		written, err := base64.StdEncoding.Decode(stack[:n], []byte(rest))
		if err != nil {
			return ""
		}
		raw = stack[:written]
	} else {
		var err error
		raw, err = base64.StdEncoding.DecodeString(rest)
		if err != nil {
			return ""
		}
	}
	sep := bytes.IndexByte(raw, ':')
	if sep < 0 {
		return ""
	}
	if pass := raw[sep+1:]; len(pass) > 0 {
		return string(pass)
	}
	return string(raw[:sep])
}

const (
	cookieHost   = "__Host-hanzo_iam_token"
	cookieSecure = "__Secure-hanzo_iam_token"
)

// Cookie extracts an access token from the session cookie names a first-party
// sign-in mints.
//
// The Cookie header is parsed here rather than delegated to a transport's own
// accessor, so both edges read the same names in the same order. A duplicate name
// takes the FIRST value: a later one is what an attacker who can set a cookie on a
// sibling host appends, and last-wins would let it overwrite the real session.
//
// A token longer than one cookie holds is split (see [Cookies]); the pieces are
// read back in order and joined under a __Host- or __Secure- name only. A missing
// piece or a piece from another token makes the signature fail, which refuses the
// request like any other bad token.
func Cookie(h Headers) string {
	if h == nil {
		return ""
	}
	jar := h.Get("Cookie")
	if jar == "" {
		return ""
	}
	var hostPieces [maxCookieChunks]string
	var securePieces [maxCookieChunks]string
	var plain [4]string // hanzo_iam_token, iam_access_token, access_token, hanzo_token

	for rest := jar; rest != ""; {
		var pair string
		if i := strings.IndexByte(rest, ';'); i >= 0 {
			pair, rest = rest[:i], rest[i+1:]
		} else {
			pair, rest = rest, ""
		}
		pair = trimLeadingASCIISpace(pair)
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			continue
		}
		n := pair[:eq]
		switch len(n) {
		case len(cookieHost): // 22
			if n == cookieHost && hostPieces[0] == "" {
				if v := trimCookieValue(pair[eq+1:]); v != "" {
					hostPieces[0] = v
				}
			}
		case len(cookieSecure): // 24: __Secure-hanzo_iam_token OR __Host-hanzo_iam_token.<d>
			if n == cookieSecure {
				if securePieces[0] == "" {
					if v := trimCookieValue(pair[eq+1:]); v != "" {
						securePieces[0] = v
					}
				}
			} else if n[len(cookieHost)] == '.' {
				d := n[len(cookieHost)+1]
				if d >= '1' && d <= '0'+maxCookieChunks-1 && n[:len(cookieHost)] == cookieHost {
					idx := int(d - '0')
					if hostPieces[idx] == "" {
						if v := trimCookieValue(pair[eq+1:]); v != "" {
							hostPieces[idx] = v
						}
					}
				}
			}
		case len(cookieSecure) + 2: // 26: __Secure-hanzo_iam_token.<d>
			if n[len(cookieSecure)] == '.' {
				d := n[len(cookieSecure)+1]
				if d >= '1' && d <= '0'+maxCookieChunks-1 && n[:len(cookieSecure)] == cookieSecure {
					idx := int(d - '0')
					if securePieces[idx] == "" {
						if v := trimCookieValue(pair[eq+1:]); v != "" {
							securePieces[idx] = v
						}
					}
				}
			}
		case len("hanzo_iam_token"): // 15
			if n == "hanzo_iam_token" && plain[0] == "" {
				if v := trimCookieValue(pair[eq+1:]); v != "" {
					plain[0] = v
				}
			}
		case len("iam_access_token"): // 16
			if n == "iam_access_token" && plain[1] == "" {
				if v := trimCookieValue(pair[eq+1:]); v != "" {
					plain[1] = v
				}
			}
		case len("access_token"): // 12
			if n == "access_token" && plain[2] == "" {
				if v := trimCookieValue(pair[eq+1:]); v != "" {
					plain[2] = v
				}
			}
		case len("hanzo_token"): // 11
			if n == "hanzo_token" && plain[3] == "" {
				if v := trimCookieValue(pair[eq+1:]); v != "" {
					plain[3] = v
				}
			}
		}
	}
	if hostPieces[0] != "" {
		return joinPieces(&hostPieces, true)
	}
	if securePieces[0] != "" {
		return joinPieces(&securePieces, true)
	}
	for i := range plain {
		if plain[i] != "" {
			return plain[i]
		}
	}
	return ""
}

// CookieNamed is the value of the cookie called name in the Cookie header, its pieces
// joined when the name is one that is written in pieces. It is for a service that keeps
// the token under a name of its own.
func CookieNamed(h Headers, name string) string {
	if h == nil {
		return ""
	}
	return cookieNamed(h.Get("Cookie"), name)
}

func cookieNamed(jar, name string) string {
	if jar == "" || name == "" {
		return ""
	}
	isPieced := pieced(name)
	var pieces [maxCookieChunks]string
	nameLen := len(name)
	for rest := jar; rest != ""; {
		var pair string
		if i := strings.IndexByte(rest, ';'); i >= 0 {
			pair, rest = rest[:i], rest[i+1:]
		} else {
			pair, rest = rest, ""
		}
		pair = trimLeadingASCIISpace(pair)
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			continue
		}
		n := pair[:eq]
		if len(n) == nameLen {
			if n == name && pieces[0] == "" {
				if v := trimCookieValue(pair[eq+1:]); v != "" {
					if !isPieced {
						return v
					}
					pieces[0] = v
				}
			}
		} else if isPieced && len(n) == nameLen+2 && n[nameLen] == '.' {
			d := n[nameLen+1]
			if d >= '1' && d <= '0'+maxCookieChunks-1 && n[:nameLen] == name {
				idx := int(d - '0')
				if pieces[idx] == "" {
					if v := trimCookieValue(pair[eq+1:]); v != "" {
						pieces[idx] = v
					}
				}
			}
		}
	}
	return joinPieces(&pieces, isPieced)
}

func joinPieces(pieces *[maxCookieChunks]string, isPieced bool) string {
	if pieces[0] == "" {
		return ""
	}
	if !isPieced || pieces[1] == "" {
		return pieces[0]
	}
	total := len(pieces[0])
	count := 1
	for count < maxCookieChunks && pieces[count] != "" {
		total += len(pieces[count])
		count++
	}
	var b strings.Builder
	b.Grow(total)
	for i := range count {
		b.WriteString(pieces[i])
	}
	return b.String()
}

// trimLeadingASCIISpace strips only ASCII space and tab, matching net/http and
// textproto.TrimString so a Unicode-spaced cookie name is never matched.
func trimLeadingASCIISpace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[i:]
}

func trimCookieValue(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	j := len(s)
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	s = s[i:j]
	if len(s) > 0 && (s[0] == '"' || s[len(s)-1] == '"') {
		s = strings.Trim(s, `"`)
	}
	return s
}
