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
	"encoding/base64"
	"net/textproto"
	"strings"

	"hanzo.ai/authz"
)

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
	if h == nil {
		return
	}
	for _, m := range Render(cl, selected, at) {
		h.Set(m.Name, m.Value)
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
	effective, _ := cl.EffectiveOrg(selected)

	out := make([]Header, 0, 10)
	set := func(name, v string) {
		if v != "" {
			out = append(out, Header{name, v})
		}
	}
	set(authz.HeaderOrg, effective)
	// The subject's own org, from their membership — NOT the `owner` claim, which
	// carries the org of whichever APPLICATION minted the token.
	set(authz.HeaderUserOwner, cl.Home())

	// The sub-scopes are rendered per CLAIM, each its own scalar and each refused if it
	// is not an injective identifier.
	//
	// Deliberately NOT assembled from [Claims.Location]: a project may sit directly
	// under an org (IAM emits `project` today and no `workspace` at all), and a
	// Location — which needs each segment's parent to be a path at all — would
	// suppress the project header entirely and silently drop a scope that works now.
	// The two answer different questions: these headers say WHICH project, Location
	// says what path the token names. A consumer that wants the path reads
	// HeaderScope, which carries the RESOLVED one; assembling a path out of these
	// scalars is what would let a workspace and a project of the same name collide.
	for name, seg := range map[string]string{
		authz.HeaderWorkspace: cl.Workspace,
		authz.HeaderProject:   cl.Project,
	} {
		if !authz.HasUnsafeRune(seg) {
			set(name, seg)
		}
	}
	set(authz.HeaderUser, cl.UserID())
	set(authz.HeaderUserName, cl.Username())
	set(authz.HeaderUserEmail, cl.Email)
	// Rendered ONLY when the issuer asserted it, so absence keeps meaning "not
	// verified" on this side of the edge exactly as it does in the token. Stripping
	// the header without re-stamping it (Strip iterates authz.Headers, which now
	// includes this one) would make every gateway-routed caller read as unverified —
	// fail-closed, and therefore silent: nothing breaks, money simply stops.
	if cl.EmailVerified {
		set(authz.HeaderUserEmailVerified, "true")
	}
	set(authz.HeaderBillingAccount, cl.BillingAccount)

	// The resolved LOCATION travels, not the grant set: the edge resolves once and
	// renders the outcome, so the token stays constant-size and no decision behind the
	// edge performs I/O. A grant belonging to another subject is not rendered.
	if at != nil && at.Subject == cl.UserID() && len(at.Scope) > 0 {
		set(authz.HeaderScope, at.Scope.String())
		set(authz.HeaderScopeRole, string(at.Role))
	}

	if cl.Sudo() {
		set(authz.HeaderUserAdmin, "true")
	}
	if cl.OrgAdmin(effective) {
		set(authz.HeaderUserOrgAdmin, "true")
	}
	return out
}

// Token extracts the credential a request carries, from — in order — an
// Authorization or X-Authorization Bearer, HTTP Basic (the password, which is how a
// .netrc credential reaches a proxy), then a session cookie.
func Token(h Headers) string {
	if t := Bearer(h); t != "" {
		return t
	}
	if t := Basic(h); t != "" {
		return t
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
	scheme, rest, ok := strings.Cut(h.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return ""
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return ""
	}
	if pass != "" {
		return pass
	}
	return user
}

// cookieNames are the session cookies a first-party sign-in mints, most trustworthy
// first.
//
// __Host-hanzo_iam_token leads and is the name to mint: the __Host- prefix is
// browser-enforced, so such a cookie may only be set Secure, Path=/, and WITHOUT a
// Domain attribute — a sibling host cannot set a Domain-scoped cookie of the same
// name to shadow it. The unprefixed names stay for clients that already mint them,
// and are read only when no un-shadowable cookie is present.
var cookieNames = []string{
	"__Host-hanzo_iam_token", "__Secure-hanzo_iam_token", "hanzo_iam_token",
	"iam_access_token", "access_token", "hanzo_token",
}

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
	for _, want := range cookieNames {
		if v := cookieNamed(jar, want); v != "" {
			return v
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
	v := firstCookie(jar, name)
	if v == "" {
		return ""
	}
	for i := 1; pieced(name) && i < maxCookieChunks; i++ {
		next := firstCookie(jar, chunkName(name, i))
		if next == "" {
			break
		}
		v += next
	}
	return v
}

// firstCookie is the first value the Cookie header carries under name. A name matches
// byte for byte: only the space and tab that surround a pair are trimmed, as
// net/http does, never the Unicode spaces strings.TrimSpace also strips. A browser
// checks the __Host- and __Secure- prefix on the name it was given, so
// "\u2000__Host-hanzo_iam_token" is a cookie any sibling origin may set; it is not
// the cookie called __Host-hanzo_iam_token, and it must not be read as one.
func firstCookie(jar, name string) string {
	for rest := jar; rest != ""; {
		var pair string
		pair, rest, _ = strings.Cut(rest, ";")
		n, value, ok := strings.Cut(textproto.TrimString(pair), "=")
		if ok && n == name {
			if v := strings.Trim(textproto.TrimString(value), `"`); v != "" {
				return v
			}
		}
	}
	return ""
}
