// What an IAM token MEANS, published where the decision lives.
//
// IAM signs tokens in internal/oidc and published no way to read them, so every
// consumer wrote its own: gateway grew iamauth, cloud mirrored that (its own
// comment said so), tasks grew a third. Three readings of one contract, none
// owned by the issuer, all three in a different JWT library from the one that
// signs.
//
// They drifted, in the direction that matters. IsAdmin is IAM's ORG-level role
// bit; the edge wrote the fleet's PLATFORM-authority header from it, so any org
// owner arrived as a platform admin — cross-org reads and the money gates. The
// meaning of a claim was never published by the party that assigns it, so a reader
// was free to guess, and one did.

package authz

import (
	"maps"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// Membership is one org membership: the org, and the coarse role held in it. The
// JSON shape is the fixed claim contract — a token IAM mints and a consumer reads
// round-trips byte for byte.
type Membership struct {
	Org  string `json:"org"`
	Role Role   `json:"role,omitempty"`
}

// App is the confidential client a request authenticated as, resolved by IAM from
// its own application row. It is NOT a wire claim: a token cannot assert it, which
// is what keeps the capability gate below out of a caller's reach.
//
// An app principal is never a platform admin and never an org admin — its whole
// authority is the capability allowlist (entity.go), so a leaked client credential
// can neither read another tenant nor touch signing material.
type App struct {
	// Name is the application name — the key a capability allowlist is written in.
	Name string

	// Owner is the organization that OWNS the application row: a reserved platform
	// org for a platform console, the tenant's own org for a customer app. It is not
	// the org the application SERVES. A capability is granted only when this is a
	// reserved signing owner, so a tenant that registers an app whose name collides
	// with a platform console inherits none of its authority.
	Owner string

	// Cert is the name of the signing cert the application row references. It is
	// carried here so the self-read clause can admit an app exactly one cert — its
	// own — without the decision reaching into a store.
	Cert string
}

// Claims are the claims Hanzo IAM mints. internal/oidc signs THIS type, so the
// issuer and every reader share one definition and cannot disagree about a
// field's name, presence or meaning.
type Claims struct {
	jwt.RegisteredClaims

	Scope        string `json:"scope,omitempty"`
	Organization string `json:"organization,omitempty"`
	Email        string `json:"email,omitempty"`

	// EmailVerified is the ISSUER's assertion that the address in Email was
	// PROVEN — someone held the mailbox and answered. It is not a property of the
	// string beside it: Email is only ever what a signup form typed, and a
	// well-formed address nobody owns is the cheapest thing on the internet to
	// produce.
	//
	// ABSENT IS FALSE, and a consumer must read it that way. omitempty means a
	// token that never proved anything carries no field at all, which is the same
	// wire shape as every token minted before this claim existed — so the only
	// safe reading of "missing" is "not verified". Defaulting the other way would
	// hand every legacy and every unproven token the answer it wants.
	//
	// It exists because a bot's address is free and its consequences are not:
	// consumers gate FUNDING on it (cloud's starter credit), so the question this
	// field answers is whether a human was ever reachable at all.
	EmailVerified bool `json:"email_verified,omitempty"`

	Name string `json:"name,omitempty"`

	// Owner is the org of the APPLICATION the token was minted through, NOT the
	// subject's own. IAM's Sign stamps `Owner: app.Organization` for every
	// authorization_code and refresh token (internal/oidc/jwt.go), so it follows
	// whichever app a person signed in through.
	//
	// IT IS THEREFORE NOT AUTHORITY, and reading it as the home org makes platform
	// sudo a property of the APPLICATION: anyone signing in through an app owned by
	// the reserved org would arrive as a platform admin. Use [Claims.Home], which
	// reads the subject's own membership.
	//
	// It is still worth carrying: for a client_credentials token the app IS the
	// subject, so this is that machine's own org, and Home says so.
	Owner string `json:"owner,omitempty"`

	// PreferredUsername is the IAM USERNAME — the `<name>` half of
	// `<owner>/<name>`, e.g. "z" — not a display name. A consumer addressing a
	// wallet needs it: cloud's money path addresses `<org>/<username>`, and with
	// no username claim it fell back to `name` (a DisplayName) and addressed
	// `hanzo/Grace Hopper`, a wallet no funding path can name, while the balance
	// sat in `hanzo/z`. Every signed-in completion then 402'd on a funded account.
	PreferredUsername string `json:"preferred_username,omitempty"`

	// BillingAccount names WHICH LEDGER this token spends from. It is SIGNED, so
	// a caller cannot name its own payer — this is IAM stating who is entitled to
	// spend what. Empty is meaningful rather than missing: no explicit
	// entitlement, and the consumer keeps the behaviour it already had.
	BillingAccount string `json:"billing_account,omitempty"`

	// IsAdmin is IAM's ORG-level role bit: an org owner carries it within their
	// own org.
	//
	// IT IS NOT PLATFORM AUTHORITY, and reading it as such is a privilege
	// escalation. Gating the money/admin permission on it let any org owner
	// satisfy commerce's admin gates — unlimited free balance. Use Sudo
	// for platform authority and OrgAdmin for this one; never this field directly.
	IsAdmin bool `json:"isAdmin,omitempty"`

	// Orgs is the membership set — every org the subject may act in, home org
	// first. A resource server authorizes an org-switch against it with no
	// round-trip. A machine token has no membership and omits the claim.
	Orgs []Membership `json:"orgs,omitempty"`

	// Workspace and Project narrow the org along the location path
	// (org/workspace/project). Both are SUB-SCOPES, never authority: they say
	// WHERE a request acts, and Can says whether it may. Absent means the whole
	// scope above — a token with no project acts across the workspace, one with
	// neither acts across the org.
	//
	// They are separate claims rather than one printed path because IAM signs the
	// segments it resolved; joining them is Location's job, and a consumer that
	// wants one segment should not have to parse a path to get it.
	Workspace string `json:"workspace,omitempty"`
	Project   string `json:"project,omitempty"`

	Nonce string `json:"nonce,omitempty"`
	Azp   string `json:"azp,omitempty"`

	// TokenType is "access-token" or "id-token" and NOTHING else. It says which
	// of the two a token is, never what kind of subject holds it — see Type.
	TokenType string `json:"tokenType,omitempty"`

	// Type is IAM saying, in a signed claim, that the subject is a PROGRAM.
	// `clientCredentialsGrant` is the only place that stamps it (iam
	// internal/oidc/token.go), and a person's identity leaves it empty, so
	// Program is a positive proof where len(Orgs)==0 is only an absence.
	//
	// Read the value from Program below rather than spelling it: this claim is
	// `type`, not `tokenType`, and the two are one letter apart in prose and a
	// whole security property apart in effect.
	Type string `json:"type,omitempty"`

	// Runner is IAM's marker on the token it signs for an organization's CI runner:
	// the credential that organization's administrator mints for `<org>-runner`
	// (iam internal/oidc runner.go), which the Factory reads and no other resource
	// server is meant to.
	//
	// Such a token names its org with the role admin, because that is how the Factory
	// reads what a runner may do FOR the org, and that is also the shape of a person who
	// administers it. The marker is what tells them apart: it is signed, only the
	// runner mint writes it, and where it is present the subject is a program
	// ([Claims.Machine]) whatever its `orgs` say — so no reader that asks OrgAdmin or
	// Sudo takes a runner for an org's administrator.
	Runner *RunnerMark `json:"hanzo_runner,omitempty"`

	// App is the confidential client the request authenticated as, or nil for a
	// human. IAM resolves it from its own application row and sets it after
	// verification; it is never decoded from the token, so `json:"-"`.
	App *App `json:"-"`
}

// RunnerMark is the claim IAM signs into a runner's token: the org the runner acts
// for, what kind of owner that is, and the credential's own id.
type RunnerMark struct {
	For  string `json:"for"`
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// AdminOrg is the reserved org slug IAM seeds PLATFORM (sudo) admins into.
//
// The org IS the capability. There is no separate superadmin boolean, because a
// flag beside the org is a second source of truth for one fact, and the two can
// disagree.
const AdminOrg = "admin"

// Home is the org the SUBJECT belongs to — the identity and billing anchor, and the
// only org that confers authority.
//
// It is the first entry of the membership set, which store.MemberOrgRefs builds
// home-first from the user row: `refs := []OrgRef{{Org: user.Owner, …}}` before any
// other membership. That is the subject's OWN org, resolved from the user record
// rather than from whichever application minted the token.
//
// It deliberately does NOT fall back to the `owner` claim. Falling back is precisely
// the app-selected value this exists to stop trusting, and empty means empty: a token
// with no membership set resolves NO home org and every gate above must fail closed.
//
// For a MACHINE the app IS the subject, so its own org is the `owner` claim and there
// is no user to mis-attribute — but a machine holds no admin scope either way
// (see [Claims.Machine]), so this returns empty for one and the callers that need a
// machine's org read it from the credential that authenticated it.
func (c *Claims) Home() string {
	if c == nil || len(c.Orgs) == 0 {
		return ""
	}
	return c.Orgs[0].Org
}

// Machine reports whether these claims belong to a machine rather than a person.
//
// The signal is the MEMBERSHIP SET, because that is the one IAM guarantees. A
// person's token always carries at least their home org: store.MemberOrgRefs
// opens with {user.Owner, HomeRole(user)} before it appends anything else, so
// every user token IAM signs has a non-empty `orgs`. A client_credentials token
// carries none — IAM's own token.go says why, at the call that mints it: "a
// machine token has no user and therefore no membership set", so "an app token can
// never carry a tenancy it did not earn".
//
// This is not an inference about token shape, it is the semantics: authority here
// IS membership, and an identity with no memberships has none to hold.
//
// It fails closed. A user token whose membership set did not resolve reads as a
// machine and loses the two admin scopes; it does not gain them.
//
// An App principal is a confidential client by construction — IAM resolves it from
// its own application row after verification, so it is a statement rather than a
// claim, and it stands on its own.
//
// So is a runner: IAM signs [Claims.Runner] into the token of an organization's CI
// runner, whose `orgs` name its org with the role admin. That is a program holding a
// role, not a person holding an org, and it reads as one here.
//
// WHAT THIS REPLACES: `tokenType == "application"` and an owner-bound
// "<owner>-platform-kms" audience. IAM assigns `tokenType` exactly two values,
// "access-token" and "id-token" (internal/oidc/jwt.go), and never "application" —
// so the check could not fire, and every machine fell through to the audience
// clause, which only matches one identity in the estate. An admin-org
// client_credentials token therefore read as a HUMAN and Sudo admitted it:
// cross-tenant reads plus the platform header the money gates trust. The tests
// covering it built their machine with the value IAM never mints, so they passed.
func (c *Claims) Machine() bool {
	if c == nil {
		return false
	}
	return c.App != nil || c.Program() || c.Runner != nil || len(c.Orgs) == 0
}

// Program is the value IAM signs into [Claims.Type] for a client_credentials
// token, and the one this package compares against.
const Program = "application"

// Program reports that IAM SAID this subject is a program, rather than this
// package inferring it from what the token lacks.
//
// The difference matters where the answer grants something. A consumer asking
// Machine gets the conservative union — anything that looks like a program is
// treated as one, so a membership set that failed to resolve loses authority
// rather than gaining it. A consumer handing out reach should ask this instead
// and refuse what cannot prove itself, because "no memberships" is a shape a
// human token can take on a bad day and a shape an attacker can aim for.
//
// The claim is `type`. An earlier attempt at this predicate read `tokenType`,
// which IAM assigns only "access-token" and "id-token" — so it never fired,
// every machine fell through, and the tests passed because they built their
// fixture with the value IAM never mints. Verified against the issuer, not a
// fixture: iam pkg/schema/user.go declares the constant, internal/oidc/jwt.go
// declares the claim, and internal/oidc/token.go sets it in exactly one place.
func (c *Claims) Program() bool {
	return c != nil && c.Type == Program
}

// Sudo reports platform authority — SuperAdmin: a PERSON whose own org is the
// reserved admin org AND who holds that org's admin role. It is the only
// cross-tenant scope, and the one predicate every reader of a token asks, so
// platform authority cannot mean two things in two places.
//
// The person's own org is [Claims.Home], the first entry of the signed `orgs`
// set: IAM opens that set with the org its user row lives in and the role the
// row holds there (store.MemberOrgRefs: admin for a row with IsAdmin, member for
// any other), and IAM decides SuperAdmin on that same row
// (schema.User.SuperAdmin: owner is the admin org AND IsAdmin). So a token reads
// the way the row it was minted from reads: a person provisioned in the admin org
// who is not its admin arrives as {admin, member} and holds no platform
// authority, and a demoted SuperAdmin loses it in every reader at once. It is
// never the `owner` claim, which is the org of whichever application minted the
// token.
//
// A MEMBERSHIP of the admin org held from anywhere else is not platform
// authority. Platform authority goes to named people provisioned IN the admin
// org; adding a brand org's user to it grants them nothing, and reading it as a
// grant is how an org's own people end up administering the platform.
//
// A machine is never one. A client_credentials token, a confidential client and
// a token without a membership set are all [Claims.Machine], so an admin-org
// program holds no authority here however its claims are shaped, and a person
// whose membership set failed to resolve loses platform authority rather than
// gaining it.
//
// The org is compared VERBATIM, like every other org comparison here: folding
// case or space would make an org someone can self-serve ("Admin", "admin ") the
// reserved one, which is the whole escalation in a single strings call.
func (c *Claims) Sudo() bool {
	return c != nil && !c.Machine() && c.Home() == AdminOrg && c.Orgs[0].Role.Admits(Write)
}

// opens reports whether membership m opens its org to these claims. Every
// membership does but one: the admin org, which only a SuperAdmin reaches
// ([Claims.Sudo]). A membership row there confers nothing, so it neither selects
// the org nor administers it nor grants a path under it.
//
// A brand's directory opens to nobody either: it holds the brand's customer
// accounts and is no one's tenant, so belonging to it — which every customer does,
// as their home — selects nothing, administers nothing and grants no path.
//
// An org the platform runs (IsPlatformOrg) opens to the people who run it — its
// owners and admins — to a SuperAdmin, and to its own machines: a machine whose
// application serves that org (`owner`), never one from elsewhere that holds a
// plain membership of it. Its plain members
// are not one tenant: a customer who landed in a brand org shares nothing with its
// staff, so belonging there opens none of the brand's data.
//
// A machine that is no application — a runner, or a token IAM marks as a program —
// opens its own org and no other: the role in its membership is not a person's.
func (c *Claims) opens(m Membership) bool {
	if IsDirectory(m.Org) {
		return false
	}
	if m.Org == AdminOrg {
		return c.Sudo()
	}
	if isPlatformNonDir(m.Org) {
		if c.Machine() {
			if c.App == nil {
				return m.Org == c.Owner
			}
			return m.Org == c.Owner || m.Role.Admits(Write)
		}
		return c.Sudo() || m.Role.Admits(Write)
	}
	return true
}

// OrgAdmin reports whether these claims administer the named org — admin OF
// ONE'S OWN org, which is org-scoped self-service and NEVER platform authority.
//
// The org is compared VERBATIM. "acme" and "acme " are distinct identifiers to
// IAM, so a trim here would fold two tenants into one. The ROLE is folded by
// Role.Admits, which also folds owner into admin.
//
// A machine never administers an org through this predicate: a
// client_credentials app is issued for a purpose, not handed an org's
// self-service surface.
func (c *Claims) OrgAdmin(org string) bool {
	if c == nil || c.Machine() || org == "" {
		return false
	}
	if c.IsAdmin && org == c.Home() && !IsDirectory(org) {
		return true
	}
	for _, m := range c.Orgs {
		if m.Org == org && c.opens(m) {
			return m.Role.Admits(Write)
		}
	}
	return false
}

// Default is the org a request acts in when it selects none: the first org the
// membership set opens. For most accounts that is the home org, which IAM lists
// first. For an account whose home is a brand's directory it is the org listed
// right after it — the personal org — and for a plain member of an org the
// platform runs, the first org of their own. Empty when the set opens nothing, and
// every org gate then fails closed.
func (c *Claims) Default() string {
	if c == nil {
		return ""
	}
	for _, m := range c.Orgs {
		if m.Org != "" && !HasUnsafeRune(m.Org) && c.opens(m) {
			return m.Org
		}
	}
	return ""
}

// Tenancy is the part of the membership set these claims act in: every
// membership that opens its org, in IAM's order, so its first entry is
// [Claims.Default]. A surface that offers a choice of org offers these and no
// others; a membership left out is one that selects nothing.
func (c *Claims) Tenancy() []Membership {
	if c == nil {
		return nil
	}
	var out []Membership
	for i, m := range c.Orgs {
		if m.Org != "" && !HasUnsafeRune(m.Org) && c.opens(m) {
			if out == nil {
				out = make([]Membership, 0, len(c.Orgs)-i)
			}
			out = append(out, m)
		}
	}
	return out
}

// EffectiveOrg resolves WHICH ORG a request acts in: the org the client selected
// when the signed membership set admits it (or the operator may masquerade),
// otherwise the default org ([Claims.Default]).
//
// It fails closed to the default. A selected org outside the membership set is not
// an error to surface, it is simply not granted, and a directory is never one a
// request acts in.
func (c *Claims) EffectiveOrg(selected string) (org string, switched bool) {
	if c == nil {
		return "", false
	}
	def := c.Default()
	if selected == "" || selected == def || HasUnsafeRune(selected) {
		return def, false
	}
	if c.Sudo() {
		return selected, true
	}
	for _, m := range c.Orgs {
		if m.Org == selected && c.opens(m) {
			return selected, true
		}
	}
	return def, false
}

// LedgerOrg resolves WHICH ORG PAYS for a request, from the same selection
// EffectiveOrg reads.
//
// It is a SECOND function with its own branch rather than a reuse of the first,
// because acting and paying are different questions and one answer cannot serve
// both. A platform operator inspecting a customer's org must not spend the
// customer's money, so the ledger stays on the operator's HOME org while the data
// scope moves to the customer. Everyone else pays from the org they act in — that
// IS the product: a person belongs to several orgs, picks one, and that org is the
// payer of record.
//
// It takes the RAW selection, exactly like EffectiveOrg, so the two can never be
// mis-threaded by a caller passing one's output into the other.
func (c *Claims) LedgerOrg(selected string) string {
	if c == nil {
		return ""
	}
	if c.Sudo() {
		return c.Home()
	}
	org, _ := c.EffectiveOrg(selected)
	return org
}

// Location is the path a request acts AT: the effective org, then the workspace
// and project the token names, stopping at the first absent segment.
//
// Stopping is what keeps a path a location. A project under no workspace would
// print acme/web and collide with a WORKSPACE named web — two different places
// with one name, which is the fold every identifier rule here exists to prevent.
// A segment that is not an injective identifier ends the path for the same reason.
func (c *Claims) Location(selected string) Path {
	if c == nil {
		return nil
	}
	org, _ := c.EffectiveOrg(selected)
	if org == "" || HasUnsafeRune(org) {
		return nil
	}
	if c.Workspace == "" || HasUnsafeRune(c.Workspace) {
		return Path{org}
	}
	if c.Project == "" || HasUnsafeRune(c.Project) {
		return Path{org, c.Workspace}
	}
	return Path{org, c.Workspace, c.Project}
}

// UserID resolves the subject's stable identifier: `sub`, then the username,
// then the display name. IAM may leave `sub` empty on some token shapes.
func (c *Claims) UserID() string {
	if c == nil {
		return ""
	}
	if v := strings.TrimSpace(c.Subject); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.PreferredUsername); v != "" {
		return v
	}
	return strings.TrimSpace(c.Name)
}

// Username is the IAM username — the half a wallet address is built from. It
// never falls back to the display name, because addressing a wallet by a display
// name names a wallet nothing can fund.
func (c *Claims) Username() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.PreferredUsername)
}

// Grants projects the signed membership set onto the grant model: a membership in
// an org IS a grant at that org's path. An org-wide member therefore needs no
// separate grant row, and the two representations cannot disagree.
//
// A membership whose org is not an injective identifier yields no grant — the same
// refusal EffectiveOrg makes, for the same reason.
func (c *Claims) Grants() []Grant {
	if c == nil {
		return nil
	}
	subject := c.UserID()
	if subject == "" {
		return nil
	}
	out := make([]Grant, 0, len(c.Orgs))
	var scopes []string
	for i, m := range c.Orgs {
		if m.Org == "" || HasUnsafeRune(m.Org) || !c.opens(m) {
			continue
		}
		if scopes == nil {
			scopes = make([]string, 0, len(c.Orgs)-i)
		}
		idx := len(scopes)
		scopes = append(scopes, m.Org)
		out = append(out, Grant{Subject: subject, Scope: Path(scopes[idx : idx+1 : idx+1]), Role: m.Role})
	}
	return out
}

// Can reports whether these claims may v at target, given the grant set IAM holds
// for this subject. The caller supplies that set — this leaf holds no store.
//
// The signed membership set is folded in via Grants, so an org-wide member is
// authorized without a round-trip; grants adds everything narrower than an org
// (workspace, project, an invite-only project, a delegation to an agent).
//
// The platform operator is admitted anywhere, and only as a HUMAN: an admin-org
// machine identity is not a cross-tenant principal.
func (c *Claims) Can(v Verb, target Path, grants []Grant) bool {
	if c == nil {
		return false
	}
	if c.Sudo() {
		return true
	}
	subject := c.UserID()
	if subject == "" || len(target) == 0 {
		return false
	}
	if org := target[0]; org != "" && !HasUnsafeRune(org) {
		for _, m := range c.Orgs {
			if m.Org == org && c.opens(m) && m.Role.Admits(v) {
				return true
			}
		}
	}
	return Can(subject, v, target, grants)
}

// signingOwners are the reserved platform organizations that own token-signing
// certificates. A signing cert is trusted ONLY under these owners, so a tenant
// can never shadow a platform signing key by creating a cert with the same name
// (the JWKS `kid`) under its own org and forging tokens.
var signingOwners = []string{AdminOrg, "built-in"}

// SigningOwners lists those owners, most trusted first — the order a lookup by
// `kid` walks, so a name filed under both resolves to the platform's own cert.
//
// It returns a COPY. The trust boundary is not a variable a caller can append to:
// handing out the slice itself would let any consumer widen the set of orgs whose
// certs verify a token, from anywhere in the process.
func SigningOwners() []string { return slices.Clone(signingOwners) }

// IsSigningOwner reports whether owner is a reserved platform signing-cert owner —
// the trust boundary the JWKS and token verification enforce, and the owner-pin a
// capability is granted under.
func IsSigningOwner(owner string) bool {
	return owner == AdminOrg || owner == "built-in"
}

// serviceOrg is the system organization that owns service/app principals —
// reserved alongside the signing owners, but not itself a signing owner.
const serviceOrg = "app"

// IsReservedOrg reports whether owner is a SYSTEM organization a self-service,
// federated, or otherwise customer-driven flow may NEVER land a principal in. It
// is the ONE predicate that boundary shares, so the reserved set is defined in
// exactly one place and can never drift between those surfaces.
//
// The set is the platform-sudo/signing trust boundary — IsSigningOwner, composed
// so a newly-reserved signing owner is covered here for free — plus the
// service-principal org. A user created under any of these is a platform identity,
// not a customer. Fail-closed by construction: an unknown org is NOT reserved, so
// legitimate tenants are unaffected while every reserved org is refused.
func IsReservedOrg(owner string) bool {
	return owner == AdminOrg || owner == "built-in" || owner == serviceOrg
}

// platformOrgs are the orgs the platform runs under its own names: the brands,
// "platform" (the org cloud's flags app keeps the platform switches under, the
// `beta` flag among them), and the estate's own forge and registry namespaces
// (git.hanzo.ai/hanzoai, ghcr.io/luxfi, ...), which a customer org of the same name
// would claim wherever an org name addresses a namespace.
var platformOrgs = []string{
	"hanzo", "lux", "zoo", "pars", "platform",
	"hanzoai", "luxfi", "zooai", "hanzo-inc", "hanzo-apps", "hanzo-community",
}

// fundedOrgs are customer orgs the platform funds by name (commerce grants them an
// enterprise tier and a credit floor). Their names are held, and they are run by
// their customers.
var fundedOrgs = []string{"adnexus", "bootnode", "osage"}

// directories name, for each brand, the org its customers' accounts live in. A
// directory holds identities and nothing else: it is every customer's home and no
// one's tenant (see [Claims.opens]).
var directories = map[string]string{
	"hanzo": "hanzo-id",
	"lux":   "lux-id",
	"zoo":   "zoo-id",
	"pars":  "pars-id",
}

// DirectoryOf is the directory a brand's customers live in, or "" for an org that
// is not a brand with one.
func DirectoryOf(brand string) string { return directories[brand] }

// Directories maps each brand to its directory. It returns a copy.
func Directories() map[string]string { return maps.Clone(directories) }

// IsDirectory reports whether org is a brand's directory.
func IsDirectory(org string) bool {
	switch org {
	case "hanzo-id", "lux-id", "zoo-id", "pars-id":
		return true
	}
	return false
}

// isPlatformNonDir reports whether name is a reserved or platform-run org excluding directories.
func isPlatformNonDir(name string) bool {
	switch name {
	case AdminOrg, "built-in", serviceOrg,
		"hanzo", "lux", "zoo", "pars", "platform",
		"hanzoai", "luxfi", "zooai", "hanzo-inc", "hanzo-apps", "hanzo-community":
		return true
	}
	return false
}

// heldOrgs are the names, beyond the reserved system orgs, that no customer may
// found: the platform's, the funded customers', and the directories.
var heldOrgs = func() []string {
	out := slices.Concat(platformOrgs, fundedOrgs)
	for _, d := range directories {
		out = append(out, d)
	}
	slices.Sort(out[len(platformOrgs)+len(fundedOrgs):])
	return out
}()

// IsHeldOrg reports whether name is one no customer may found: a reserved system
// org (IsReservedOrg) or one of the held names. It is the ONE list IAM's
// onboarding and seed and cloud's org creation read, so they cannot disagree.
func IsHeldOrg(name string) bool {
	if isPlatformNonDir(name) || IsDirectory(name) {
		return true
	}
	switch name {
	case "adnexus", "bootnode", "osage":
		return true
	}
	return false
}

// IsPlatformOrg reports whether name is an org the platform itself runs: a
// reserved system org, one of the platform's own names, or a directory. A held
// org that is not one of these is a customer's (fundedOrgs), and its admins run it
// as any customer's admins do.
func IsPlatformOrg(name string) bool {
	return isPlatformNonDir(name) || IsDirectory(name)
}

// HeldOrgs lists the held names beyond the reserved system orgs. It returns a copy.
func HeldOrgs() []string { return slices.Clone(heldOrgs) }

// internalOrgs are tenants whose money is the platform's own: orgs the owner opened to
// buy the platform's plans on the owner's own card. They are customers' in every other
// respect — founded, shared and run like any tenant, and not held — and no figure of
// customer money counts them.
var internalOrgs = []string{"z24", "zk"}

// IsInternalOrg reports whether name's money is the platform's own: a held org
// (IsHeldOrg) or one of internalOrgs. It is the ONE list a board reads to leave the
// platform's own activity out of a customer figure.
func IsInternalOrg(name string) bool {
	return name == "z24" || name == "zk" || IsHeldOrg(name)
}

// InternalOrgs lists the internal orgs beyond the held ones. It returns a copy.
func InternalOrgs() []string { return slices.Clone(internalOrgs) }

// HasUnsafeRune reports whether an identifier carries whitespace, a control rune
// or a format rune.
//
// An org, and every path segment below it, is a TENANCY key and must be
// injective: "acme " and "acme" are two strings a trim would fold into one —
// anywhere in the stack, including transport header handling — and folding two
// tenants together is a cross-tenant read. Such an identifier grants NOTHING; it
// is refused rather than cleaned, because cleaning IS the fold.
func HasUnsafeRune(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x80 {
			if b <= 0x20 || b == 0x7f {
				return true
			}
			continue
		}
		if b == 0xe2 && i+2 < len(s) && s[i+1] == 0x80 && s[i+2] >= 0x8b && s[i+2] <= 0x8d {
			return true
		}
		if b == 0xef && i+2 < len(s) && s[i+1] == 0xbb && s[i+2] == 0xbf {
			return true
		}
	}
	return false
}
