// IAM's identity registry: who may act on a row of identity material.
//
// This is a DIFFERENT question from the grant model in grant.go, and stays a
// different predicate. Grants authorize a LOCATION — org/workspace/project and
// below. The registry addresses IAM's own rows by (owner, name) and adds three
// things a location cannot express: the reserved-owner gate that keeps signing
// material out of a tenant's reach, the capability allowlist a confidential client
// is limited to, and the self-read clauses by which a relying party bootstraps
// itself. Two questions, two predicates, no overlap.
//
// The DECISION is here. What needs a store — loading the user record, resolving a
// key to its owner, reading the membership rows — stays in IAM, which then states
// the outcome as a Principal and asks this.

package authz

import "strings"

// Entity addresses one row in IAM's identity registry: its Kind (the plural
// entity noun — users, certs, applications, organizations, projects, keys) and the
// (Owner, Name) pair identifying it.
type Entity struct {
	Kind  string
	Owner string
	Name  string
}

// Cap is one capability a confidential client may hold: a Name for diagnostics
// and the Env variable holding its comma-separated allowlist of application names.
//
// A Cap is the ONLY thing an app principal's authority is made of — an app is
// never a platform admin and never an org admin — so a leaked client credential
// grants exactly the capabilities its NAME was allowlisted for and nothing more.
type Cap struct {
	Name string
	Env  string
}

// The capability set, matching the live allowlists byte for byte (universe
// infra/k8s/operator/crs/iam.yaml). Every one is fail-secure: an unset or empty
// allowlist denies EVERY app.
var (
	// CapKeyMint gates minting, rotating, or revoking a credential on another
	// principal's behalf — the service-account administration boundary, since a
	// minted key is an org-billing credential. Minting reaches across tenants; the
	// read it also grants does not. It lists the key set it administers WITHIN THE
	// TENANT THE APP SERVES — the list handler pins that tenant — but a NAMED key of
	// another tenant is not readable through it: writing a credential into a tenant
	// is not licence to read that tenant's rows back. Every key read is masked.
	CapKeyMint = Cap{Name: "key-mint", Env: "IAM_KEY_MINT_ALLOWED_APPS"}

	// CapUserAdmin gates cross-user account mutation (owner, isAdmin, email, type,
	// credentials) — cloud moves an onboarding user into the org it just created
	// through this.
	CapUserAdmin = Cap{Name: "user", Env: "IAM_USER_ADMIN_APPS"}

	// CapOrgAdmin gates organization create/read/update/delete. Unlike the
	// signing-material capabilities this one is populated in every environment: the
	// brand consoles legitimately create customer orgs during onboarding.
	CapOrgAdmin = Cap{Name: "organization", Env: "IAM_ORG_ADMIN_APPS"}

	// CapServiceAccountRead gates LISTING an org's service accounts — names and
	// metadata only, never secrets. It is the read-only counterpart to CapKeyMint (a
	// read cap can never mint, rotate, or delete a credential) and is additionally
	// tenant-bound by BoundTo.
	CapServiceAccountRead = Cap{Name: "service-account-read", Env: "IAM_SA_LIST_ALLOWED_APPS"}

	// CapKeyResolve gates resolving an opaque SECRET API key (hk-/sk-) to its owning
	// principal. It is a CREDENTIAL-DISCLOSURE boundary: the caller presents a secret
	// key and learns WHO it authenticates, so it must never be an arbitrary
	// authenticated caller. A public pk- is NOT resolved here — it is write-only, and
	// its own narrower CapPublishableResolve turns it into an org, never a principal.
	// The intended sole holder is cloud's identity boundary, which turns a keyed
	// request into the same principal a JWT yields. A human holds it vacuously, so
	// the handler also requires an app principal to keep this a service-only door.
	CapKeyResolve = Cap{Name: "key-resolve", Env: "IAM_KEY_RESOLVE_APPS"}

	// CapPublishableResolve gates resolving a WRITE-ONLY publishable pk- to just the
	// ORG that holds it, for cloud's ingest boundary. It is strictly NARROWER than
	// CapKeyResolve and deliberately a separate authority: this door discloses only
	// an org (a pk- is public, shipped in client JS), NEVER a principal, so a client
	// granted org-resolve must never thereby be able to disclose WHO a secret key
	// authenticates.
	CapPublishableResolve = Cap{Name: "publishable-resolve", Env: "IAM_PUBLISHABLE_RESOLVE_APPS"}
)

// Env resolves a capability allowlist by variable name. os.Getenv satisfies it in
// a server; a map literal satisfies it in a test.
//
// The allowlist is per-environment DATA, so the decision takes the lookup as an
// INPUT and never reads the process environment itself — that is what keeps this
// leaf free of config. A nil Env denies every capability.
type Env func(name string) string

// capFor maps an entity kind to the capability a confidential client needs to act
// on it. A kind with NO mapping grants an app nothing: unmapped denies exactly as
// an unset allowlist does, which is the live behaviour for every capability a
// deployment leaves empty — certs, providers, tokens, syncers and webhooks are all
// deny-all by design, because no client credential should ever reach signing
// material. Only the kinds a live confidential client touches are mapped: the brand
// consoles create customer orgs, cloud moves the onboarding user into the org it
// just created, and the credential administrator lists the key set it mints within
// the tenant it serves.
func capFor(kind string) Cap {
	switch kind {
	case "organizations":
		return CapOrgAdmin
	case "users":
		return CapUserAdmin
	case "keys":
		return CapKeyMint
	}
	return Cap{}
}

// Principal is WHO acts, reduced to exactly what the registry decision reads. It
// is a VALUE, not a token and not a row: IAM resolves it from its store, a service
// behind the edge projects one from verified Claims, and both then ask the same
// predicate. Resolving a principal and deciding what it may do are different jobs,
// and this type is the line between them.
type Principal struct {
	// Org is the principal's OWN organization — its tenancy anchor. For a person it
	// is the org of the account, resolved from the user record rather than from
	// whichever application minted the token. For a confidential client it is the org
	// the application SERVES, which is not the org that owns the application row.
	Org string

	// User is the principal's name within Org, and is empty for a machine. It keys
	// the one self-service clause: a regular user reads its own record.
	User string

	// Admin is the ORG-level role bit, scoped to Org and never platform authority.
	Admin bool

	// Sudo is platform authority — SuperAdmin: the only cross-tenant scope, and
	// the only scope that may write a platform-owned row.
	//
	// It is an input rather than something derived here, because it is RESOLVED
	// from different evidence by different callers while the rule is one: a person
	// whose own org is the reserved admin org. IAM reads it off the live user row
	// (schema.User.SuperAdmin); a service behind the edge reads it off the signed
	// token ([Claims.Sudo], the first entry of `orgs`). A membership of the admin
	// org is not it, and an app principal never is.
	Sudo bool

	// Machine marks a principal that is no person: a service account or a
	// program's token. It owns nothing.
	Machine bool

	// App is the confidential client the request authenticated as, or nil for a
	// person. An app principal is never Sudo and never Admin: its whole authority is
	// its capability allowlist plus the self-read clauses, so a leaked client
	// credential can neither read another tenant nor touch signing material.
	App *App

	// Orgs is every org the principal may act in besides — or including — its home
	// org, and the role held there. Membership is the authority on the tenant
	// registry: a person's account lives in one org while the orgs they work in are a
	// set, so keying that clause on Org alone refuses an org's own admin the org they
	// administer. Empty for an app principal, whose scope is its served tenant.
	Orgs map[string]Role
}

// MemberOf reports whether p may act in org through its home org or a
// membership. It is the ONE membership question, asked by this decision and by a
// service scoping a request alike, so nothing re-derives the set. Presence is the
// test, not the role: belonging is what a read needs.
//
// The admin org is the exception: only a SuperAdmin reaches it. A membership row
// there reaches nothing, so a brand org's user is not given platform authority by
// being added to it, and neither is a machine that lives in it. A brand's directory
// is the same: every customer lives there, so living there reaches nothing — not
// the directory's rows, not the other customers in it. And an org the platform
// runs reaches its admins, never its plain members.
func (p *Principal) MemberOf(org string) bool {
	if p == nil || org == "" {
		return false
	}
	if org == AdminOrg || IsDirectory(org) {
		return p.Sudo
	}
	// An org the platform runs is one tenant only for the people who run it. A plain
	// member — a customer who landed in a brand org — belongs to none of its data. Its
	// own machines and the application that serves it are its own; a machine of
	// another org holding a plain membership there is a plain member.
	if IsPlatformOrg(org) && !((p.Machine || p.App != nil) && p.Org == org) {
		return p.Sudo || p.AdminOf(org)
	}
	if org == p.Org {
		return true
	}
	_, ok := p.Orgs[org]
	return ok
}

// AdminOf reports whether p administers org — its own org as an org admin, or an
// org it holds an owner/admin membership in. A plain member never qualifies:
// belonging to an org is permission to see it, not to edit it. Role.Admits folds
// owner into admin, so the founder of a self-serve org is not refused their own.
//
// It is the ONE org-admin question: the registry decision below asks it of every
// row a tenant owns, and a service that scopes a request to an org asks the same
// one, so an admin is an admin wherever their account happens to live. The admin
// org and a brand's directory are the exceptions [Principal.MemberOf] states: only
// a SuperAdmin administers them.
//
// A machine that is no application administers nothing: a runner's token names its
// org with the role admin, and that role is what the Factory reads, not a person's
// authority over the org's rows.
func (p *Principal) AdminOf(org string) bool {
	if p == nil || org == "" || (p.Machine && p.App == nil) {
		return false
	}
	if org == AdminOrg || IsDirectory(org) {
		return p.Sudo
	}
	if org == p.Org && p.Admin {
		return true
	}
	return p.Orgs[org].Admits(Write)
}

// OwnerOf reports whether p owns org: a SuperAdmin, or a person holding the
// owner role there. Only an owner deletes an org, and only an owner grants,
// removes, demotes or transfers the owner role; an admin never does. The admin
// org is owned by the SuperAdmins alone, and a machine owns nothing.
func (p *Principal) OwnerOf(org string) bool {
	if p == nil || org == "" {
		return false
	}
	if p.Sudo {
		return true
	}
	if org == AdminOrg || IsDirectory(org) || p.App != nil || p.Machine {
		return false
	}
	return p.Orgs[org].Is(Owner)
}

// Holds reports whether p holds capability cap.
//
// A non-app principal holds every capability vacuously: this gate concerns
// confidential clients ONLY, and a person's authority is decided by CanEntity.
// Conflating the two would either lock every person out or hand every app a
// person's scope. A nil principal holds nothing.
//
// Fail-secure: an app whose allowlist is unset, empty, or does not name it holds
// nothing.
//
// The key is the application NAME, not its (owner, name) row. That alone would let
// ANY owner's app claim a listed name, so Holds ALSO pins the app's OWNING org to a
// reserved platform signing owner: the name is thereby reserved to the platform's
// admin-owned app, and a tenant that registers <theirOrg>/hanzo-console — same
// name, its own owner — inherits none of its grants. The pin is what ENFORCES that
// reservation; the name match alone was the escalation.
func (p *Principal) Holds(cap Cap, env Env) bool {
	if p == nil {
		return false
	}
	return holdsApp(p.App, cap, env)
}

func holdsApp(app *App, cap Cap, env Env) bool {
	if app == nil {
		return true // not an app; the org policy decides
	}
	if !app.named() {
		return false
	}
	if !IsSigningOwner(app.Owner) {
		return false
	}
	if cap.Env == "" || env == nil {
		return false
	}
	for item := range strings.SplitSeq(env(cap.Env), ",") {
		// An EMPTY entry names no app. Splitting "" yields one empty field and
		// splitting "a,,b" yields another, so without this an app whose name compared
		// equal to "" held every capability off an UNSET allowlist — the failure
		// direction this gate exists to make impossible.
		if item = strings.TrimSpace(item); item != "" && item == app.Name {
			return true
		}
	}
	return false
}

// named reports whether the app row carries the NAME its authority is keyed on.
//
// A nameless App is a MALFORMED principal, not a person and not a client, and it
// authorizes nothing: the capability allowlist is keyed on the name and the
// self-read clause matches on it, so a name of "" turns both into a comparison
// against the empty string — which an unset allowlist and an unnamed target both
// satisfy. Refusing it here is what makes "fail-secure" true of the decision rather
// than true of whoever last validated an Application row.
func (a *App) named() bool { return a != nil && a.Name != "" }

// BoundTo reports whether an app principal is bound to org by the <org>-<app>
// naming convention — app/hanzo-team may act on organization=hanzo and on no
// other tenant's. The org is derived from the (allowlist-reserved) application
// NAME, so the binding holds regardless of the app row's owner, and it is the same
// prefix rule the service-account names it reads obey. A person is never bound by
// it, and so is never admitted by it.
func (p *Principal) BoundTo(org string) bool {
	if p == nil {
		return false
	}
	return boundToApp(p.App, org)
}

func boundToApp(app *App, org string) bool {
	if app == nil || org == "" {
		return false
	}
	return len(app.Name) > len(org)+1 && app.Name[len(org)] == '-' && strings.HasPrefix(app.Name, org)
}

// CanEntity reports whether p may v on the addressed registry row. The order IS
// the policy.
//
// Three scopes, never conflated (conflation is privilege escalation):
//
//   - PLATFORM SUDO — the only cross-tenant scope, and the only one that may write
//     a platform-owned row: the signing-cert poisoning gate, admin-scoped
//     application and provider registration, every reserved surface.
//   - ORG ADMIN — scoped to the orgs it administers (AdminOf): its own as an org
//     admin, and any it holds an owner/admin membership in. Manages every row those
//     orgs own; never another org's, never a platform-owned one.
//   - REGULAR USER — self-service only: reading its own user record. The users kind
//     serves reads as GET and writes as POST, so gating the self clause to a read
//     keeps a regular user from writing its own record, which would otherwise let it
//     carry isAdmin and self-promote. READ is the whole condition, so a HEAD of one's
//     own row is admitted with the GET: the two disclose the same row and the second
//     discloses less of it, and a probe that is refused where the fetch succeeds is
//     an inconsistency a client trips over rather than a boundary.
//
// A confidential client sits outside all three: its authority is its capability
// allowlist plus the self-read clauses, and nothing else.
type orgLookup struct {
	m map[string]Role
	s []Membership
}

func (o orgLookup) get(org string) (Role, bool) {
	if o.m != nil {
		r, ok := o.m[org]
		return r, ok
	}
	// Scan backwards so duplicate org entries match map construction (last wins).
	for i := len(o.s) - 1; i >= 0; i-- {
		if o.s[i].Org == org {
			return o.s[i].Role, true
		}
	}
	return "", false
}

const platformKMSSuffix = "-platform-kms"

func (p *Principal) CanEntity(v Verb, e Entity, env Env) bool {
	if p == nil {
		return false
	}
	return evalCanEntity(p.Org, p.User, p.Admin, p.Sudo, p.Machine, p.App, orgLookup{m: p.Orgs}, v, e, env)
}

func evalMemberOf(pOrg string, pAdmin, pSudo, pMachine bool, pApp *App, orgs orgLookup, org string) bool {
	if org == "" {
		return false
	}
	if org == AdminOrg || IsDirectory(org) {
		return pSudo
	}
	if isPlatformNonDir(org) && !((pMachine || pApp != nil) && pOrg == org) {
		return pSudo || evalAdminOf(pOrg, pAdmin, pSudo, pMachine, pApp, orgs, org)
	}
	if org == pOrg {
		return true
	}
	_, ok := orgs.get(org)
	return ok
}

func evalAdminOf(pOrg string, pAdmin, pSudo, pMachine bool, pApp *App, orgs orgLookup, org string) bool {
	if org == "" || (pMachine && pApp == nil) {
		return false
	}
	if org == AdminOrg || IsDirectory(org) {
		return pSudo
	}
	if org == pOrg && pAdmin {
		return true
	}
	r, _ := orgs.get(org)
	return r.Admits(Write)
}

func evalCanEntity(pOrg, pUser string, pAdmin, pSudo, pMachine bool, pApp *App, orgs orgLookup, v Verb, e Entity, env Env) bool {
	if pSudo {
		return true
	}
	if pApp.named() && v == Read {
		if e.Kind == "applications" && e.Owner != "" && e.Owner == pApp.Owner && e.Name == pApp.Name {
			return true
		}
		if e.Kind == "certs" && pApp.Cert != "" && e.Name == pApp.Cert &&
			(e.Owner == "" || e.Owner == pApp.Owner || e.Owner == pOrg) {
			return true
		}
		if e.Kind == "projects" && e.Owner != "" && e.Owner == pOrg &&
			len(pApp.Name) == len(pOrg)+len(platformKMSSuffix) &&
			strings.HasPrefix(pApp.Name, pOrg) &&
			strings.HasSuffix(pApp.Name, platformKMSSuffix) {
			return true
		}
	}
	if IsReservedOrg(e.Owner) {
		if e.Kind != "organizations" {
			return false
		}
		if pApp != nil {
			return holdsApp(pApp, CapOrgAdmin, env)
		}
		if v == Read {
			return evalMemberOf(pOrg, pAdmin, pSudo, pMachine, pApp, orgs, e.Name)
		}
		return evalAdminOf(pOrg, pAdmin, pSudo, pMachine, pApp, orgs, e.Name)
	}
	if pApp != nil {
		if v == Read && e.Name != "" && e.Owner != pOrg {
			return false
		}
		return holdsApp(pApp, capFor(e.Kind), env)
	}
	if v == Read && (e.Kind == "projects" || e.Kind == "workspaces") && evalMemberOf(pOrg, pAdmin, pSudo, pMachine, pApp, orgs, e.Owner) {
		return true
	}
	if e.Owner == "" {
		return false
	}
	if evalAdminOf(pOrg, pAdmin, pSudo, pMachine, pApp, orgs, e.Owner) {
		return true
	}
	return v == Read && e.Kind == "users" && e.Owner == pOrg && e.Name != "" && e.Name == pUser
}

// Principal projects verified claims onto the decision's input — the ONE place a
// wire representation is read as authority, so no clause below reaches into a
// token.
//
// A machine's authority does not come through here: Sudo and Admin are false for
// a machine and for a confidential client by construction, so the projection
// cannot hand either an admin scope.
//
// Org is the person's own org, [Claims.Home] — never the `owner` claim, which
// names the application the token was minted through. Pairing the org-admin bit
// with that claim would make a brand org's admin, signing in through an
// application the admin org owns, the admin of the admin org. A machine has no
// membership set, and for it the application's org IS its own, so it keeps the
// `owner` claim.
func (c *Claims) Principal() *Principal {
	if c == nil {
		return nil
	}
	person := !c.Machine()
	org := c.Owner
	if person {
		org = c.Home()
	}
	p := &Principal{
		Org:     org,
		User:    c.Username(),
		Admin:   person && c.IsAdmin,
		Sudo:    c.Sudo(),
		Machine: !person,
		App:     c.App,
	}
	if len(c.Orgs) > 0 {
		p.Orgs = make(map[string]Role, len(c.Orgs))
		for _, m := range c.Orgs {
			p.Orgs[m.Org] = m.Role
		}
	}
	return p
}

// Holds reports whether these claims hold capability cap.
func (c *Claims) Holds(cap Cap, env Env) bool {
	if c == nil {
		return false
	}
	return holdsApp(c.App, cap, env)
}

// BoundTo reports whether the confidential client these claims authenticated as is
// bound to org by the <org>-<app> naming convention.
func (c *Claims) BoundTo(org string) bool {
	if c == nil {
		return false
	}
	return boundToApp(c.App, org)
}

// CanEntity reports whether these claims may v on the addressed registry row.
func (c *Claims) CanEntity(v Verb, e Entity, env Env) bool {
	if c == nil {
		return false
	}
	person := !c.Machine()
	org := c.Owner
	if person {
		org = c.Home()
	}
	return evalCanEntity(org, c.Username(), person && c.IsAdmin, c.Sudo(), !person, c.App, orgLookup{s: c.Orgs}, v, e, env)
}
